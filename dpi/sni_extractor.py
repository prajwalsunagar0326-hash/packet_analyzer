"""Deep packet inspection extractors: TLS SNI, QUIC SNI, HTTP Host, and DNS."""

from __future__ import annotations

from typing import Optional


class SNIExtractor:
    """Parses TLS Client Hello packets to extract Server Name Indication (SNI)."""

    CONTENT_TYPE_HANDSHAKE = 0x16
    HANDSHAKE_CLIENT_HELLO = 0x01
    EXTENSION_SNI = 0x0000
    SNI_TYPE_HOSTNAME = 0x00

    @staticmethod
    def _read_u16_be(data: bytes, offset: int) -> int:
        return (data[offset] << 8) | data[offset + 1]

    @staticmethod
    def _read_u24_be(data: bytes, offset: int) -> int:
        return (data[offset] << 16) | (data[offset + 1] << 8) | data[offset + 2]

    @classmethod
    def is_tls_client_hello(cls, payload: bytes) -> bool:
        """Check whether payload looks like a TLS Client Hello."""
        length = len(payload)
        if length < 9:
            return False

        if payload[0] != cls.CONTENT_TYPE_HANDSHAKE:
            return False

        version = cls._read_u16_be(payload, 1)
        if version < 0x0300 or version > 0x0304:
            return False

        record_length = cls._read_u16_be(payload, 3)
        if record_length > length - 5:
            return False

        if payload[5] != cls.HANDSHAKE_CLIENT_HELLO:
            return False

        return True

    @classmethod
    def _skip_to_extensions(cls, payload: bytes) -> Optional[tuple[int, int]]:
        """Return (extensions_offset, extensions_end) inside a Client Hello."""
        if not cls.is_tls_client_hello(payload):
            return None

        length = len(payload)
        offset = 5  # Skip TLS record header
        offset += 4  # Skip handshake header (type + 3-byte length)
        offset += 2  # Client version
        offset += 32  # Random

        # Session ID
        if offset >= length:
            return None
        session_id_len = payload[offset]
        offset += 1 + session_id_len

        # Cipher suites
        if offset + 2 > length:
            return None
        cipher_suites_len = cls._read_u16_be(payload, offset)
        offset += 2 + cipher_suites_len

        # Compression methods
        if offset >= length:
            return None
        compression_len = payload[offset]
        offset += 1 + compression_len

        # Extensions
        if offset + 2 > length:
            return None
        extensions_len = cls._read_u16_be(payload, offset)
        offset += 2

        extensions_end = min(offset + extensions_len, length)
        return offset, extensions_end

    @classmethod
    def extract(cls, payload: bytes) -> Optional[str]:
        """Extract SNI hostname from a TLS Client Hello TCP payload."""
        bounds = cls._skip_to_extensions(payload)
        if bounds is None:
            return None

        offset, extensions_end = bounds
        while offset + 4 <= extensions_end:
            ext_type = cls._read_u16_be(payload, offset)
            ext_len = cls._read_u16_be(payload, offset + 2)
            offset += 4

            if offset + ext_len > extensions_end:
                break

            if ext_type == cls.EXTENSION_SNI:
                if ext_len < 5:
                    break

                sni_list_len = cls._read_u16_be(payload, offset)
                if sni_list_len < 3:
                    break

                sni_type = payload[offset + 2]
                sni_len = cls._read_u16_be(payload, offset + 3)

                if sni_type != cls.SNI_TYPE_HOSTNAME:
                    break
                if sni_len > ext_len - 5:
                    break

                raw_sni = payload[offset + 5 : offset + 5 + sni_len]
                return raw_sni.decode("ascii", errors="ignore")

            offset += ext_len

        return None

    @classmethod
    def extract_extensions(cls, payload: bytes) -> list[tuple[int, str]]:
        """Extract all TLS extensions as (extension_type, hex_value) pairs."""
        bounds = cls._skip_to_extensions(payload)
        if bounds is None:
            return []

        offset, extensions_end = bounds
        extensions: list[tuple[int, str]] = []
        while offset + 4 <= extensions_end:
            ext_type = cls._read_u16_be(payload, offset)
            ext_len = cls._read_u16_be(payload, offset + 2)
            offset += 4
            if offset + ext_len > extensions_end:
                break
            extensions.append((ext_type, payload[offset : offset + ext_len].hex()))
            offset += ext_len
        return extensions


class QUICSNIExtractor:
    """Simplified SNI extractor for QUIC Initial packets."""

    @staticmethod
    def is_quic_initial(payload: bytes) -> bool:
        if len(payload) < 5:
            return False
        return (payload[0] & 0x80) != 0

    @classmethod
    def extract(cls, payload: bytes) -> Optional[str]:
        if not cls.is_quic_initial(payload):
            return None

        length = len(payload)
        for i in range(5, length - 50):
            if payload[i] == SNIExtractor.HANDSHAKE_CLIENT_HELLO:
                result = SNIExtractor.extract(payload[i - 5 :])
                if result:
                    return result
        return None


class HTTPHostExtractor:
    """Extracts the Host header from unencrypted HTTP requests."""

    METHODS = (b"GET ", b"POST", b"PUT ", b"HEAD", b"DELE", b"PATC", b"OPTI")

    @classmethod
    def is_http_request(cls, payload: bytes) -> bool:
        if len(payload) < 4:
            return False
        prefix = payload[:4]
        return any(prefix == m for m in cls.METHODS)

    @classmethod
    def extract(cls, payload: bytes) -> Optional[str]:
        if not cls.is_http_request(payload):
            return None

        lower = payload.lower()
        idx = 0
        length = len(payload)

        while True:
            pos = lower.find(b"host:", idx)
            if pos == -1:
                return None

            start = pos + 5
            while start < length and payload[start] in (ord(" "), ord("\t")):
                start += 1

            end = start
            while end < length and payload[end] not in (ord("\r"), ord("\n")):
                end += 1

            if end > start:
                host = payload[start:end].decode("ascii", errors="ignore")
                colon_pos = host.find(":")
                if colon_pos != -1:
                    host = host[:colon_pos]
                return host

            idx = pos + 5


class DNSExtractor:
    """Extracts queried domain names from DNS query packets."""

    @staticmethod
    def is_dns_query(payload: bytes) -> bool:
        if len(payload) < 12:
            return False
        flags = payload[2]
        if flags & 0x80:  # QR bit set -> response
            return False
        qdcount = (payload[4] << 8) | payload[5]
        return qdcount > 0

    @classmethod
    def extract_query(cls, payload: bytes) -> Optional[str]:
        if not cls.is_dns_query(payload):
            return None

        offset = 12
        length = len(payload)
        labels: list[str] = []

        while offset < length:
            label_len = payload[offset]
            if label_len == 0:
                break
            if label_len > 63:
                break
            offset += 1
            if offset + label_len > length:
                break
            labels.append(payload[offset : offset + label_len].decode("ascii", errors="ignore"))
            offset += label_len

        return ".".join(labels) if labels else None
