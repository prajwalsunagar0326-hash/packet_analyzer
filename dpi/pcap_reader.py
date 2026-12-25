"""PCAP binary file reader and writer (no external dependencies)."""

from __future__ import annotations

from dataclasses import dataclass
import struct
import sys
from typing import BinaryIO, Iterator, Optional

PCAP_MAGIC_LE = 0xA1B2C3D4
PCAP_MAGIC_BE = 0xD4C3B2A1
GLOBAL_HEADER_SIZE = 24
PACKET_HEADER_SIZE = 16


@dataclass
class PcapGlobalHeader:
    """PCAP global header (24 bytes)."""

    magic_number: int = PCAP_MAGIC_LE
    version_major: int = 2
    version_minor: int = 4
    thiszone: int = 0
    sigfigs: int = 0
    snaplen: int = 65535
    network: int = 1  # 1 = Ethernet

    def pack(self, endian: str = "<") -> bytes:
        return struct.pack(
            f"{endian}IHHiIII",
            self.magic_number,
            self.version_major,
            self.version_minor,
            self.thiszone,
            self.sigfigs,
            self.snaplen,
            self.network,
        )


@dataclass
class PcapPacketHeader:
    """PCAP per-packet header (16 bytes)."""

    ts_sec: int = 0
    ts_usec: int = 0
    incl_len: int = 0
    orig_len: int = 0

    def pack(self, endian: str = "<") -> bytes:
        return struct.pack(
            f"{endian}IIII",
            self.ts_sec,
            self.ts_usec,
            self.incl_len,
            self.orig_len,
        )


@dataclass
class RawPacket:
    """A single captured raw packet."""

    header: PcapPacketHeader
    data: bytes


class PcapReader:
    """Reads packets sequentially from a standard .pcap file."""

    def __init__(self) -> None:
        self._file: Optional[BinaryIO] = None
        self._global_header: Optional[PcapGlobalHeader] = None
        self._endian: str = "<"
        self._needs_byte_swap: bool = False

    def __enter__(self) -> "PcapReader":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def open(self, filename: str, verbose: bool = True) -> bool:
        """Open a PCAP file for reading."""
        self.close()

        try:
            self._file = open(filename, "rb")
        except OSError:
            print(f"Error: Could not open file: {filename}", file=sys.stderr)
            return False

        header_bytes = self._file.read(GLOBAL_HEADER_SIZE)
        if len(header_bytes) != GLOBAL_HEADER_SIZE:
            print("Error: Could not read PCAP global header", file=sys.stderr)
            self.close()
            return False

        native_magic = struct.unpack_from("<I", header_bytes, 0)[0]
        if native_magic == PCAP_MAGIC_LE:
            self._endian = "<"
            self._needs_byte_swap = False
        elif native_magic == PCAP_MAGIC_BE:
            self._endian = ">"
            self._needs_byte_swap = True
        else:
            print(
                f"Error: Invalid PCAP magic number: 0x{native_magic:08x}",
                file=sys.stderr,
            )
            self.close()
            return False

        magic, ver_maj, ver_min, thiszone, sigfigs, snaplen, network = struct.unpack(
            f"{self._endian}IHHiIII", header_bytes
        )
        # Store canonical magic for writing back with matching endianness
        self._global_header = PcapGlobalHeader(
            magic_number=PCAP_MAGIC_LE,
            version_major=ver_maj,
            version_minor=ver_min,
            thiszone=thiszone,
            sigfigs=sigfigs,
            snaplen=snaplen,
            network=network,
        )

        if verbose:
            link_note = " (Ethernet)" if network == 1 else ""
            print(f"Opened PCAP file: {filename}")
            print(f"  Version: {ver_maj}.{ver_min}")
            print(f"  Snaplen: {snaplen} bytes")
            print(f"  Link type: {network}{link_note}")

        return True

    def close(self) -> None:
        if self._file is not None:
            self._file.close()
            self._file = None
        self._needs_byte_swap = False
        self._endian = "<"

    def read_next_packet(self) -> Optional[RawPacket]:
        """Read the next packet, or return None at EOF or on error."""
        if self._file is None or self._global_header is None:
            return None

        pkt_hdr_bytes = self._file.read(PACKET_HEADER_SIZE)
        if len(pkt_hdr_bytes) != PACKET_HEADER_SIZE:
            return None

        ts_sec, ts_usec, incl_len, orig_len = struct.unpack(
            f"{self._endian}IIII", pkt_hdr_bytes
        )

        if incl_len > self._global_header.snaplen or incl_len > 65535:
            print(f"Error: Invalid packet length: {incl_len}", file=sys.stderr)
            return None

        data = self._file.read(incl_len)
        if len(data) != incl_len:
            print("Error: Could not read packet data", file=sys.stderr)
            return None

        header = PcapPacketHeader(
            ts_sec=ts_sec,
            ts_usec=ts_usec,
            incl_len=incl_len,
            orig_len=orig_len,
        )
        return RawPacket(header=header, data=data)

    def __iter__(self) -> Iterator[RawPacket]:
        while True:
            pkt = self.read_next_packet()
            if pkt is None:
                break
            yield pkt

    @property
    def global_header(self) -> Optional[PcapGlobalHeader]:
        return self._global_header

    @property
    def is_open(self) -> bool:
        return self._file is not None

    @property
    def needs_byte_swap(self) -> bool:
        return self._needs_byte_swap


class PcapWriter:
    """Writes packets to a standard little-endian .pcap file."""

    def __init__(self, filename: str) -> None:
        self._filename = filename
        self._file: Optional[BinaryIO] = None
        self._endian = "<"

    def __enter__(self) -> "PcapWriter":
        self.open()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def open(self) -> bool:
        try:
            self._file = open(self._filename, "wb")
            return True
        except OSError:
            print(f"Error: Could not open output file: {self._filename}", file=sys.stderr)
            return False

    def write_global_header(self, header: Optional[PcapGlobalHeader] = None) -> bool:
        if self._file is None:
            return False
        hdr = header if header is not None else PcapGlobalHeader()
        self._file.write(hdr.pack(self._endian))
        return True

    def write_packet(self, data: bytes, ts_sec: int = 0, ts_usec: int = 0) -> bool:
        if self._file is None:
            return False
        pkt_hdr = PcapPacketHeader(
            ts_sec=ts_sec,
            ts_usec=ts_usec,
            incl_len=len(data),
            orig_len=len(data),
        )
        self._file.write(pkt_hdr.pack(self._endian))
        self._file.write(data)
        return True

    def close(self) -> None:
        if self._file is not None:
            self._file.close()
            self._file = None

    @property
    def is_open(self) -> bool:
        return self._file is not None
