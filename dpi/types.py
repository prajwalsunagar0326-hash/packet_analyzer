"""Core types, enums, hashing, and SNI-to-application mapping."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum, IntEnum
import threading
import time
from typing import Optional


def parse_ip(ip: str) -> int:
    """Parse an IPv4 dotted-quad string into a little-endian uint32."""
    result = 0
    octet = 0
    shift = 0
    for ch in ip.strip():
        if ch == ".":
            result |= (octet & 0xFF) << shift
            shift += 8
            octet = 0
        elif "0" <= ch <= "9":
            octet = octet * 10 + (ord(ch) - ord("0"))
    result |= (octet & 0xFF) << shift
    return result & 0xFFFFFFFF


def ip_to_string(ip: int) -> str:
    """Format a little-endian uint32 IPv4 address as a dotted-quad string."""
    return (
        f"{(ip >> 0) & 0xFF}."
        f"{(ip >> 8) & 0xFF}."
        f"{(ip >> 16) & 0xFF}."
        f"{(ip >> 24) & 0xFF}"
    )


@dataclass(frozen=True)
class FiveTuple:
    """Uniquely identifies a connection/flow."""

    src_ip: int
    dst_ip: int
    src_port: int
    dst_port: int
    protocol: int  # TCP=6, UDP=17

    def reverse(self) -> "FiveTuple":
        """Create reverse tuple (for matching bidirectional flows)."""
        return FiveTuple(
            src_ip=self.dst_ip,
            dst_ip=self.src_ip,
            src_port=self.dst_port,
            dst_port=self.src_port,
            protocol=self.protocol,
        )

    def to_string(self) -> str:
        proto = "TCP" if self.protocol == 6 else "UDP" if self.protocol == 17 else "?"
        return (
            f"{ip_to_string(self.src_ip)}:{self.src_port}"
            f" -> "
            f"{ip_to_string(self.dst_ip)}:{self.dst_port} ({proto})"
        )

    def __str__(self) -> str:
        return self.to_string()


def _hash_combine(seed: int, value: int) -> int:
    mask = 0xFFFFFFFFFFFFFFFF
    value &= mask
    seed ^= (value + 0x9E3779B9 + ((seed << 6) & mask) + (seed >> 2)) & mask
    return seed & mask


def five_tuple_hash(t: FiveTuple) -> int:
    """Deterministic hash for FiveTuple (used for consistent load balancing)."""
    h = 0
    h = _hash_combine(h, t.src_ip)
    h = _hash_combine(h, t.dst_ip)
    h = _hash_combine(h, t.src_port)
    h = _hash_combine(h, t.dst_port)
    h = _hash_combine(h, t.protocol)
    return h


class AppType(IntEnum):
    """Application classification categories."""

    UNKNOWN = 0
    HTTP = 1
    HTTPS = 2
    DNS = 3
    TLS = 4
    QUIC = 5
    # Specific applications (detected via SNI / Host)
    GOOGLE = 6
    FACEBOOK = 7
    YOUTUBE = 8
    TWITTER = 9
    INSTAGRAM = 10
    NETFLIX = 11
    AMAZON = 12
    MICROSOFT = 13
    APPLE = 14
    WHATSAPP = 15
    TELEGRAM = 16
    TIKTOK = 17
    SPOTIFY = 18
    ZOOM = 19
    DISCORD = 20
    GITHUB = 21
    CLOUDFLARE = 22
    APP_COUNT = 23  # Keep last for counting


_APP_NAMES: dict[AppType, str] = {
    AppType.UNKNOWN: "Unknown",
    AppType.HTTP: "HTTP",
    AppType.HTTPS: "HTTPS",
    AppType.DNS: "DNS",
    AppType.TLS: "TLS",
    AppType.QUIC: "QUIC",
    AppType.GOOGLE: "Google",
    AppType.FACEBOOK: "Facebook",
    AppType.YOUTUBE: "YouTube",
    AppType.TWITTER: "Twitter/X",
    AppType.INSTAGRAM: "Instagram",
    AppType.NETFLIX: "Netflix",
    AppType.AMAZON: "Amazon",
    AppType.MICROSOFT: "Microsoft",
    AppType.APPLE: "Apple",
    AppType.WHATSAPP: "WhatsApp",
    AppType.TELEGRAM: "Telegram",
    AppType.TIKTOK: "TikTok",
    AppType.SPOTIFY: "Spotify",
    AppType.ZOOM: "Zoom",
    AppType.DISCORD: "Discord",
    AppType.GITHUB: "GitHub",
    AppType.CLOUDFLARE: "Cloudflare",
}

_NAME_TO_APP_LOWER: dict[str, AppType] = {
    name.lower(): app for app, name in _APP_NAMES.items()
}
_NAME_TO_APP_LOWER["twitter"] = AppType.TWITTER
_NAME_TO_APP_LOWER["x"] = AppType.TWITTER


def app_type_to_string(app_type: AppType) -> str:
    """Convert an AppType enum value to its display string."""
    return _APP_NAMES.get(app_type, "Unknown")


def app_type_from_string(name: str) -> Optional[AppType]:
    """Convert an application name to AppType (exact match, then case-insensitive)."""
    for app, label in _APP_NAMES.items():
        if label == name:
            return app
    return _NAME_TO_APP_LOWER.get(name.strip().lower())


def _domain_matches(host: str, domain: str) -> bool:
    """Match an exact hostname or subdomain (avoids matching 'x.com' inside 'netflix.com')."""
    return host == domain or host.endswith(f".{domain}")


def sni_to_app_type(sni: str) -> AppType:
    """Map an SNI or HTTP Host domain name to an AppType."""
    if not sni:
        return AppType.UNKNOWN

    lower_sni = sni.lower().strip(".")

    # Google
    if any(
        tok in lower_sni
        for tok in ("google", "gstatic", "googleapis", "ggpht", "gvt1")
    ):
        return AppType.GOOGLE

    # YouTube
    if any(
        tok in lower_sni
        for tok in ("youtube", "ytimg", "youtu.be", "yt3.ggpht")
    ):
        return AppType.YOUTUBE

    # Facebook / Meta
    if (
        any(tok in lower_sni for tok in ("facebook", "fbcdn", "fbsbx"))
        or _domain_matches(lower_sni, "fb.com")
        or _domain_matches(lower_sni, "meta.com")
    ):
        return AppType.FACEBOOK

    # Instagram (owned by Meta)
    if any(tok in lower_sni for tok in ("instagram", "cdninstagram")):
        return AppType.INSTAGRAM

    # WhatsApp (owned by Meta)
    if "whatsapp" in lower_sni or _domain_matches(lower_sni, "wa.me"):
        return AppType.WHATSAPP

    # Twitter / X (boundary-checked so 'x.com'/'t.co' don't match netflix.com/microsoft.com)
    if (
        any(tok in lower_sni for tok in ("twitter", "twimg"))
        or _domain_matches(lower_sni, "x.com")
        or _domain_matches(lower_sni, "t.co")
    ):
        return AppType.TWITTER

    # Netflix
    if any(tok in lower_sni for tok in ("netflix", "nflxvideo", "nflximg")):
        return AppType.NETFLIX

    # Amazon
    if any(
        tok in lower_sni for tok in ("amazon", "amazonaws", "cloudfront", "aws")
    ):
        return AppType.AMAZON

    # Microsoft
    if any(
        tok in lower_sni
        for tok in (
            "microsoft",
            "msn.com",
            "office",
            "azure",
            "live.com",
            "outlook",
            "bing",
        )
    ):
        return AppType.MICROSOFT

    # Apple
    if any(
        tok in lower_sni for tok in ("apple", "icloud", "mzstatic", "itunes")
    ):
        return AppType.APPLE

    # Telegram
    if any(tok in lower_sni for tok in ("telegram", "t.me")):
        return AppType.TELEGRAM

    # TikTok
    if any(
        tok in lower_sni
        for tok in ("tiktok", "tiktokcdn", "musical.ly", "bytedance")
    ):
        return AppType.TIKTOK

    # Spotify
    if any(tok in lower_sni for tok in ("spotify", "scdn.co")):
        return AppType.SPOTIFY

    # Zoom
    if "zoom" in lower_sni:
        return AppType.ZOOM

    # Discord
    if any(tok in lower_sni for tok in ("discord", "discordapp")):
        return AppType.DISCORD

    # GitHub
    if any(tok in lower_sni for tok in ("github", "githubusercontent")):
        return AppType.GITHUB

    # Cloudflare
    if any(tok in lower_sni for tok in ("cloudflare", "cf-")):
        return AppType.CLOUDFLARE

    # Recognized SNI but unknown brand -> classify as HTTPS
    return AppType.HTTPS


class ConnectionState(Enum):
    NEW = 0
    ESTABLISHED = 1
    CLASSIFIED = 2
    BLOCKED = 3
    CLOSED = 4


class PacketAction(Enum):
    FORWARD = 0   # Send to internet
    DROP = 1      # Block/drop the packet
    INSPECT = 2   # Needs further inspection
    LOG_ONLY = 3  # Forward but log


@dataclass
class Connection:
    """Connection entry tracked per flow."""

    tuple: FiveTuple
    state: ConnectionState = ConnectionState.NEW
    app_type: AppType = AppType.UNKNOWN
    sni: str = ""

    packets_in: int = 0
    packets_out: int = 0
    bytes_in: int = 0
    bytes_out: int = 0

    first_seen: float = field(default_factory=time.monotonic)
    last_seen: float = field(default_factory=time.monotonic)

    action: PacketAction = PacketAction.FORWARD

    # TCP state tracking
    syn_seen: bool = False
    syn_ack_seen: bool = False
    fin_seen: bool = False


@dataclass
class PacketJob:
    """Self-contained packet wrapper passed through queues."""

    packet_id: int
    tuple: FiveTuple
    data: bytes
    ts_sec: int = 0
    ts_usec: int = 0
    eth_offset: int = 0
    ip_offset: int = 0
    transport_offset: int = 0
    payload_offset: int = 0
    payload_length: int = 0
    tcp_flags: int = 0

    @property
    def payload_data(self) -> bytes:
        if self.payload_length <= 0 or self.payload_offset >= len(self.data):
            return b""
        return self.data[self.payload_offset : self.payload_offset + self.payload_length]


class DPIStats:
    """Thread-safe packet and flow statistics."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.total_packets = 0
        self.total_bytes = 0
        self.forwarded_packets = 0
        self.dropped_packets = 0
        self.tcp_packets = 0
        self.udp_packets = 0
        self.other_packets = 0
        self.active_connections = 0

    def inc_total(self, byte_count: int, is_tcp: bool, is_udp: bool) -> None:
        with self._lock:
            self.total_packets += 1
            self.total_bytes += byte_count
            if is_tcp:
                self.tcp_packets += 1
            elif is_udp:
                self.udp_packets += 1
            else:
                self.other_packets += 1

    def inc_forwarded(self) -> None:
        with self._lock:
            self.forwarded_packets += 1

    def inc_dropped(self) -> None:
        with self._lock:
            self.dropped_packets += 1

    def snapshot(self) -> dict[str, int]:
        with self._lock:
            return {
                "total_packets": self.total_packets,
                "total_bytes": self.total_bytes,
                "forwarded_packets": self.forwarded_packets,
                "dropped_packets": self.dropped_packets,
                "tcp_packets": self.tcp_packets,
                "udp_packets": self.udp_packets,
                "other_packets": self.other_packets,
                "active_connections": self.active_connections,
            }
