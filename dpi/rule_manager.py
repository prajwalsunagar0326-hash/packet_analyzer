"""Thread-safe blocking rule manager (IP, App, Domain, Port + persistence)."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import threading
from typing import Optional

from .types import (
    AppType,
    app_type_from_string,
    app_type_to_string,
    ip_to_string,
    parse_ip,
)


class BlockReasonType(Enum):
    IP = "IP"
    APP = "APP"
    DOMAIN = "DOMAIN"
    PORT = "PORT"


@dataclass
class BlockReason:
    """Reason why a packet/connection was blocked."""

    type: BlockReasonType
    detail: str


class RuleManager:
    """Manages thread-safe blocking rules across IP, App, Domain, and Port."""

    def __init__(self) -> None:
        self._ip_lock = threading.RLock()
        self._blocked_ips: set[int] = set()

        self._app_lock = threading.RLock()
        self._blocked_apps: set[AppType] = set()

        self._domain_lock = threading.RLock()
        self._blocked_domains: set[str] = set()
        self._domain_patterns: list[str] = []

        self._port_lock = threading.RLock()
        self._blocked_ports: set[int] = set()

    # ========== IP Blocking ==========

    def block_ip(self, ip: int | str) -> None:
        addr = parse_ip(ip) if isinstance(ip, str) else ip
        with self._ip_lock:
            self._blocked_ips.add(addr)
        print(f"[RuleManager] Blocked IP: {ip_to_string(addr)}")

    def unblock_ip(self, ip: int | str) -> None:
        addr = parse_ip(ip) if isinstance(ip, str) else ip
        with self._ip_lock:
            self._blocked_ips.discard(addr)
        print(f"[RuleManager] Unblocked IP: {ip_to_string(addr)}")

    def is_ip_blocked(self, ip: int) -> bool:
        with self._ip_lock:
            return ip in self._blocked_ips

    def get_blocked_ips(self) -> list[str]:
        with self._ip_lock:
            return [ip_to_string(ip) for ip in self._blocked_ips]

    # ========== Application Blocking ==========

    def block_app(self, app: AppType) -> None:
        with self._app_lock:
            self._blocked_apps.add(app)
        print(f"[RuleManager] Blocked app: {app_type_to_string(app)}")

    def unblock_app(self, app: AppType) -> None:
        with self._app_lock:
            self._blocked_apps.discard(app)
        print(f"[RuleManager] Unblocked app: {app_type_to_string(app)}")

    def is_app_blocked(self, app: AppType) -> bool:
        with self._app_lock:
            return app in self._blocked_apps

    def get_blocked_apps(self) -> list[AppType]:
        with self._app_lock:
            return list(self._blocked_apps)

    # ========== Domain Blocking ==========

    def block_domain(self, domain: str) -> None:
        with self._domain_lock:
            if "*" in domain:
                if domain not in self._domain_patterns:
                    self._domain_patterns.append(domain)
            else:
                self._blocked_domains.add(domain)
        print(f"[RuleManager] Blocked domain: {domain}")

    def unblock_domain(self, domain: str) -> None:
        with self._domain_lock:
            if "*" in domain:
                if domain in self._domain_patterns:
                    self._domain_patterns.remove(domain)
            else:
                self._blocked_domains.discard(domain)
        print(f"[RuleManager] Unblocked domain: {domain}")

    @staticmethod
    def _domain_matches_pattern(domain: str, pattern: str) -> bool:
        if len(pattern) >= 2 and pattern[0] == "*" and pattern[1] == ".":
            suffix = pattern[1:]  # .example.com
            if domain.endswith(suffix):
                return True
            if domain == pattern[2:]:
                return True
        return False

    def is_domain_blocked(self, domain: str) -> bool:
        with self._domain_lock:
            if domain in self._blocked_domains:
                return True
            lower_domain = domain.lower()
            for pattern in self._domain_patterns:
                if self._domain_matches_pattern(lower_domain, pattern.lower()):
                    return True
            return False

    def get_blocked_domains(self) -> list[str]:
        with self._domain_lock:
            return list(self._blocked_domains) + list(self._domain_patterns)

    # ========== Port Blocking ==========

    def block_port(self, port: int) -> None:
        with self._port_lock:
            self._blocked_ports.add(port)
        print(f"[RuleManager] Blocked port: {port}")

    def unblock_port(self, port: int) -> None:
        with self._port_lock:
            self._blocked_ports.discard(port)

    def is_port_blocked(self, port: int) -> bool:
        with self._port_lock:
            return port in self._blocked_ports

    # ========== Combined Check ==========

    def should_block(
        self, src_ip: int, dst_port: int, app: AppType, domain: str
    ) -> Optional[BlockReason]:
        """Return a BlockReason if blocked, otherwise None."""
        if self.is_ip_blocked(src_ip):
            return BlockReason(BlockReasonType.IP, ip_to_string(src_ip))

        if self.is_port_blocked(dst_port):
            return BlockReason(BlockReasonType.PORT, str(dst_port))

        if self.is_app_blocked(app):
            return BlockReason(BlockReasonType.APP, app_type_to_string(app))

        if domain and self.is_domain_blocked(domain):
            return BlockReason(BlockReasonType.DOMAIN, domain)

        return None

    # ========== Rule Persistence ==========

    def save_rules(self, filename: str) -> bool:
        try:
            with open(filename, "w", encoding="utf-8") as f:
                f.write("[BLOCKED_IPS]\n")
                for ip in self.get_blocked_ips():
                    f.write(f"{ip}\n")

                f.write("\n[BLOCKED_APPS]\n")
                for app in self.get_blocked_apps():
                    f.write(f"{app_type_to_string(app)}\n")

                f.write("\n[BLOCKED_DOMAINS]\n")
                for domain in self.get_blocked_domains():
                    f.write(f"{domain}\n")

                f.write("\n[BLOCKED_PORTS]\n")
                with self._port_lock:
                    for port in self._blocked_ports:
                        f.write(f"{port}\n")
        except OSError:
            return False

        print(f"[RuleManager] Rules saved to: {filename}")
        return True

    def load_rules(self, filename: str) -> bool:
        try:
            with open(filename, "r", encoding="utf-8") as f:
                lines = f.readlines()
        except OSError:
            return False

        current_section = ""
        for raw_line in lines:
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("[") and line.endswith("]"):
                current_section = line
                continue

            if current_section == "[BLOCKED_IPS]":
                self.block_ip(line)
            elif current_section == "[BLOCKED_APPS]":
                app = app_type_from_string(line)
                if app is not None:
                    self.block_app(app)
            elif current_section == "[BLOCKED_DOMAINS]":
                self.block_domain(line)
            elif current_section == "[BLOCKED_PORTS]":
                self.block_port(int(line))

        print(f"[RuleManager] Rules loaded from: {filename}")
        return True

    def clear_all(self) -> None:
        with self._ip_lock:
            self._blocked_ips.clear()
        with self._app_lock:
            self._blocked_apps.clear()
        with self._domain_lock:
            self._blocked_domains.clear()
            self._domain_patterns.clear()
        with self._port_lock:
            self._blocked_ports.clear()
        print("[RuleManager] All rules cleared")

    def get_stats(self) -> dict[str, int]:
        with self._ip_lock:
            blocked_ips = len(self._blocked_ips)
        with self._app_lock:
            blocked_apps = len(self._blocked_apps)
        with self._domain_lock:
            blocked_domains = len(self._blocked_domains) + len(self._domain_patterns)
        with self._port_lock:
            blocked_ports = len(self._blocked_ports)
        return {
            "blocked_ips": blocked_ips,
            "blocked_apps": blocked_apps,
            "blocked_domains": blocked_domains,
            "blocked_ports": blocked_ports,
        }
