#!/usr/bin/env python3
"""Working single-threaded DPI Engine (simplified flow table + blocking rules)."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import sys

from dpi import (
    AppType,
    FiveTuple,
    HTTPHostExtractor,
    PacketParser,
    PcapReader,
    PcapWriter,
    SNIExtractor,
    app_type_from_string,
    app_type_to_string,
    parse_ip,
    sni_to_app_type,
)


def _configure_stdout() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")


@dataclass
class Flow:
    tuple: FiveTuple
    app_type: AppType = AppType.UNKNOWN
    sni: str = ""
    packets: int = 0
    bytes: int = 0
    blocked: bool = False


class BlockingRules:
    def __init__(self) -> None:
        self.blocked_ips: set[int] = set()
        self.blocked_apps: set[AppType] = set()
        self.blocked_domains: list[str] = []

    def block_ip(self, ip: str) -> None:
        self.blocked_ips.add(parse_ip(ip))
        print(f"[Rules] Blocked IP: {ip}")

    def block_app(self, app: str) -> None:
        resolved = app_type_from_string(app)
        if resolved is not None:
            self.blocked_apps.add(resolved)
            print(f"[Rules] Blocked app: {app}")
        else:
            print(f"[Rules] Unknown app: {app}", file=sys.stderr)

    def block_domain(self, domain: str) -> None:
        self.blocked_domains.append(domain)
        print(f"[Rules] Blocked domain: {domain}")

    def is_blocked(self, src_ip: int, app: AppType, sni: str) -> bool:
        if src_ip in self.blocked_ips:
            return True
        if app in self.blocked_apps:
            return True
        for dom in self.blocked_domains:
            if dom in sni:
                return True
        return False


def print_usage(prog: str) -> None:
    print(
        f"""
DPI Engine - Deep Packet Inspection System
==========================================

Usage: {prog} <input.pcap> <output.pcap> [options]

Options:
  --block-ip <ip>        Block traffic from source IP
  --block-app <app>      Block application (YouTube, Facebook, etc.)
  --block-domain <dom>   Block domain (substring match)

Example:
  {prog} capture.pcap filtered.pcap --block-app YouTube --block-ip 192.168.1.50
"""
    )


def main(argv: list[str] | None = None) -> int:
    _configure_stdout()
    args = sys.argv if argv is None else argv

    if len(args) < 3:
        print_usage(args[0])
        return 1

    input_file = args[1]
    output_file = args[2]
    rules = BlockingRules()

    i = 3
    while i < len(args):
        arg = args[i]
        if arg == "--block-ip" and i + 1 < len(args):
            i += 1
            rules.block_ip(args[i])
        elif arg == "--block-app" and i + 1 < len(args):
            i += 1
            rules.block_app(args[i])
        elif arg == "--block-domain" and i + 1 < len(args):
            i += 1
            rules.block_domain(args[i])
        i += 1

    print("")
    print("╔══════════════════════════════════════════════════════════════╗")
    print("║                    DPI ENGINE v1.0                            ║")
    print("╚══════════════════════════════════════════════════════════════╝\n")

    reader = PcapReader()
    if not reader.open(input_file):
        return 1

    writer = PcapWriter(output_file)
    if not writer.open():
        reader.close()
        return 1

    if reader.global_header is not None:
        writer.write_global_header(reader.global_header)

    flows: dict[FiveTuple, Flow] = {}
    total_packets = 0
    forwarded = 0
    dropped = 0
    app_stats: Counter[AppType] = Counter()

    print("[DPI] Processing packets...")

    for raw in reader:
        total_packets += 1
        parsed = PacketParser.parse(raw)
        if parsed is None:
            continue
        if not parsed.has_ip or (not parsed.has_tcp and not parsed.has_udp):
            continue

        five_tuple = FiveTuple(
            src_ip=parse_ip(parsed.src_ip),
            dst_ip=parse_ip(parsed.dest_ip),
            src_port=parsed.src_port,
            dst_port=parsed.dest_port,
            protocol=parsed.protocol,
        )

        flow = flows.get(five_tuple)
        if flow is None:
            flow = Flow(tuple=five_tuple)
            flows[five_tuple] = flow
        flow.packets += 1
        flow.bytes += len(raw.data)

        # TLS SNI extraction
        if (
            flow.app_type in (AppType.UNKNOWN, AppType.HTTPS)
            and not flow.sni
            and parsed.has_tcp
            and parsed.dest_port == 443
            and parsed.payload_length > 5
        ):
            sni = SNIExtractor.extract(parsed.payload_data)
            if sni:
                flow.sni = sni
                flow.app_type = sni_to_app_type(sni)

        # HTTP Host extraction
        if (
            flow.app_type in (AppType.UNKNOWN, AppType.HTTP)
            and not flow.sni
            and parsed.has_tcp
            and parsed.dest_port == 80
            and parsed.payload_length > 0
        ):
            host = HTTPHostExtractor.extract(parsed.payload_data)
            if host:
                flow.sni = host
                flow.app_type = sni_to_app_type(host)

        # DNS classification
        if flow.app_type == AppType.UNKNOWN and (parsed.dest_port == 53 or parsed.src_port == 53):
            flow.app_type = AppType.DNS

        # Port-based fallback
        if flow.app_type == AppType.UNKNOWN:
            if parsed.dest_port == 443:
                flow.app_type = AppType.HTTPS
            elif parsed.dest_port == 80:
                flow.app_type = AppType.HTTP

        # Check blocking rules
        if not flow.blocked:
            if rules.is_blocked(five_tuple.src_ip, flow.app_type, flow.sni):
                flow.blocked = True
                detail = f": {flow.sni}" if flow.sni else ""
                print(
                    f"[BLOCKED] {parsed.src_ip} -> {parsed.dest_ip}"
                    f" ({app_type_to_string(flow.app_type)}{detail})"
                )

        app_stats[flow.app_type] += 1

        if flow.blocked:
            dropped += 1
        else:
            forwarded += 1
            writer.write_packet(raw.data, raw.header.ts_sec, raw.header.ts_usec)

    reader.close()
    writer.close()

    print("")
    print("╔══════════════════════════════════════════════════════════════╗")
    print("║                      PROCESSING REPORT                       ║")
    print("╠══════════════════════════════════════════════════════════════╣")
    print(f"║ Total Packets:      {total_packets:>10}                             ║")
    print(f"║ Forwarded:          {forwarded:>10}                             ║")
    print(f"║ Dropped:            {dropped:>10}                             ║")
    print(f"║ Active Flows:       {len(flows):>10}                             ║")
    print("╠══════════════════════════════════════════════════════════════╣")
    print("║                    APPLICATION BREAKDOWN                     ║")
    print("╠══════════════════════════════════════════════════════════════╣")

    for app, count in app_stats.most_common():
        pct = (100.0 * count / total_packets) if total_packets > 0 else 0.0
        bar = "#" * int(pct / 5)
        print(f"║ {app_type_to_string(app):<15}{count:>8} {pct:>5.1f}% {bar:<20}  ║")

    print("╚══════════════════════════════════════════════════════════════╝")

    print("\n[Detected Applications/Domains]")
    unique_snis = {flow.sni: flow.app_type for flow in flows.values() if flow.sni}
    for sni, app in unique_snis.items():
        print(f"  - {sni} -> {app_type_to_string(app)}")

    print(f"\nOutput written to: {output_file}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
