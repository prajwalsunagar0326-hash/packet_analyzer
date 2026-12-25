#!/usr/bin/env python3
"""Multi-threaded DPI Engine v2.0 (standalone Reader -> LB -> FP -> Output CLI)."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import sys
import threading
import time
from typing import Optional

from dpi import (
    AppType,
    FiveTuple,
    HTTPHostExtractor,
    PacketParser,
    PcapReader,
    PcapWriter,
    SNIExtractor,
    ThreadSafeQueue,
    app_type_from_string,
    app_type_to_string,
    five_tuple_hash,
    parse_ip,
    sni_to_app_type,
)


def _configure_stdout() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")


@dataclass
class Packet:
    id: int
    ts_sec: int
    ts_usec: int
    tuple: FiveTuple
    data: bytes
    tcp_flags: int
    payload_offset: int
    payload_length: int

    @property
    def payload(self) -> bytes:
        if self.payload_length <= 0 or self.payload_offset >= len(self.data):
            return b""
        return self.data[self.payload_offset : self.payload_offset + self.payload_length]


@dataclass
class FlowEntry:
    tuple: FiveTuple
    app_type: AppType = AppType.UNKNOWN
    sni: str = ""
    packets: int = 0
    bytes: int = 0
    blocked: bool = False
    classified: bool = False


class Rules:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._blocked_ips: set[int] = set()
        self._blocked_apps: set[AppType] = set()
        self._blocked_domains: list[str] = []

    def block_ip(self, ip: str) -> None:
        with self._lock:
            self._blocked_ips.add(parse_ip(ip))
        print(f"[Rules] Blocked IP: {ip}")

    def block_app(self, app: str) -> None:
        resolved = app_type_from_string(app)
        if resolved is None:
            print(f"[Rules] Unknown app: {app}", file=sys.stderr)
            return
        with self._lock:
            self._blocked_apps.add(resolved)
        print(f"[Rules] Blocked app: {app}")

    def block_domain(self, domain: str) -> None:
        with self._lock:
            self._blocked_domains.append(domain)
        print(f"[Rules] Blocked domain: {domain}")

    def is_blocked(self, src_ip: int, app: AppType, sni: str) -> bool:
        with self._lock:
            if src_ip in self._blocked_ips:
                return True
            if app in self._blocked_apps:
                return True
            for dom in self._blocked_domains:
                if dom in sni:
                    return True
            return False


class Stats:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.total_packets = 0
        self.total_bytes = 0
        self.forwarded = 0
        self.dropped = 0
        self.tcp_packets = 0
        self.udp_packets = 0
        self.app_counts: Counter[AppType] = Counter()
        self.detected_snis: dict[str, AppType] = {}

    def record_input(self, byte_count: int, is_tcp: bool, is_udp: bool) -> None:
        with self._lock:
            self.total_packets += 1
            self.total_bytes += byte_count
            if is_tcp:
                self.tcp_packets += 1
            elif is_udp:
                self.udp_packets += 1

    def record_app(self, app: AppType, sni: str) -> None:
        with self._lock:
            self.app_counts[app] += 1
            if sni:
                self.detected_snis[sni] = app

    def inc_forwarded(self) -> None:
        with self._lock:
            self.forwarded += 1

    def inc_dropped(self) -> None:
        with self._lock:
            self.dropped += 1


class FastPath:
    def __init__(
        self,
        fp_id: int,
        rules: Rules,
        stats: Stats,
        output_queue: ThreadSafeQueue[Packet],
    ) -> None:
        self._id = fp_id
        self._rules = rules
        self._stats = stats
        self._output_queue = output_queue
        self._input_queue: ThreadSafeQueue[Packet] = ThreadSafeQueue(10000)
        self._flows: dict[FiveTuple, FlowEntry] = {}
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self.processed = 0

    def start(self) -> None:
        self._running = True
        self._thread = threading.Thread(target=self._run, name=f"MT-FP{self._id}", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._running = False
        self._input_queue.shutdown()
        if self._thread is not None:
            self._thread.join()
            self._thread = None

    @property
    def queue(self) -> ThreadSafeQueue[Packet]:
        return self._input_queue

    def _run(self) -> None:
        while self._running or not self._input_queue.empty():
            pkt = self._input_queue.pop_with_timeout(100)
            if pkt is None:
                continue

            self.processed += 1
            flow = self._flows.get(pkt.tuple)
            if flow is None:
                flow = FlowEntry(tuple=pkt.tuple)
                self._flows[pkt.tuple] = flow
            flow.packets += 1
            flow.bytes += len(pkt.data)

            if not flow.classified:
                self._classify_flow(pkt, flow)

            if not flow.blocked:
                flow.blocked = self._rules.is_blocked(pkt.tuple.src_ip, flow.app_type, flow.sni)

            self._stats.record_app(flow.app_type, flow.sni)

            if flow.blocked:
                self._stats.inc_dropped()
            else:
                self._stats.inc_forwarded()
                self._output_queue.push(pkt)

    @staticmethod
    def _classify_flow(pkt: Packet, flow: FlowEntry) -> None:
        # TLS SNI extraction
        if pkt.tuple.dst_port == 443 and pkt.payload_length > 5:
            sni = SNIExtractor.extract(pkt.payload)
            if sni:
                flow.sni = sni
                flow.app_type = sni_to_app_type(sni)
                flow.classified = True
                return

        # HTTP Host extraction
        if pkt.tuple.dst_port == 80 and pkt.payload_length > 10:
            host = HTTPHostExtractor.extract(pkt.payload)
            if host:
                flow.sni = host
                flow.app_type = sni_to_app_type(host)
                flow.classified = True
                return

        # DNS
        if pkt.tuple.dst_port == 53 or pkt.tuple.src_port == 53:
            flow.app_type = AppType.DNS
            flow.classified = True
            return

        # Port-based fallback (keep unclassified so SNI on later packet still runs)
        if pkt.tuple.dst_port == 443:
            flow.app_type = AppType.HTTPS
        elif pkt.tuple.dst_port == 80:
            flow.app_type = AppType.HTTP


class LoadBalancer:
    def __init__(self, lb_id: int, fps: list[FastPath]) -> None:
        self._id = lb_id
        self._fps = fps
        self._input_queue: ThreadSafeQueue[Packet] = ThreadSafeQueue(10000)
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self.dispatched = 0

    def start(self) -> None:
        self._running = True
        self._thread = threading.Thread(target=self._run, name=f"MT-LB{self._id}", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._running = False
        self._input_queue.shutdown()
        if self._thread is not None:
            self._thread.join()
            self._thread = None

    @property
    def queue(self) -> ThreadSafeQueue[Packet]:
        return self._input_queue

    def _run(self) -> None:
        while self._running or not self._input_queue.empty():
            pkt = self._input_queue.pop_with_timeout(100)
            if pkt is None:
                continue
            # Mix hash before second-level modulo so LB and FP selections are independent
            h = five_tuple_hash(pkt.tuple)
            h = ((h ^ (h >> 16)) * 0x45D9F3B) & 0xFFFFFFFFFFFFFFFF
            h ^= h >> 16
            fp_idx = h % len(self._fps)
            self._fps[fp_idx].queue.push(pkt)
            self.dispatched += 1


class DPIEngineV2:
    def __init__(self, num_lbs: int = 2, fps_per_lb: int = 2) -> None:
        self._num_lbs = num_lbs
        self._fps_per_lb = fps_per_lb
        total_fps = num_lbs * fps_per_lb

        self._rules = Rules()
        self._stats = Stats()
        self._output_queue: ThreadSafeQueue[Packet] = ThreadSafeQueue(10000)

        print("")
        print("╔══════════════════════════════════════════════════════════════╗")
        print("║              DPI ENGINE v2.0 (Multi-threaded)                 ║")
        print("╠══════════════════════════════════════════════════════════════╣")
        print(
            f"║ Load Balancers: {num_lbs:>2}    FPs per LB: {fps_per_lb:>2}    "
            f"Total FPs: {total_fps:>2}     ║"
        )
        print("╚══════════════════════════════════════════════════════════════╝\n")

        self._fps = [
            FastPath(i, self._rules, self._stats, self._output_queue)
            for i in range(total_fps)
        ]
        self._lbs = [
            LoadBalancer(
                lb_id,
                self._fps[lb_id * fps_per_lb : (lb_id + 1) * fps_per_lb],
            )
            for lb_id in range(num_lbs)
        ]

    def block_ip(self, ip: str) -> None:
        self._rules.block_ip(ip)

    def block_app(self, app: str) -> None:
        self._rules.block_app(app)

    def block_domain(self, domain: str) -> None:
        self._rules.block_domain(domain)

    def process(self, input_file: str, output_file: str) -> bool:
        reader = PcapReader()
        if not reader.open(input_file):
            return False

        writer = PcapWriter(output_file)
        if not writer.open():
            reader.close()
            return False

        if reader.global_header is not None:
            writer.write_global_header(reader.global_header)

        for fp in self._fps:
            fp.start()
        for lb in self._lbs:
            lb.start()

        output_running = True

        def _output_loop() -> None:
            while output_running or not self._output_queue.empty():
                pkt = self._output_queue.pop_with_timeout(50)
                if pkt is not None:
                    writer.write_packet(pkt.data, pkt.ts_sec, pkt.ts_usec)

        output_thread = threading.Thread(target=_output_loop, name="MT-Output", daemon=True)
        output_thread.start()

        print("[Reader] Processing packets...")
        pkt_id = 0

        for raw in reader:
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

            pkt = Packet(
                id=pkt_id,
                ts_sec=raw.header.ts_sec,
                ts_usec=raw.header.ts_usec,
                tuple=five_tuple,
                data=raw.data,
                tcp_flags=parsed.tcp_flags,
                payload_offset=parsed.payload_offset,
                payload_length=parsed.payload_length,
            )
            pkt_id += 1

            self._stats.record_input(len(pkt.data), parsed.has_tcp, parsed.has_udp)

            lb_idx = five_tuple_hash(pkt.tuple) % len(self._lbs)
            self._lbs[lb_idx].queue.push(pkt)

        print(f"[Reader] Done reading {pkt_id} packets")
        reader.close()

        # Drain pipeline queues deterministically
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if (
                all(lb.queue.empty() for lb in self._lbs)
                and all(fp.queue.empty() for fp in self._fps)
                and self._output_queue.empty()
            ):
                break
            time.sleep(0.02)
        time.sleep(0.05)

        for lb in self._lbs:
            lb.stop()
        for fp in self._fps:
            fp.stop()

        output_running = False
        self._output_queue.shutdown()
        output_thread.join()
        writer.close()

        self._print_report()
        return True

    def _print_report(self) -> None:
        s = self._stats
        print("")
        print("╔══════════════════════════════════════════════════════════════╗")
        print("║                      PROCESSING REPORT                        ║")
        print("╠══════════════════════════════════════════════════════════════╣")
        print(f"║ Total Packets:      {s.total_packets:>12}                           ║")
        print(f"║ Total Bytes:        {s.total_bytes:>12}                           ║")
        print(f"║ TCP Packets:        {s.tcp_packets:>12}                           ║")
        print(f"║ UDP Packets:        {s.udp_packets:>12}                           ║")
        print("╠══════════════════════════════════════════════════════════════╣")
        print(f"║ Forwarded:          {s.forwarded:>12}                           ║")
        print(f"║ Dropped:            {s.dropped:>12}                           ║")
        print("╠══════════════════════════════════════════════════════════════╣")
        print("║ THREAD STATISTICS                                             ║")
        for i, lb in enumerate(self._lbs):
            print(f"║   LB{i} dispatched:   {lb.dispatched:>12}                           ║")
        for i, fp in enumerate(self._fps):
            print(f"║   FP{i} processed:    {fp.processed:>12}                           ║")
        print("╠══════════════════════════════════════════════════════════════╣")
        print("║                   APPLICATION BREAKDOWN                       ║")
        print("╠══════════════════════════════════════════════════════════════╣")

        total = s.total_packets
        for app, count in s.app_counts.most_common():
            pct = (100.0 * count / total) if total > 0 else 0.0
            bar = "#" * int(pct / 5)
            print(f"║ {app_type_to_string(app):<15}{count:>8} {pct:>5.1f}% {bar:<20}  ║")

        print("╚══════════════════════════════════════════════════════════════╝")

        if s.detected_snis:
            print("\n[Detected Domains/SNIs]")
            for sni, app in s.detected_snis.items():
                print(f"  - {sni} -> {app_type_to_string(app)}")


def print_usage(prog: str) -> None:
    print(
        f"""
DPI Engine v2.0 - Multi-threaded Deep Packet Inspection
========================================================

Usage: {prog} <input.pcap> <output.pcap> [options]

Options:
  --block-ip <ip>        Block source IP
  --block-app <app>      Block application (YouTube, Facebook, etc.)
  --block-domain <dom>   Block domain (substring match)
  --lbs <n>              Number of load balancer threads (default: 2)
  --fps <n>              FP threads per LB (default: 2)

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
    num_lbs = 2
    fps_per_lb = 2
    block_ips: list[str] = []
    block_apps: list[str] = []
    block_domains: list[str] = []

    i = 3
    while i < len(args):
        arg = args[i]
        if arg == "--block-ip" and i + 1 < len(args):
            i += 1
            block_ips.append(args[i])
        elif arg == "--block-app" and i + 1 < len(args):
            i += 1
            block_apps.append(args[i])
        elif arg == "--block-domain" and i + 1 < len(args):
            i += 1
            block_domains.append(args[i])
        elif arg == "--lbs" and i + 1 < len(args):
            i += 1
            num_lbs = int(args[i])
        elif arg == "--fps" and i + 1 < len(args):
            i += 1
            fps_per_lb = int(args[i])
        i += 1

    engine = DPIEngineV2(num_lbs=num_lbs, fps_per_lb=fps_per_lb)
    for ip in block_ips:
        engine.block_ip(ip)
    for app in block_apps:
        engine.block_app(app)
    for dom in block_domains:
        engine.block_domain(dom)

    if not engine.process(input_file, output_file):
        return 1

    print(f"\nOutput written to: {output_file}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
