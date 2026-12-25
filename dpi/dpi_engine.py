"""Main multi-threaded DPI Engine orchestrator."""

from __future__ import annotations

from dataclasses import dataclass
import sys
import threading
import time
from typing import Optional

from .connection_tracker import GlobalConnectionTable
from .fast_path import FPManager
from .load_balancer import LBManager
from .packet_parser import PacketParser, ParsedPacket
from .pcap_reader import PcapGlobalHeader, PcapReader, PcapWriter, RawPacket
from .rule_manager import RuleManager
from .thread_safe_queue import ThreadSafeQueue
from .types import (
    AppType,
    DPIStats,
    FiveTuple,
    PacketAction,
    PacketJob,
    app_type_from_string,
    parse_ip,
)


@dataclass
class DPIEngineConfig:
    """Configuration for DPIEngine."""

    num_load_balancers: int = 2
    fps_per_lb: int = 2
    queue_size: int = 10000
    rules_file: str = ""
    verbose: bool = False


class DPIEngine:
    """Orchestrates Reader -> Load Balancers -> Fast Path Processors -> Output Writer."""

    def __init__(self, config: Optional[DPIEngineConfig] = None) -> None:
        self._config = config if config is not None else DPIEngineConfig()
        self._rule_manager: Optional[RuleManager] = None
        self._global_conn_table: Optional[GlobalConnectionTable] = None
        self._fp_manager: Optional[FPManager] = None
        self._lb_manager: Optional[LBManager] = None

        self._output_queue: ThreadSafeQueue[PacketJob] = ThreadSafeQueue(
            max_size=self._config.queue_size
        )
        self._output_writer: Optional[PcapWriter] = None
        self._output_lock = threading.Lock()
        self._output_thread: Optional[threading.Thread] = None
        self._reader_thread: Optional[threading.Thread] = None

        self._stats = DPIStats()
        self._running = False
        self._processing_complete = False

        total_fps = self._config.num_load_balancers * self._config.fps_per_lb
        print("")
        print("╔══════════════════════════════════════════════════════════════╗")
        print("║                    DPI ENGINE v1.0                            ║")
        print("║               Deep Packet Inspection System                   ║")
        print("╠══════════════════════════════════════════════════════════════╣")
        print("║ Configuration:                                                ║")
        print(f"║   Load Balancers:    {self._config.num_load_balancers:>3}                                       ║")
        print(f"║   FPs per LB:        {self._config.fps_per_lb:>3}                                       ║")
        print(f"║   Total FP threads:  {total_fps:>3}                                       ║")
        print("╚══════════════════════════════════════════════════════════════╝")

    def initialize(self) -> bool:
        self._rule_manager = RuleManager()

        if self._config.rules_file:
            self._rule_manager.load_rules(self._config.rules_file)

        total_fps = self._config.num_load_balancers * self._config.fps_per_lb
        self._fp_manager = FPManager(
            total_fps,
            self._rule_manager,
            self._handle_output,
            queue_size=self._config.queue_size,
        )
        self._lb_manager = LBManager(
            self._config.num_load_balancers,
            self._config.fps_per_lb,
            self._fp_manager.get_queue_list(),
            queue_size=self._config.queue_size,
        )
        self._global_conn_table = GlobalConnectionTable(total_fps)
        for i in range(total_fps):
            self._global_conn_table.register_tracker(
                i, self._fp_manager.get_fp(i).connection_tracker
            )

        print("[DPIEngine] Initialized successfully")
        return True

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._processing_complete = False

        self._output_thread = threading.Thread(
            target=self._output_thread_func, name="OutputWriter", daemon=True
        )
        self._output_thread.start()

        if self._fp_manager is not None:
            self._fp_manager.start_all()
        if self._lb_manager is not None:
            self._lb_manager.start_all()

        print("[DPIEngine] All threads started")

    def stop(self) -> None:
        if not self._running:
            return
        self._running = False

        # Stop in pipeline order so in-flight packets drain cleanly
        if self._lb_manager is not None:
            self._lb_manager.stop_all()
        if self._fp_manager is not None:
            self._fp_manager.stop_all()

        self._output_queue.shutdown()
        if self._output_thread is not None:
            self._output_thread.join()
            self._output_thread = None

        print("[DPIEngine] All threads stopped")

    def wait_for_completion(self) -> None:
        if self._reader_thread is not None:
            self._reader_thread.join()
            self._reader_thread = None

        # Wait deterministically until pipeline queues are drained
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            lbs_empty = self._lb_manager.all_queues_empty() if self._lb_manager else True
            fps_empty = self._fp_manager.all_queues_empty() if self._fp_manager else True
            out_empty = self._output_queue.empty()
            if lbs_empty and fps_empty and out_empty:
                break
            time.sleep(0.02)

        # Short settle pause for items currently mid-callback
        time.sleep(0.1)
        self._processing_complete = True

    def process_file(self, input_file: str, output_file: str) -> bool:
        print(f"\n[DPIEngine] Processing: {input_file}")
        print(f"[DPIEngine] Output to:  {output_file}\n")

        if self._rule_manager is None:
            if not self.initialize():
                return False

        self._output_writer = PcapWriter(output_file)
        if not self._output_writer.open():
            print("[DPIEngine] Error: Cannot open output file", file=sys.stderr)
            return False

        self.start()

        self._reader_thread = threading.Thread(
            target=self._reader_thread_func,
            args=(input_file,),
            name="Reader",
            daemon=True,
        )
        self._reader_thread.start()

        self.wait_for_completion()
        self.stop()

        with self._output_lock:
            self._output_writer.close()

        print(self.generate_report())
        if self._fp_manager is not None:
            print(self._fp_manager.generate_classification_report())

        return True

    def _reader_thread_func(self, input_file: str) -> None:
        reader = PcapReader()
        if not reader.open(input_file):
            print("[Reader] Error: Cannot open input file", file=sys.stderr)
            return

        if reader.global_header is not None:
            self._write_output_header(reader.global_header)

        print("[Reader] Starting packet processing...")
        packet_id = 0

        for raw in reader:
            parsed = PacketParser.parse(raw)
            if parsed is None:
                continue
            if not parsed.has_ip or (not parsed.has_tcp and not parsed.has_udp):
                continue

            job = self._create_packet_job(raw, parsed, packet_id)
            packet_id += 1

            self._stats.inc_total(len(raw.data), parsed.has_tcp, parsed.has_udp)

            if self._lb_manager is not None:
                lb = self._lb_manager.get_lb_for_packet(job.tuple)
                lb.input_queue.push(job)

        print(f"[Reader] Finished reading {packet_id} packets")
        reader.close()

    @staticmethod
    def _create_packet_job(
        raw: RawPacket, parsed: ParsedPacket, packet_id: int
    ) -> PacketJob:
        five_tuple = FiveTuple(
            src_ip=parse_ip(parsed.src_ip),
            dst_ip=parse_ip(parsed.dest_ip),
            src_port=parsed.src_port,
            dst_port=parsed.dest_port,
            protocol=parsed.protocol,
        )
        return PacketJob(
            packet_id=packet_id,
            tuple=five_tuple,
            data=raw.data,
            ts_sec=raw.header.ts_sec,
            ts_usec=raw.header.ts_usec,
            eth_offset=0,
            ip_offset=parsed.ip_offset,
            transport_offset=parsed.transport_offset,
            payload_offset=parsed.payload_offset,
            payload_length=parsed.payload_length,
            tcp_flags=parsed.tcp_flags,
        )

    def _output_thread_func(self) -> None:
        while self._running or not self._output_queue.empty():
            job = self._output_queue.pop_with_timeout(100)
            if job is not None:
                self._write_output_packet(job)

    def _handle_output(self, job: PacketJob, action: PacketAction) -> None:
        if action == PacketAction.DROP:
            self._stats.inc_dropped()
            return
        self._stats.inc_forwarded()
        self._output_queue.push(job)

    def _write_output_header(self, header: PcapGlobalHeader) -> bool:
        with self._output_lock:
            if self._output_writer is None or not self._output_writer.is_open:
                return False
            return self._output_writer.write_global_header(header)

    def _write_output_packet(self, job: PacketJob) -> None:
        with self._output_lock:
            if self._output_writer is None or not self._output_writer.is_open:
                return
            self._output_writer.write_packet(job.data, job.ts_sec, job.ts_usec)

    # ========== Rule Management API ==========

    def block_ip(self, ip: str) -> None:
        if self._rule_manager is not None:
            self._rule_manager.block_ip(ip)

    def unblock_ip(self, ip: str) -> None:
        if self._rule_manager is not None:
            self._rule_manager.unblock_ip(ip)

    def block_app(self, app: AppType | str) -> None:
        if self._rule_manager is None:
            return
        if isinstance(app, AppType):
            self._rule_manager.block_app(app)
            return
        resolved = app_type_from_string(app)
        if resolved is not None:
            self._rule_manager.block_app(resolved)
        else:
            print(f"[DPIEngine] Unknown app: {app}", file=sys.stderr)

    def unblock_app(self, app: AppType | str) -> None:
        if self._rule_manager is None:
            return
        if isinstance(app, AppType):
            self._rule_manager.unblock_app(app)
            return
        resolved = app_type_from_string(app)
        if resolved is not None:
            self._rule_manager.unblock_app(resolved)

    def block_domain(self, domain: str) -> None:
        if self._rule_manager is not None:
            self._rule_manager.block_domain(domain)

    def unblock_domain(self, domain: str) -> None:
        if self._rule_manager is not None:
            self._rule_manager.unblock_domain(domain)

    def load_rules(self, filename: str) -> bool:
        if self._rule_manager is not None:
            return self._rule_manager.load_rules(filename)
        return False

    def save_rules(self, filename: str) -> bool:
        if self._rule_manager is not None:
            return self._rule_manager.save_rules(filename)
        return False

    # ========== Reporting ==========

    def generate_report(self) -> str:
        snap = self._stats.snapshot()
        lines = [
            "",
            "╔══════════════════════════════════════════════════════════════╗",
            "║                    DPI ENGINE STATISTICS                      ║",
            "╠══════════════════════════════════════════════════════════════╣",
            "║ PACKET STATISTICS                                             ║",
            f"║   Total Packets:      {snap['total_packets']:>12}                        ║",
            f"║   Total Bytes:        {snap['total_bytes']:>12}                        ║",
            f"║   TCP Packets:        {snap['tcp_packets']:>12}                        ║",
            f"║   UDP Packets:        {snap['udp_packets']:>12}                        ║",
            "╠══════════════════════════════════════════════════════════════╣",
            "║ FILTERING STATISTICS                                          ║",
            f"║   Forwarded:          {snap['forwarded_packets']:>12}                        ║",
            f"║   Dropped/Blocked:    {snap['dropped_packets']:>12}                        ║",
        ]

        if snap["total_packets"] > 0:
            drop_rate = 100.0 * snap["dropped_packets"] / snap["total_packets"]
            lines.append(f"║   Drop Rate:          {drop_rate:>11.2f}%                        ║")

        if self._lb_manager is not None:
            lb_stats = self._lb_manager.get_aggregated_stats()
            lines.extend(
                [
                    "╠══════════════════════════════════════════════════════════════╣",
                    "║ LOAD BALANCER STATISTICS                                      ║",
                    f"║   LB Received:        {lb_stats['total_received']:>12}                        ║",
                    f"║   LB Dispatched:      {lb_stats['total_dispatched']:>12}                        ║",
                ]
            )

        if self._fp_manager is not None:
            fp_stats = self._fp_manager.get_aggregated_stats()
            lines.extend(
                [
                    "╠══════════════════════════════════════════════════════════════╣",
                    "║ FAST PATH STATISTICS                                          ║",
                    f"║   FP Processed:       {fp_stats['total_processed']:>12}                        ║",
                    f"║   FP Forwarded:       {fp_stats['total_forwarded']:>12}                        ║",
                    f"║   FP Dropped:         {fp_stats['total_dropped']:>12}                        ║",
                    f"║   Active Connections: {fp_stats['total_connections']:>12}                        ║",
                ]
            )

        if self._rule_manager is not None:
            r_stats = self._rule_manager.get_stats()
            lines.extend(
                [
                    "╠══════════════════════════════════════════════════════════════╣",
                    "║ BLOCKING RULES                                                ║",
                    f"║   Blocked IPs:        {r_stats['blocked_ips']:>12}                        ║",
                    f"║   Blocked Apps:       {r_stats['blocked_apps']:>12}                        ║",
                    f"║   Blocked Domains:    {r_stats['blocked_domains']:>12}                        ║",
                    f"║   Blocked Ports:      {r_stats['blocked_ports']:>12}                        ║",
                ]
            )

        lines.append("╚══════════════════════════════════════════════════════════════╝\n")
        return "\n".join(lines)

    def generate_classification_report(self) -> str:
        if self._fp_manager is not None:
            return self._fp_manager.generate_classification_report()
        return ""

    @property
    def stats(self) -> DPIStats:
        return self._stats

    @property
    def rule_manager(self) -> Optional[RuleManager]:
        return self._rule_manager

    @property
    def global_connection_table(self) -> Optional[GlobalConnectionTable]:
        return self._global_conn_table

    @property
    def config(self) -> DPIEngineConfig:
        return self._config

    @property
    def is_running(self) -> bool:
        return self._running

    def print_status(self) -> None:
        snap = self._stats.snapshot()
        print("\n--- Live Status ---")
        print(
            f"Packets: {snap['total_packets']}"
            f" | Forwarded: {snap['forwarded_packets']}"
            f" | Dropped: {snap['dropped_packets']}"
        )
        if self._fp_manager is not None:
            fp_stats = self._fp_manager.get_aggregated_stats()
            print(f"Connections: {fp_stats['total_connections']}")
