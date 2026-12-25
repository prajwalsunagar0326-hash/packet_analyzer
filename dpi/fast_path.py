"""Fast Path Processor threads performing connection tracking, DPI, and filtering."""

from __future__ import annotations

from collections import Counter
import threading
from typing import Callable, Optional

from .connection_tracker import ConnectionTracker
from .rule_manager import BlockReasonType, RuleManager
from .sni_extractor import DNSExtractor, HTTPHostExtractor, SNIExtractor
from .thread_safe_queue import ThreadSafeQueue
from .types import (
    AppType,
    Connection,
    ConnectionState,
    PacketAction,
    PacketJob,
    app_type_to_string,
    sni_to_app_type,
)

PacketOutputCallback = Callable[[PacketJob, PacketAction], None]


class FastPathProcessor:
    """Worker thread that inspects payloads, tracks flows, and enforces rules."""

    def __init__(
        self,
        fp_id: int,
        rule_manager: Optional[RuleManager],
        output_callback: Optional[PacketOutputCallback],
        queue_size: int = 10000,
    ) -> None:
        self._fp_id = fp_id
        self._input_queue: ThreadSafeQueue[PacketJob] = ThreadSafeQueue(max_size=queue_size)
        self._conn_tracker = ConnectionTracker(fp_id)
        self._rule_manager = rule_manager
        self._output_callback = output_callback

        self._stats_lock = threading.Lock()
        self._packets_processed = 0
        self._packets_forwarded = 0
        self._packets_dropped = 0
        self._sni_extractions = 0
        self._classification_hits = 0

        self._running = False
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(target=self._run, name=f"FP{self._fp_id}", daemon=True)
        self._thread.start()
        print(f"[FP{self._fp_id}] Started")

    def stop(self) -> None:
        if not self._running:
            return
        self._running = False
        self._input_queue.shutdown()
        if self._thread is not None:
            self._thread.join()
            self._thread = None
        with self._stats_lock:
            processed = self._packets_processed
        print(f"[FP{self._fp_id}] Stopped (processed {processed} packets)")

    def _run(self) -> None:
        while self._running or not self._input_queue.empty():
            job = self._input_queue.pop_with_timeout(100)
            if job is None:
                if self._running:
                    self._conn_tracker.cleanup_stale(300.0)
                continue

            action = self._process_packet(job)

            if self._output_callback is not None:
                self._output_callback(job, action)

            with self._stats_lock:
                self._packets_processed += 1
                if action == PacketAction.DROP:
                    self._packets_dropped += 1
                else:
                    self._packets_forwarded += 1

    def _process_packet(self, job: PacketJob) -> PacketAction:
        conn = self._conn_tracker.get_or_create_connection(job.tuple)
        self._conn_tracker.update_connection(conn, len(job.data), is_outbound=True)

        if job.tuple.protocol == 6:  # TCP
            self._update_tcp_state(conn, job.tcp_flags)

        if conn.state == ConnectionState.BLOCKED:
            return PacketAction.DROP

        if conn.state != ConnectionState.CLASSIFIED and job.payload_length > 0:
            self._inspect_payload(job, conn)

        return self._check_rules(job, conn)

    def _inspect_payload(self, job: PacketJob, conn: Connection) -> None:
        if job.payload_length == 0 or job.payload_offset >= len(job.data):
            return

        payload = job.payload_data

        # TLS SNI extraction
        if self._try_extract_sni(job, payload, conn):
            return

        # HTTP Host extraction
        if self._try_extract_http_host(job, payload, conn):
            return

        # DNS query extraction
        if job.tuple.dst_port == 53 or job.tuple.src_port == 53:
            domain = DNSExtractor.extract_query(payload)
            if domain:
                self._conn_tracker.classify_connection(conn, AppType.DNS, domain)
                return

        # Port-based fallback
        if job.tuple.dst_port == 80:
            self._conn_tracker.classify_connection(conn, AppType.HTTP, "")
        elif job.tuple.dst_port == 443:
            self._conn_tracker.classify_connection(conn, AppType.HTTPS, "")

    def _try_extract_sni(self, job: PacketJob, payload: bytes, conn: Connection) -> bool:
        if job.tuple.dst_port != 443 and job.payload_length < 50:
            return False
        if not payload:
            return False

        sni = SNIExtractor.extract(payload)
        if sni:
            app = sni_to_app_type(sni)
            self._conn_tracker.classify_connection(conn, app, sni)
            with self._stats_lock:
                self._sni_extractions += 1
                if app not in (AppType.UNKNOWN, AppType.HTTPS):
                    self._classification_hits += 1
            return True
        return False

    def _try_extract_http_host(self, job: PacketJob, payload: bytes, conn: Connection) -> bool:
        if job.tuple.dst_port != 80:
            return False
        if not payload:
            return False

        host = HTTPHostExtractor.extract(payload)
        if host:
            app = sni_to_app_type(host)
            self._conn_tracker.classify_connection(conn, app, host)
            with self._stats_lock:
                if app not in (AppType.UNKNOWN, AppType.HTTP):
                    self._classification_hits += 1
            return True
        return False

    def _check_rules(self, job: PacketJob, conn: Connection) -> PacketAction:
        if self._rule_manager is None:
            return PacketAction.FORWARD

        reason = self._rule_manager.should_block(
            job.tuple.src_ip,
            job.tuple.dst_port,
            conn.app_type,
            conn.sni,
        )

        if reason is not None:
            label = {
                BlockReasonType.IP: "IP",
                BlockReasonType.APP: "App",
                BlockReasonType.DOMAIN: "Domain",
                BlockReasonType.PORT: "Port",
            }[reason.type]
            print(f"[FP{self._fp_id}] BLOCKED packet: {label} {reason.detail}")
            self._conn_tracker.block_connection(conn)
            return PacketAction.DROP

        return PacketAction.FORWARD

    @staticmethod
    def _update_tcp_state(conn: Connection, tcp_flags: int) -> None:
        syn = 0x02
        ack = 0x10
        fin = 0x01
        rst = 0x04

        if tcp_flags & syn:
            if tcp_flags & ack:
                conn.syn_ack_seen = True
            else:
                conn.syn_seen = True

        if conn.syn_seen and conn.syn_ack_seen and (tcp_flags & ack):
            if conn.state == ConnectionState.NEW:
                conn.state = ConnectionState.ESTABLISHED

        if tcp_flags & fin:
            conn.fin_seen = True

        if tcp_flags & rst:
            conn.state = ConnectionState.CLOSED

        if conn.fin_seen and (tcp_flags & ack):
            conn.state = ConnectionState.CLOSED

    @property
    def input_queue(self) -> ThreadSafeQueue[PacketJob]:
        return self._input_queue

    @property
    def connection_tracker(self) -> ConnectionTracker:
        return self._conn_tracker

    @property
    def fp_id(self) -> int:
        return self._fp_id

    @property
    def is_running(self) -> bool:
        return self._running

    def get_stats(self) -> dict[str, int]:
        with self._stats_lock:
            return {
                "packets_processed": self._packets_processed,
                "packets_forwarded": self._packets_forwarded,
                "packets_dropped": self._packets_dropped,
                "connections_tracked": self._conn_tracker.get_active_count(),
                "sni_extractions": self._sni_extractions,
                "classification_hits": self._classification_hits,
            }


class FPManager:
    """Creates and manages multiple FastPathProcessor threads."""

    def __init__(
        self,
        num_fps: int,
        rule_manager: Optional[RuleManager],
        output_callback: Optional[PacketOutputCallback],
        queue_size: int = 10000,
    ) -> None:
        self._fps = [
            FastPathProcessor(i, rule_manager, output_callback, queue_size=queue_size)
            for i in range(num_fps)
        ]
        print(f"[FPManager] Created {num_fps} fast path processors")

    def start_all(self) -> None:
        for fp in self._fps:
            fp.start()

    def stop_all(self) -> None:
        for fp in self._fps:
            fp.stop()

    def get_fp(self, fp_id: int) -> FastPathProcessor:
        return self._fps[fp_id]

    def get_fp_queue(self, fp_id: int) -> ThreadSafeQueue[PacketJob]:
        return self._fps[fp_id].input_queue

    def get_queue_list(self) -> list[ThreadSafeQueue[PacketJob]]:
        return [fp.input_queue for fp in self._fps]

    @property
    def num_fps(self) -> int:
        return len(self._fps)

    def all_queues_empty(self) -> bool:
        return all(fp.input_queue.empty() for fp in self._fps)

    def get_aggregated_stats(self) -> dict[str, int]:
        total_processed = 0
        total_forwarded = 0
        total_dropped = 0
        total_connections = 0
        for fp in self._fps:
            s = fp.get_stats()
            total_processed += s["packets_processed"]
            total_forwarded += s["packets_forwarded"]
            total_dropped += s["packets_dropped"]
            total_connections += s["connections_tracked"]
        return {
            "total_processed": total_processed,
            "total_forwarded": total_forwarded,
            "total_dropped": total_dropped,
            "total_connections": total_connections,
        }

    def generate_classification_report(self) -> str:
        app_counts: Counter[AppType] = Counter()
        total_classified = 0
        total_unknown = 0

        for fp in self._fps:
            for conn in fp.connection_tracker.get_all_connections():
                app_counts[conn.app_type] += 1
                if conn.app_type == AppType.UNKNOWN:
                    total_unknown += 1
                else:
                    total_classified += 1

        total = total_classified + total_unknown
        classified_pct = (100.0 * total_classified / total) if total > 0 else 0.0
        unknown_pct = (100.0 * total_unknown / total) if total > 0 else 0.0

        lines = [
            "",
            "╔══════════════════════════════════════════════════════════════╗",
            "║                 APPLICATION CLASSIFICATION REPORT             ║",
            "╠══════════════════════════════════════════════════════════════╣",
            f"║ Total Connections:    {total:>10}                           ║",
            f"║ Classified:           {total_classified:>10} ({classified_pct:.1f}%)                  ║",
            f"║ Unidentified:         {total_unknown:>10} ({unknown_pct:.1f}%)                  ║",
            "╠══════════════════════════════════════════════════════════════╣",
            "║                    APPLICATION DISTRIBUTION                   ║",
            "╠══════════════════════════════════════════════════════════════╣",
        ]

        for app, count in app_counts.most_common():
            pct = (100.0 * count / total) if total > 0 else 0.0
            bar = "#" * int(pct / 5)
            lines.append(
                f"║ {app_type_to_string(app):<15}{count:>8} {pct:>5.1f}% {bar:<20}   ║"
            )

        lines.append("╚══════════════════════════════════════════════════════════════╝\n")
        return "\n".join(lines)
