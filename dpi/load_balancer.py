"""Load balancer threads and manager using consistent five-tuple hashing."""

from __future__ import annotations

import threading
from typing import Optional

from .thread_safe_queue import ThreadSafeQueue
from .types import FiveTuple, PacketJob, five_tuple_hash


class LoadBalancer:
    """Distributes incoming PacketJobs to a pool of Fast Path input queues."""

    def __init__(
        self,
        lb_id: int,
        fp_queues: list[ThreadSafeQueue[PacketJob]],
        fp_start_id: int,
        queue_size: int = 10000,
    ) -> None:
        self._lb_id = lb_id
        self._fp_start_id = fp_start_id
        self._fp_queues = fp_queues
        self._num_fps = len(fp_queues)
        self._input_queue: ThreadSafeQueue[PacketJob] = ThreadSafeQueue(max_size=queue_size)

        self._stats_lock = threading.Lock()
        self._packets_received = 0
        self._packets_dispatched = 0
        self._per_fp_counts = [0] * self._num_fps

        self._running = False
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(target=self._run, name=f"LB{self._lb_id}", daemon=True)
        self._thread.start()
        print(
            f"[LB{self._lb_id}] Started (serving FP{self._fp_start_id}-"
            f"FP{self._fp_start_id + self._num_fps - 1})"
        )

    def stop(self) -> None:
        if not self._running:
            return
        self._running = False
        self._input_queue.shutdown()
        if self._thread is not None:
            self._thread.join()
            self._thread = None
        print(f"[LB{self._lb_id}] Stopped")

    def _run(self) -> None:
        while self._running or not self._input_queue.empty():
            job = self._input_queue.pop_with_timeout(100)
            if job is None:
                continue

            fp_index = self._select_fp(job.tuple)
            self._fp_queues[fp_index].push(job)

            with self._stats_lock:
                self._packets_received += 1
                self._packets_dispatched += 1
                self._per_fp_counts[fp_index] += 1

    def _select_fp(self, t: FiveTuple) -> int:
        # Mix hash before second-level modulo so LB and FP selections are independent
        h = five_tuple_hash(t)
        h = ((h ^ (h >> 16)) * 0x45D9F3B) & 0xFFFFFFFFFFFFFFFF
        h ^= h >> 16
        return h % self._num_fps

    @property
    def input_queue(self) -> ThreadSafeQueue[PacketJob]:
        return self._input_queue

    @property
    def lb_id(self) -> int:
        return self._lb_id

    @property
    def is_running(self) -> bool:
        return self._running

    def get_stats(self) -> dict:
        with self._stats_lock:
            return {
                "packets_received": self._packets_received,
                "packets_dispatched": self._packets_dispatched,
                "per_fp_packets": list(self._per_fp_counts),
            }


class LBManager:
    """Creates and manages multiple LoadBalancer threads."""

    def __init__(
        self,
        num_lbs: int,
        fps_per_lb: int,
        fp_queues: list[ThreadSafeQueue[PacketJob]],
        queue_size: int = 10000,
    ) -> None:
        self._fps_per_lb = fps_per_lb
        self._lbs: list[LoadBalancer] = []

        for lb_id in range(num_lbs):
            fp_start = lb_id * fps_per_lb
            lb_fp_queues = fp_queues[fp_start : fp_start + fps_per_lb]
            self._lbs.append(
                LoadBalancer(lb_id, lb_fp_queues, fp_start, queue_size=queue_size)
            )

        print(f"[LBManager] Created {num_lbs} load balancers, {fps_per_lb} FPs each")

    def start_all(self) -> None:
        for lb in self._lbs:
            lb.start()

    def stop_all(self) -> None:
        for lb in self._lbs:
            lb.stop()

    def get_lb_for_packet(self, t: FiveTuple) -> LoadBalancer:
        lb_index = five_tuple_hash(t) % len(self._lbs)
        return self._lbs[lb_index]

    def get_lb(self, lb_id: int) -> LoadBalancer:
        return self._lbs[lb_id]

    @property
    def num_lbs(self) -> int:
        return len(self._lbs)

    def all_queues_empty(self) -> bool:
        return all(lb.input_queue.empty() for lb in self._lbs)

    def get_aggregated_stats(self) -> dict[str, int]:
        total_received = 0
        total_dispatched = 0
        for lb in self._lbs:
            s = lb.get_stats()
            total_received += s["packets_received"]
            total_dispatched += s["packets_dispatched"]
        return {
            "total_received": total_received,
            "total_dispatched": total_dispatched,
        }
