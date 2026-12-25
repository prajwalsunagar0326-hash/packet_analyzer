"""Thread-safe bounded queue for passing PacketJob objects between threads."""

from __future__ import annotations

from collections import deque
import threading
from typing import Generic, Optional, TypeVar

T = TypeVar("T")


class ThreadSafeQueue(Generic[T]):
    """Thread-safe bounded FIFO queue with shutdown support."""

    def __init__(self, max_size: int = 10000) -> None:
        self._queue: deque[T] = deque()
        self._lock = threading.Lock()
        self._not_empty = threading.Condition(self._lock)
        self._not_full = threading.Condition(self._lock)
        self._max_size = max_size
        self._shutdown = False

    def push(self, item: T) -> None:
        """Push an item, blocking if the queue is full."""
        with self._not_full:
            while len(self._queue) >= self._max_size and not self._shutdown:
                self._not_full.wait()
            if self._shutdown:
                return
            self._queue.append(item)
            self._not_empty.notify()

    def try_push(self, item: T) -> bool:
        """Try to push an item without blocking."""
        with self._lock:
            if len(self._queue) >= self._max_size or self._shutdown:
                return False
            self._queue.append(item)
            self._not_empty.notify()
            return True

    def pop(self) -> Optional[T]:
        """Pop an item, blocking until one is available or shutdown occurs."""
        with self._not_empty:
            while not self._queue and not self._shutdown:
                self._not_empty.wait()
            if not self._queue:
                return None
            item = self._queue.popleft()
            self._not_full.notify()
            return item

    def pop_with_timeout(self, timeout_ms: int = 100) -> Optional[T]:
        """Pop an item, waiting up to timeout_ms milliseconds."""
        timeout_s = max(timeout_ms, 0) / 1000.0
        with self._not_empty:
            if not self._queue and not self._shutdown:
                self._not_empty.wait(timeout=timeout_s)
            if not self._queue:
                return None
            item = self._queue.popleft()
            self._not_full.notify()
            return item

    def empty(self) -> bool:
        with self._lock:
            return not self._queue

    def size(self) -> int:
        with self._lock:
            return len(self._queue)

    def shutdown(self) -> None:
        """Signal shutdown and wake all waiting producers/consumers."""
        with self._lock:
            self._shutdown = True
            self._not_empty.notify_all()
            self._not_full.notify_all()

    @property
    def is_shutdown(self) -> bool:
        with self._lock:
            return self._shutdown
