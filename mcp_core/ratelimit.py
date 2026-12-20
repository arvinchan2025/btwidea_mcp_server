"""Thread-safe sliding-window rate limiter for OSS single-worker deployments.

Pro tier can swap this via hooks with a Redis/DB-backed distributed limiter.
"""

from __future__ import annotations

import threading
import time
from collections import deque


class SlidingWindowRateLimiter:
    def __init__(self, window_seconds: float = 60.0) -> None:
        self._window = float(window_seconds)
        self._lock = threading.Lock()
        self._events: dict[str, deque[float]] = {}

    def allow(self, key: str, limit: int, now: float | None = None) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds)."""
        max_calls = int(limit or 0)
        if max_calls <= 0:
            return False, int(self._window)
        ts = time.monotonic() if now is None else float(now)
        cutoff = ts - self._window
        with self._lock:
            bucket = self._events.setdefault(key, deque())
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= max_calls:
                retry_after = max(1, int(self._window - (ts - bucket[0])) + 1)
                return False, retry_after
            bucket.append(ts)
            # Opportunistic cleanup when keys grow large
            if len(self._events) > 2048:
                stale = [k for k, v in self._events.items() if not v or v[-1] <= cutoff]
                for k in stale:
                    del self._events[k]
            return True, 0

    def reset(self, key: str | None = None) -> None:
        with self._lock:
            if key is None:
                self._events.clear()
            else:
                self._events.pop(key, None)
