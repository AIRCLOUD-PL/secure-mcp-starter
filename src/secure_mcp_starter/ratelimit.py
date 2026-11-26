"""In-memory token bucket per (principal, kind). Single-instance only; use Redis or the gateway for replicas."""

from __future__ import annotations

import threading
import time


class RateLimiter:
    def __init__(self, per_minute: dict[str, int], clock=time.monotonic):
        self.per_minute = per_minute
        self.clock = clock
        self._buckets: dict[tuple[str, str], tuple[float, float]] = {}
        self._lock = threading.Lock()

    def _level(self, principal: str, kind: str, now: float) -> float:
        rate = self.per_minute[kind]
        tokens, last = self._buckets.get((principal, kind), (float(rate), now))
        return min(float(rate), tokens + (now - last) * rate / 60.0)

    def allow(self, principal: str, kind: str) -> bool:
        """Consume one unit if available."""
        now = self.clock()
        with self._lock:
            tokens = self._level(principal, kind, now)
            if tokens < 1.0:
                self._buckets[(principal, kind)] = (tokens, now)
                return False
            self._buckets[(principal, kind)] = (tokens - 1.0, now)
            return True

    def available(self, principal: str, kind: str) -> bool:
        """True if one unit is available, without consuming it."""
        with self._lock:
            return self._level(principal, kind, self.clock()) >= 1.0
