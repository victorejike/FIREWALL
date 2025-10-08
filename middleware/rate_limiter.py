"""Sliding-window per-IP and per-rule packet rate limiter."""

from collections import deque
from typing import Deque, Dict, Tuple


class SlidingRateLimiter:
    """Enforces packet-per-second budgets over a configurable sliding time window."""

    def __init__(self, window_ms: int = 1000) -> None:
        self.window_ms = max(100, int(window_ms))
        self._buckets: Dict[Tuple[str, str], Deque[int]] = {}

    def allow(self, rule_id: str, src_ip: str, limit_pps: int, now_ms: int) -> bool:
        """Records a hit and returns True if within limit_pps, False if throttled."""
        key = (rule_id, src_ip)
        bucket = self._buckets.setdefault(key, deque())
        cutoff = now_ms - self.window_ms

        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

        if len(bucket) >= max(1, int(limit_pps)):
            return False

        bucket.append(now_ms)
        return True

    def current_rate(self, rule_id: str, src_ip: str, now_ms: int) -> int:
        bucket = self._buckets.get((rule_id, src_ip))
        if not bucket:
            return 0
        cutoff = now_ms - self.window_ms
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        return len(bucket)

    def prune_stale(self, now_ms: int) -> int:
        """Removes expired buckets to bound memory usage; returns removed key count."""
        cutoff = now_ms - self.window_ms
        stale = [
            key
            for key, bucket in self._buckets.items()
            if not bucket or bucket[-1] <= cutoff
        ]
        for key in stale:
            del self._buckets[key]
        return len(stale)

    def tracked_key_count(self) -> int:
        return len(self._buckets)

    def clear(self) -> None:
        self._buckets.clear()
