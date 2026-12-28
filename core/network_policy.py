"""Sections 025, 031 & 032 — Network Policy, Retry Policy & Rate Limits.

Provides bounded network defaults, thread-safe per-source rate limiting with
cooldown tracking, and bounded exponential backoff with jitter for retries.
"""

from __future__ import annotations

import random
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, TypeVar

T = TypeVar("T")

_NON_RETRYABLE_EXCEPTIONS: tuple[type[BaseException], ...] = (
    ValueError,
    PermissionError,
)


@dataclass
class NetworkPolicy:
    """Bounded network request policy for OSINT collectors."""

    connect_timeout: float = 4.0
    read_timeout: float = 8.0
    max_bytes: int = 5_242_880
    max_redirects: int = 3
    user_agent: str = "KeryxOSINT/1.0"

    @property
    def timeout(self) -> tuple[float, float]:
        """Return (connect_timeout, read_timeout) tuple for HTTP clients."""
        return (self.connect_timeout, self.read_timeout)


class SourceRateLimiter:
    """Thread-safe per-source request counter and cooldown tracker."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._cooldowns: dict[str, float] = {}
        self._request_counts: dict[str, int] = {}

    def _prune_expired_locked(self, now: float) -> None:
        expired = [src for src, until in self._cooldowns.items() if until <= now]
        for src in expired:
            del self._cooldowns[src]

    def is_in_cooldown(self, source: str) -> bool:
        """Return True if *source* is currently in a rate-limit cooldown."""
        now = time.monotonic()
        with self._lock:
            until = self._cooldowns.get(source)
            if until is None:
                return False
            if until <= now:
                del self._cooldowns[source]
                return False
            return True

    def mark_rate_limited(self, source: str, cooldown_seconds: float = 30.0) -> None:
        """Place *source* into cooldown for *cooldown_seconds*."""
        if cooldown_seconds <= 0:
            return
        until = time.monotonic() + cooldown_seconds
        with self._lock:
            existing = self._cooldowns.get(source, 0.0)
            self._cooldowns[source] = max(existing, until)

    def record_request(self, source: str) -> None:
        """Increment the recorded request count for *source*."""
        with self._lock:
            self._request_counts[source] = self._request_counts.get(source, 0) + 1

    def status(self) -> dict[str, Any]:
        """Return active cooldown remaining seconds and per-source request counts."""
        now = time.monotonic()
        with self._lock:
            self._prune_expired_locked(now)
            active_cooldowns = {
                src: round(until - now, 3)
                for src, until in self._cooldowns.items()
            }
            request_counts = dict(self._request_counts)
        return {
            "active_cooldowns": active_cooldowns,
            "request_counts": request_counts,
        }


def retry_with_backoff(
    fn: Callable[[], T],
    *,
    max_retries: int = 2,
    base_delay: float = 0.05,
    max_delay: float = 1.0,
    retryable_exceptions: tuple[type[BaseException], ...] = (
        TimeoutError,
        ConnectionError,
    ),
) -> T:
    """Execute *fn* with bounded exponential backoff and full jitter.

    Never retries ``ValueError`` or ``PermissionError``, even if included in
    *retryable_exceptions*.
    """
    attempts = max(0, max_retries)
    for attempt in range(attempts + 1):
        try:
            return fn()
        except _NON_RETRYABLE_EXCEPTIONS:
            raise
        except retryable_exceptions:
            if attempt >= attempts:
                raise
            cap = min(max_delay, base_delay * (2**attempt))
            delay = random.uniform(0.0, max(0.0, cap))
            if delay > 0:
                time.sleep(delay)

    # Unreachable, kept for type checkers.
    raise RuntimeError("retry_with_backoff exhausted unexpectedly")


DEFAULT_NETWORK_POLICY = NetworkPolicy()
rate_limiter = SourceRateLimiter()

__all__ = [
    "NetworkPolicy",
    "SourceRateLimiter",
    "retry_with_backoff",
    "DEFAULT_NETWORK_POLICY",
    "rate_limiter",
]
