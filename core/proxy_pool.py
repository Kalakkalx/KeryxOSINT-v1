"""Modular async proxy pool manager and fault-tolerant HTTP client wrapper.

Implements health-aware LRU rotation, cooldowns with ``Retry-After`` support,
SHA-256 consistent-hash sticky routing, and bounded-concurrency request execution
using only the Python standard library and ``aiohttp`` (with optional SOCKS5
connector injection).
"""

from __future__ import annotations

import asyncio
import bisect
import email.utils
import hashlib
import logging
import os
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable
from urllib.parse import urlparse

import aiohttp

logger = logging.getLogger("KeryxOSINT.proxy_pool")


# ---------------------------------------------------------------------------
# 1. Modular Proxy Provider Interface
# ---------------------------------------------------------------------------
class BaseProxyProvider(ABC):
    """Abstract interface for supplying proxy URLs to :class:`ProxyPoolManager`."""

    @abstractmethod
    async def get_proxies(self) -> list[str]:
        """Return proxy URLs in ``scheme://[user:pass@]host:port`` format."""


class StaticProxyProvider(BaseProxyProvider):
    """In-memory provider initialized from a fixed iterable of proxy URLs."""

    def __init__(self, proxies: Iterable[str]) -> None:
        self._proxies = [p.strip() for p in proxies if isinstance(p, str) and p.strip()]

    async def get_proxies(self) -> list[str]:
        return list(self._proxies)


class FileProxyProvider(BaseProxyProvider):
    """File-backed provider reading one proxy URL per line (ignoring ``#`` comments)."""

    def __init__(self, file_path: str | Path) -> None:
        self._path = Path(file_path)

    async def get_proxies(self) -> list[str]:
        if not self._path.exists():
            return []
        lines = await asyncio.to_thread(self._path.read_text, encoding="utf-8")
        return [
            line.strip()
            for line in lines.splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]


class EnvProxyProvider(BaseProxyProvider):
    """Environment-backed provider reading comma-separated URLs from an env var."""

    def __init__(self, env_var: str = "KERYXOSINT_PROXY_POOL") -> None:
        self._env_var = env_var

    async def get_proxies(self) -> list[str]:
        raw = os.getenv(self._env_var, "")
        return [item.strip() for item in raw.split(",") if item.strip()]


# ---------------------------------------------------------------------------
# 2. Data Models (Health State & Structured HTTP Result)
# ---------------------------------------------------------------------------
@dataclass
class ProxyState:
    """Tracks scheduling state and health metrics for a single proxy endpoint."""

    url: str
    scheme: str
    host: str
    port: int
    success_count: int = 0
    consecutive_failures: int = 0
    total_failures: int = 0
    last_cooldown_at: float | None = None
    cooldown_until: float = 0.0
    recovered_at: float | None = None
    last_used_at: float = 0.0
    is_fresh: bool = True

    def in_cooldown(self, now: float) -> bool:
        return now < self.cooldown_until

    @property
    def masked_url(self) -> str:
        """Return URL without embedded credentials for safe logging."""
        return f"{self.scheme}://{self.host}:{self.port}"


@dataclass
class HttpResponseResult:
    """Structured outcome returned by :class:`AsyncHttpClient` instead of raising."""

    url: str
    method: str
    status: int | None
    headers: dict[str, str]
    body: bytes | None
    latency_ms: float
    proxy_used: str | None
    attempts: int
    ok: bool
    error: str | None = None


# ---------------------------------------------------------------------------
# 3. ProxyPoolManager (Health-Aware LRU + Cooldowns + SHA-256 Hash Ring)
# ---------------------------------------------------------------------------
class ProxyPoolManager:
    """Thread/task-safe proxy pool with cooldown tracking and consistent routing.

    Scheduling & Cooldown State Machine
    -----------------------------------
    Each :class:`ProxyState` transitions across three logical states:

    1. **Fresh / Recovered (``is_fresh=True``, ``cooldown_until == 0``)**
       Newly loaded proxies and proxies whose cooldown timer just expired are
       flagged ``is_fresh=True``. In LRU selection, fresh/recovered nodes sort
       ahead of already-active nodes so recovered capacity re-enters rotation
       immediately and distributes load evenly.
    2. **Healthy Active (``is_fresh=False``, ``cooldown_until <= now``)**
       Rotated in least-recently-used (LRU) order using ``last_used_at``.
    3. **Cooldown (``cooldown_until > now``)**
       Entered on transient failures (HTTP ``429``, ``502``, ``503``, ``504``,
       timeouts, or ``aiohttp.ClientError``). Duration uses ``max(default, Retry-After)``
       when a valid ``Retry-After`` header is supplied. Once ``now >= cooldown_until``,
       ``_reconcile_cooldowns_locked`` transitions the node back to **Recovered**
       with ``is_fresh=True`` and resets ``consecutive_failures``.
    """

    DEFAULT_TRANSIENT_STATUSES = frozenset({429, 502, 503, 504})
    SUPPORTED_SCHEMES = frozenset({"http", "https", "socks5", "socks5h"})

    def __init__(
        self,
        provider: BaseProxyProvider,
        *,
        default_cooldown_seconds: float = 60.0,
        transient_statuses: Iterable[int] = DEFAULT_TRANSIENT_STATUSES,
        virtual_nodes_per_proxy: int = 32,
    ) -> None:
        self.provider = provider
        self.default_cooldown_seconds = max(0.0, float(default_cooldown_seconds))
        self.transient_statuses = frozenset(transient_statuses)
        self._vnodes = max(1, int(virtual_nodes_per_proxy))

        self._lock = asyncio.Lock()
        self._nodes: dict[str, ProxyState] = {}
        self._ring_hashes: list[int] = []
        self._ring_urls: list[str] = []

    async def refresh(self) -> int:
        """Reload proxy endpoints from the configured :class:`BaseProxyProvider`."""
        raw_urls = await self.provider.get_proxies()
        now = time.monotonic()

        async with self._lock:
            new_nodes: dict[str, ProxyState] = {}
            for raw in raw_urls:
                parsed = urlparse(raw)
                scheme = parsed.scheme.lower()
                if scheme not in self.SUPPORTED_SCHEMES or not parsed.hostname or not parsed.port:
                    logger.warning("Ignoring invalid proxy URL: %s", raw)
                    continue
                if raw in self._nodes:
                    # Preserve live health/cooldown metrics across provider refreshes.
                    new_nodes[raw] = self._nodes[raw]
                else:
                    new_nodes[raw] = ProxyState(
                        url=raw,
                        scheme=scheme,
                        host=parsed.hostname,
                        port=parsed.port,
                        recovered_at=now,
                        is_fresh=True,
                    )

            self._nodes = new_nodes
            self._rebuild_hash_ring_locked()
            return len(self._nodes)

    def _rebuild_hash_ring_locked(self) -> None:
        """Build a sorted SHA-256 consistent-hash ring over all registered proxies."""
        ring_pairs: list[tuple[int, str]] = []
        for url in self._nodes:
            for vn in range(self._vnodes):
                digest = hashlib.sha256(f"{url}#{vn}".encode("utf-8")).digest()
                token = int.from_bytes(digest[:8], "big")
                ring_pairs.append((token, url))
        ring_pairs.sort(key=lambda item: item[0])
        self._ring_hashes = [item[0] for item in ring_pairs]
        self._ring_urls = [item[1] for item in ring_pairs]

    def _reconcile_cooldowns_locked(self, now: float) -> None:
        """Promote expired cooldown nodes back to active, prioritizing recovery."""
        for state in self._nodes.values():
            if state.cooldown_until > 0.0 and not state.in_cooldown(now):
                state.cooldown_until = 0.0
                state.consecutive_failures = 0
                state.recovered_at = now
                state.is_fresh = True
                logger.info("Proxy %s recovered from cooldown.", state.masked_url)

    async def acquire(
        self,
        *,
        sticky_key: str | None = None,
        exclude_urls: set[str] | None = None,
    ) -> ProxyState | None:
        """Select the next healthy proxy via consistent hashing or fresh-first LRU."""
        now = time.monotonic()
        excluded = exclude_urls or set()

        async with self._lock:
            if not self._nodes:
                return None

            self._reconcile_cooldowns_locked(now)

            # Consistent hashing path: walk clockwise around SHA-256 ring until
            # a healthy, non-excluded proxy is found (automatic cooldown fallback).
            if sticky_key and self._ring_hashes:
                digest = hashlib.sha256(sticky_key.encode("utf-8")).digest()
                target_hash = int.from_bytes(digest[:8], "big")
                start_idx = bisect.bisect_left(self._ring_hashes, target_hash)
                ring_len = len(self._ring_urls)

                seen_ring_urls: set[str] = set()
                for offset in range(ring_len):
                    candidate_url = self._ring_urls[(start_idx + offset) % ring_len]
                    if candidate_url in seen_ring_urls:
                        continue
                    seen_ring_urls.add(candidate_url)

                    node = self._nodes[candidate_url]
                    if not node.in_cooldown(now) and node.url not in excluded:
                        node.last_used_at = now
                        node.is_fresh = False
                        return node
                return None

            # General rotation path: prioritize fresh/recovered nodes, then LRU.
            healthy = [
                node
                for node in self._nodes.values()
                if not node.in_cooldown(now) and node.url not in excluded
            ]
            if not healthy:
                return None

            healthy.sort(
                key=lambda n: (
                    0 if n.is_fresh else 1,
                    n.consecutive_failures,
                    n.last_used_at,
                )
            )
            chosen = healthy[0]
            chosen.last_used_at = now
            chosen.is_fresh = False
            return chosen

    async def record_success(self, proxy_url: str) -> None:
        """Update health metrics after a successful upstream response."""
        async with self._lock:
            state = self._nodes.get(proxy_url)
            if state is None:
                return
            state.success_count += 1
            state.consecutive_failures = 0

    async def record_failure(
        self,
        proxy_url: str,
        *,
        reason: str,
        retry_after: float | None = None,
    ) -> float:
        """Place a failing proxy into cooldown, honoring ``Retry-After`` when larger."""
        now = time.monotonic()
        duration = max(self.default_cooldown_seconds, retry_after or 0.0)
        async with self._lock:
            state = self._nodes.get(proxy_url)
            if state is None:
                return duration
            state.total_failures += 1
            state.consecutive_failures += 1
            state.last_cooldown_at = now
            state.cooldown_until = max(state.cooldown_until, now + duration)
            state.is_fresh = False
            logger.warning(
                "Proxy %s placed in cooldown for %.1fs (%s; consecutive_failures=%d).",
                state.masked_url,
                duration,
                reason,
                state.consecutive_failures,
            )
            return duration

    async def health_snapshot(self) -> dict[str, dict[str, Any]]:
        """Return a safe point-in-time snapshot of per-proxy health metrics."""
        now = time.monotonic()
        async with self._lock:
            self._reconcile_cooldowns_locked(now)
            return {
                state.masked_url: {
                    "in_cooldown": state.in_cooldown(now),
                    "cooldown_remaining_s": round(max(0.0, state.cooldown_until - now), 2),
                    "success_count": state.success_count,
                    "consecutive_failures": state.consecutive_failures,
                    "total_failures": state.total_failures,
                    "is_fresh": state.is_fresh,
                }
                for state in self._nodes.values()
            }

    @staticmethod
    def parse_retry_after(header_value: str | None) -> float | None:
        """Parse an HTTP ``Retry-After`` header (integer seconds or HTTP-date)."""
        if not header_value:
            return None
        raw = header_value.strip()
        if not raw:
            return None
        if raw.isdigit():
            return max(0.0, float(int(raw)))
        try:
            dt = email.utils.parsedate_to_datetime(raw)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            delta = (dt - datetime.now(timezone.utc)).total_seconds()
            return max(0.0, delta)
        except Exception:
            return None


# ---------------------------------------------------------------------------
# 4. Fault-Tolerant Async HTTP Client Wrapper
# ---------------------------------------------------------------------------
class AsyncHttpClient:
    """Bounded-concurrency ``aiohttp`` client backed by :class:`ProxyPoolManager`."""

    def __init__(
        self,
        pool: ProxyPoolManager,
        *,
        max_concurrency: int = 10,
        request_timeout: float = 15.0,
        max_retries: int = 3,
        socks_connector_factory: Callable[[ProxyState], aiohttp.BaseConnector] | None = None,
        default_headers: dict[str, str] | None = None,
    ) -> None:
        self.pool = pool
        self._semaphore = asyncio.Semaphore(max(1, int(max_concurrency)))
        self._timeout = aiohttp.ClientTimeout(total=request_timeout)
        self.max_retries = max(1, int(max_retries))
        self.socks_connector_factory = socks_connector_factory
        self.default_headers = dict(default_headers or {"User-Agent": "KeryxOSINT-AsyncClient/1.0"})
        self._http_session: aiohttp.ClientSession | None = None

    async def __aenter__(self) -> AsyncHttpClient:
        await self.start()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close()

    async def start(self) -> None:
        """Initialize the proxy pool and shared HTTP session."""
        await self.pool.refresh()
        if self._http_session is None or self._http_session.closed:
            self._http_session = aiohttp.ClientSession(
                timeout=self._timeout,
                headers=self.default_headers,
            )

    async def close(self) -> None:
        """Close the underlying shared ``aiohttp.ClientSession``."""
        if self._http_session and not self._http_session.closed:
            await self._http_session.close()

    def _build_socks_connector(self, proxy: ProxyState) -> aiohttp.BaseConnector:
        """Inject a custom SOCKS5 connector or load optional ``aiohttp-socks`` cleanly."""
        if self.socks_connector_factory is not None:
            return self.socks_connector_factory(proxy)
        try:
            from aiohttp_socks import ProxyConnector  # type: ignore[import-not-found]
            return ProxyConnector.from_url(proxy.url)
        except ImportError as exc:
            raise RuntimeError(
                f"SOCKS5 proxy {proxy.masked_url} requires 'socks_connector_factory' or optional 'aiohttp-socks'."
            ) from exc

    async def _dispatch_once(
        self,
        method: str,
        url: str,
        proxy: ProxyState,
        **request_kwargs: Any,
    ) -> tuple[int, dict[str, str], bytes]:
        if proxy.scheme in ("http", "https"):
            if self._http_session is None or self._http_session.closed:
                await self.start()
            assert self._http_session is not None
            async with self._http_session.request(
                method, url, proxy=proxy.url, **request_kwargs
            ) as resp:
                return resp.status, dict(resp.headers), await resp.read()

        connector = self._build_socks_connector(proxy)
        async with aiohttp.ClientSession(
            connector=connector,
            timeout=self._timeout,
            headers=self.default_headers,
        ) as socks_session:
            async with socks_session.request(method, url, **request_kwargs) as resp:
                return resp.status, dict(resp.headers), await resp.read()

    async def request(
        self,
        method: str,
        url: str,
        *,
        sticky_key: str | None = None,
        **request_kwargs: Any,
    ) -> HttpResponseResult:
        """Execute an HTTP request through the proxy pool without raising unhandled errors."""
        if self._http_session is None or self._http_session.closed:
            await self.start()

        started = time.perf_counter()
        tried: set[str] = set()
        last_status: int | None = None
        last_headers: dict[str, str] = {}
        last_proxy: str | None = None
        last_error: str | None = None

        async with self._semaphore:
            for attempt in range(1, self.max_retries + 1):
                proxy = await self.pool.acquire(sticky_key=sticky_key, exclude_urls=tried)
                if proxy is None:
                    last_error = last_error or "No healthy proxies available in pool."
                    break

                tried.add(proxy.url)
                last_proxy = proxy.masked_url

                try:
                    status, headers, body = await self._dispatch_once(
                        method, url, proxy, **request_kwargs
                    )
                    last_status = status
                    last_headers = headers

                    if status in self.pool.transient_statuses:
                        retry_after = self.pool.parse_retry_after(headers.get("Retry-After"))
                        last_error = f"HTTP {status}"
                        await self.pool.record_failure(
                            proxy.url, reason=last_error, retry_after=retry_after
                        )
                        continue

                    await self.pool.record_success(proxy.url)
                    latency_ms = (time.perf_counter() - started) * 1000.0
                    return HttpResponseResult(
                        url=url,
                        method=method.upper(),
                        status=status,
                        headers=headers,
                        body=body,
                        latency_ms=round(latency_ms, 2),
                        proxy_used=proxy.masked_url,
                        attempts=attempt,
                        ok=200 <= status < 400,
                        error=None if 200 <= status < 400 else f"HTTP {status}",
                    )

                except (aiohttp.ClientError, asyncio.TimeoutError, OSError, RuntimeError) as exc:
                    last_error = f"{type(exc).__name__}: {exc}"
                    await self.pool.record_failure(proxy.url, reason=last_error)

        latency_ms = (time.perf_counter() - started) * 1000.0
        return HttpResponseResult(
            url=url,
            method=method.upper(),
            status=last_status,
            headers=last_headers,
            body=None,
            latency_ms=round(latency_ms, 2),
            proxy_used=last_proxy,
            attempts=len(tried),
            ok=False,
            error=last_error or "Request failed",
        )

    async def get(
        self, url: str, *, sticky_key: str | None = None, **kwargs: Any
    ) -> HttpResponseResult:
        return await self.request("GET", url, sticky_key=sticky_key, **kwargs)


# ---------------------------------------------------------------------------
# 5. Runnable Example Against 5 Endpoints
# ---------------------------------------------------------------------------
async def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )

    provider = StaticProxyProvider(
        [
            "http://user1:pass1@198.51.100.10:8080",
            "http://user2:pass2@198.51.100.11:8080",
            "http://user3:pass3@198.51.100.12:8080",
            "http://user4:pass4@198.51.100.13:8080",
            "socks5://user5:pass5@198.51.100.14:1080",
        ]
    )
    pool = ProxyPoolManager(provider, default_cooldown_seconds=60.0)
    endpoints = [
        "https://httpbin.org/get?endpoint=1",
        "https://httpbin.org/get?endpoint=2",
        "https://httpbin.org/get?endpoint=3",
        "https://httpbin.org/headers",
        "https://httpbin.org/ip",
    ]

    async with AsyncHttpClient(pool, max_concurrency=5, request_timeout=5.0, max_retries=2) as client:
        results = await asyncio.gather(
            client.get(endpoints[0]),
            client.get(endpoints[1]),
            client.get(endpoints[2]),
            client.get(endpoints[3], sticky_key="session-alpha"),
            client.get(endpoints[4], sticky_key="session-alpha"),
        )
        for res in results:
            logger.info(
                "url=%s status=%s ok=%s proxy=%s attempts=%d latency_ms=%.2f err=%s",
                res.url,
                res.status,
                res.ok,
                res.proxy_used,
                res.attempts,
                res.latency_ms,
                res.error,
            )
        logger.info("Pool health snapshot: %s", await pool.health_snapshot())


if __name__ == "__main__":
    asyncio.run(main())
