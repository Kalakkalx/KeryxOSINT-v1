"""Base report dataclasses and collector interface for ``recon_core``."""

from __future__ import annotations

import json
import logging
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

from core.proxy_pool import AsyncHttpClient, HttpResponseResult, ProxyPoolManager

logger = logging.getLogger("recon_core")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class BaseReport:
    """Common typed report structure with ``.to_dict()`` serialization."""

    collector: str
    target: str
    collected_at: str = field(default_factory=utc_now_iso)
    ok: bool = True
    error: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class BaseCollector(ABC):
    """Abstract base collector wired to an injected :class:`ProxyPoolManager`."""

    name: str = "base_collector"

    def __init__(
        self,
        proxy_pool: ProxyPoolManager,
        http_client: AsyncHttpClient | None = None,
    ) -> None:
        self.proxy_pool = proxy_pool
        self._external_client = http_client
        self._owned_client: AsyncHttpClient | None = None

    async def _get_client(self) -> AsyncHttpClient:
        if self._external_client is not None:
            return self._external_client
        if self._owned_client is None:
            self._owned_client = AsyncHttpClient(self.proxy_pool)
            await self._owned_client.start()
        return self._owned_client

    async def close(self) -> None:
        if self._owned_client is not None:
            await self._owned_client.close()
            self._owned_client = None

    async def _http_get(
        self,
        url: str,
        *,
        sticky_key: str | None = None,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
    ) -> HttpResponseResult:
        client = await self._get_client()
        return await client.get(url, sticky_key=sticky_key, headers=headers, params=params)

    async def _http_get_json(
        self,
        url: str,
        *,
        sticky_key: str | None = None,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
    ) -> tuple[HttpResponseResult, Any | None]:
        res = await self._http_get(url, sticky_key=sticky_key, headers=headers, params=params)
        if not res.body:
            return res, None
        try:
            return res, json.loads(res.body.decode("utf-8", errors="replace"))
        except Exception as exc:
            logger.debug("%s failed to decode JSON from %s: %s", self.name, url, exc)
            return res, None

    @abstractmethod
    async def collect(self, target: Any, **kwargs: Any) -> BaseReport:
        """Execute collection for *target* and return a typed :class:`BaseReport`."""
