"""Unified concurrent pipeline runner and CLI entrypoint for ``recon_core``."""

from __future__ import annotations

import asyncio
import json
import logging
import sys
from pathlib import Path
from typing import Any

# Allow direct execution via `python recon_core/pipeline.py` from `KeryxOSINT/`.
_PACKAGE_PARENT = str(Path(__file__).resolve().parent.parent)
if _PACKAGE_PARENT not in sys.path:
    sys.path.insert(0, _PACKAGE_PARENT)

from core.proxy_pool import AsyncHttpClient, ProxyPoolManager, StaticProxyProvider
from recon_core.audio import AudioTranscriptModule, MockTranscriberBackend
from recon_core.base import BaseReport
from recon_core.breach import BreachAndAccountModule
from recon_core.domain import DomainReconModule
from recon_core.graph import NetworkGraphAnalyzer
from recon_core.media import MediaMetadataModule, MockReverseSearchProvider

logger = logging.getLogger("recon_core.pipeline")


async def run_pipeline(
    pool: ProxyPoolManager,
    *,
    image_path: str = "sample_photo.jpg",
    account_target: str = "octocat@github.com",
    domain_target: str = "example.com",
    graph_edges: list[tuple[str, str]] | None = None,
    audio_path: str = "sample_clip.wav",
) -> dict[str, Any]:
    """Run all five ``recon_core`` modules concurrently with an injected proxy pool."""
    edges = graph_edges or [
        ("alice", "bob"),
        ("bob", "alice"),
        ("alice", "carol"),
        ("carol", "dave"),
        ("dave", "alice"),
    ]

    async with AsyncHttpClient(pool, max_concurrency=8, request_timeout=5.0, max_retries=2) as client:
        collectors = [
            ("media", MediaMetadataModule(pool, client, MockReverseSearchProvider()), image_path),
            ("account", BreachAndAccountModule(pool, client), account_target),
            ("domain", DomainReconModule(pool, client), domain_target),
            ("graph", NetworkGraphAnalyzer(pool, client), edges),
            ("audio", AudioTranscriptModule(pool, client, MockTranscriberBackend()), audio_path),
        ]

        raw_outcomes = await asyncio.gather(
            *(collector.collect(target) for _, collector, target in collectors),
            return_exceptions=True,
        )

        reports: dict[str, Any] = {}
        for (key, _, _), outcome in zip(collectors, raw_outcomes):
            if isinstance(outcome, BaseException):
                reports[key] = {
                    "collector": key,
                    "ok": False,
                    "error": f"{type(outcome).__name__}: {outcome}",
                }
            elif isinstance(outcome, BaseReport):
                reports[key] = outcome.to_dict()
            else:
                reports[key] = {"collector": key, "result": outcome}

        return {
            "framework": "recon_core",
            "proxy_pool_health": await pool.health_snapshot(),
            "reports": reports,
        }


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
        ]
    )
    pool = ProxyPoolManager(provider, default_cooldown_seconds=60.0)
    output = await run_pipeline(pool)
    print(json.dumps(output, indent=2, default=str))


if __name__ == "__main__":
    asyncio.run(main())
