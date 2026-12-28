"""Media metadata (EXIF/GPS) extractor and pluggable reverse image search."""

from __future__ import annotations

import asyncio
import base64
import logging
import os
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from core.proxy_pool import AsyncHttpClient
from recon_core.base import BaseCollector, BaseReport

logger = logging.getLogger("recon_core.media")

try:
    from PIL import ExifTags, Image  # type: ignore[import-not-found]
    HAS_PILLOW = True
except ImportError:
    ExifTags = None  # type: ignore[assignment]
    Image = None  # type: ignore[assignment]
    HAS_PILLOW = False

try:
    import exifread  # type: ignore[import-not-found]
    HAS_EXIFREAD = True
except ImportError:
    exifread = None  # type: ignore[assignment]
    HAS_EXIFREAD = False


@dataclass
class MediaReport(BaseReport):
    """Typed report produced by :class:`MediaMetadataModule`."""

    file_path: str = ""
    backend: str = "none"
    gps_latitude: float | None = None
    gps_longitude: float | None = None
    exif_tags: dict[str, Any] = field(default_factory=dict)
    reverse_search_hits: list[dict[str, Any]] = field(default_factory=list)


class ReverseSearchProvider(ABC):
    """Abstract interface for visual reverse-search backends."""

    name: str = "reverse_search"

    @abstractmethod
    async def search(
        self,
        image_path: Path,
        client: AsyncHttpClient,
        *,
        sticky_key: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return candidate matching URLs/pages for *image_path*."""


class MockReverseSearchProvider(ReverseSearchProvider):
    """Deterministic offline mock provider for testing and air-gapped runs."""

    name = "mock_reverse_search"

    async def search(
        self,
        image_path: Path,
        client: AsyncHttpClient,
        *,
        sticky_key: str | None = None,
    ) -> list[dict[str, Any]]:
        return [
            {
                "provider": self.name,
                "url": f"https://example.invalid/reverse-match/{image_path.name}",
                "score": 0.0,
                "note": "Mock reverse search stub (no external query performed).",
            }
        ]


class CloudVisionStubProvider(ReverseSearchProvider):
    """Google Cloud Vision Web Detection stub routed through ``AsyncHttpClient``."""

    name = "cloud_vision_stub"

    def __init__(self, api_key: str | None = None) -> None:
        self.api_key = api_key or os.getenv("GOOGLE_VISION_API_KEY", "").strip()

    async def search(
        self,
        image_path: Path,
        client: AsyncHttpClient,
        *,
        sticky_key: str | None = None,
    ) -> list[dict[str, Any]]:
        if not self.api_key or not image_path.exists():
            return [
                {
                    "provider": self.name,
                    "configured": bool(self.api_key),
                    "note": "Set GOOGLE_VISION_API_KEY with a valid image file to query Vision API.",
                }
            ]

        raw = await asyncio.to_thread(image_path.read_bytes)
        payload = {
            "requests": [
                {
                    "image": {"content": base64.b64encode(raw).decode("ascii")},
                    "features": [{"type": "WEB_DETECTION", "maxResults": 5}],
                }
            ]
        }
        endpoint = f"https://vision.googleapis.com/v1/images:annotate?key={self.api_key}"
        res = await client.request("POST", endpoint, sticky_key=sticky_key, json=payload)
        return [
            {
                "provider": self.name,
                "status": res.status,
                "ok": res.ok,
                "proxy_used": res.proxy_used,
                "error": res.error,
            }
        ]


def _ratio_to_float(value: Any) -> float:
    if hasattr(value, "num") and hasattr(value, "den"):
        return float(value.num) / float(value.den or 1)
    if isinstance(value, tuple) and len(value) == 2:
        return float(value[0]) / float(value[1] or 1)
    return float(value)


def _dms_to_decimal(dms: Any, ref: str | None) -> float | None:
    try:
        vals = list(dms)
        if len(vals) != 3:
            return None
        deg = _ratio_to_float(vals[0])
        minutes = _ratio_to_float(vals[1])
        sec = _ratio_to_float(vals[2])
        decimal = deg + (minutes / 60.0) + (sec / 3600.0)
        if ref and str(ref).strip().upper() in ("S", "W"):
            decimal = -abs(decimal)
        return round(decimal, 7)
    except Exception:
        return None


def _parse_local_exif(image_path: Path) -> tuple[str, dict[str, Any], float | None, float | None]:
    if not image_path.exists():
        return "missing_file", {}, None, None

    if HAS_PILLOW and Image is not None and ExifTags is not None:
        tags: dict[str, Any] = {}
        lat: float | None = None
        lon: float | None = None
        with Image.open(image_path) as img:
            exif_obj = img.getexif()
            for tag_id, value in exif_obj.items():
                name = str(ExifTags.TAGS.get(tag_id, tag_id))
                if name == "GPSInfo" and hasattr(exif_obj, "get_ifd"):
                    gps_ifd = exif_obj.get_ifd(tag_id)
                    gps_named = {
                        str(ExifTags.GPSTAGS.get(k, k)): v for k, v in gps_ifd.items()
                    }
                    lat = _dms_to_decimal(gps_named.get("GPSLatitude"), gps_named.get("GPSLatitudeRef"))
                    lon = _dms_to_decimal(gps_named.get("GPSLongitude"), gps_named.get("GPSLongitudeRef"))
                    tags["GPSInfo"] = {k: str(v) for k, v in gps_named.items()}
                else:
                    tags[name] = str(value)[:200]
        return "pillow", tags, lat, lon

    if HAS_EXIFREAD and exifread is not None:
        with image_path.open("rb") as fh:
            raw_tags = exifread.process_file(fh, details=False)
        tags = {str(k): str(v)[:200] for k, v in raw_tags.items()}
        lat = _dms_to_decimal(
            getattr(raw_tags.get("GPS GPSLatitude"), "values", None),
            str(raw_tags.get("GPS GPSLatitudeRef", "")),
        )
        lon = _dms_to_decimal(
            getattr(raw_tags.get("GPS GPSLongitude"), "values", None),
            str(raw_tags.get("GPS GPSLongitudeRef", "")),
        )
        return "exifread", tags, lat, lon

    return "stdlib_fallback", {"size_bytes": image_path.stat().st_size}, None, None


class MediaMetadataModule(BaseCollector):
    """Extract local image EXIF/GPS metadata and run pluggable reverse search."""

    name = "media_metadata"

    def __init__(
        self,
        proxy_pool,
        http_client=None,
        reverse_provider: ReverseSearchProvider | None = None,
    ) -> None:
        super().__init__(proxy_pool, http_client)
        self.reverse_provider = reverse_provider or MockReverseSearchProvider()

    async def collect(
        self,
        target: str | Path,
        *,
        sticky_key: str | None = None,
        **kwargs: Any,
    ) -> MediaReport:
        image_path = Path(str(target))
        try:
            backend, tags, lat, lon = await asyncio.to_thread(_parse_local_exif, image_path)
            client = await self._get_client()
            hits = await self.reverse_provider.search(image_path, client, sticky_key=sticky_key)
            return MediaReport(
                collector=self.name,
                target=str(image_path),
                ok=backend != "missing_file",
                error=None if backend != "missing_file" else f"Image not found: {image_path}",
                file_path=str(image_path),
                backend=backend,
                gps_latitude=lat,
                gps_longitude=lon,
                exif_tags=tags,
                reverse_search_hits=hits,
                metadata={"has_pillow": HAS_PILLOW, "has_exifread": HAS_EXIFREAD},
            )
        except Exception as exc:
            return MediaReport(
                collector=self.name,
                target=str(image_path),
                ok=False,
                error=f"{type(exc).__name__}: {exc}",
                file_path=str(image_path),
            )
