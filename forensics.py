import hashlib
import logging
import httpx
from datetime import datetime

logger = logging.getLogger("KeryxOSINT_forensics")


def compute_sha256(data: str | bytes) -> str:
    """Computes SHA-256 cryptographic hash of evidence text or bytes."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


async def archive_url_wayback(url: str, investigation_id: str = "") -> dict:
    """Submits a target URL to the Internet Archive (Wayback Machine) save endpoint

    and writes verified snapshot record into SQLite evidence_log.
    """
    if not url or not url.startswith(("http://", "https://")):
        return {"success": False, "error": "Invalid URL"}

    save_endpoint = f"https://web.archive.org/save/{url}"
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) KeryxOSINT-Evidence-Archiver/4.0"
    }

    try:
        async with httpx.AsyncClient(timeout=12.0, follow_redirects=True, headers=headers) as client:
            res = await client.get(save_endpoint)
            archive_url = str(res.url)
            snapshot_url = archive_url if "web.archive.org/web/" in archive_url else f"https://web.archive.org/web/*/{url}"
            status_text = "SNAPSHOT CAPTURED" if "web.archive.org/web/" in archive_url else "SUBMITTED TO ARCHIVE QUEUE"
            now_iso = datetime.utcnow().isoformat() + "Z"
            sha256 = compute_sha256(url)

            if investigation_id:
                try:
                    from storage.database import insert_evidence_log
                    insert_evidence_log(
                        investigation_id=investigation_id,
                        source_platform="Wayback Machine",
                        evidence_url=url,
                        sha256_hash=sha256,
                        archived_snapshot_url=snapshot_url,
                        status="archived"
                    )
                except Exception as ex:
                    logger.debug(f"Could not log evidence record: {ex}")

            return {
                "success": True,
                "archived_url": snapshot_url,
                "timestamp": now_iso,
                "status": status_text
            }
    except Exception as e:
        logger.debug(f"Wayback archiving failed for '{url}': {e}")
        return {"success": False, "error": str(e)}
