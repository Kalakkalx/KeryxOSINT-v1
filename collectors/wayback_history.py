"""Collector #5: Wayback Machine Historical Snapshot & Bio Diffing.

Queries the Internet Archive CDX API (web.archive.org) for discovered URLs/profiles
to recover deleted bios, old usernames, and past links.
"""

import logging
from bs4 import BeautifulSoup
import httpx

logger = logging.getLogger("KeryxOSINT_wayback_history")


async def run(url: str, timeout: float = 6.0) -> dict:
    clean_url = url.strip()
    if not clean_url or not clean_url.startswith("http"):
        return {"status": "skipped", "snapshots": []}

    headers = {"User-Agent": "KeryxOSINT/2.0"}
    snapshots = []
    oldest_snapshot = None
    latest_snapshot = None
    historical_bio = ""

    async with httpx.AsyncClient(headers=headers, timeout=timeout, follow_redirects=True) as client:
        # 1. Query CDX API for snapshots
        try:
            cdx_url = f"https://web.archive.org/cdx/search/cdx?url={clean_url}&output=json&limit=20&fl=timestamp,original,mimetype,statuscode,digest"
            resp = await client.get(cdx_url)
            if resp.status_code == 200:
                rows = resp.json()
                if len(rows) > 1:
                    headers_row = rows[0]
                    for r in rows[1:]:
                        ts = r[0]
                        orig = r[1]
                        status = r[3]
                        if status == "200":
                            wayback_link = f"https://web.archive.org/web/{ts}/{orig}"
                            snapshots.append({
                                "timestamp": ts,
                                "date": f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}",
                                "wayback_url": wayback_link
                            })

                    if snapshots:
                        oldest_snapshot = snapshots[0]
                        latest_snapshot = snapshots[-1]
        except Exception as e:
            logger.debug(f"Wayback CDX lookup error for {clean_url}: {e}")

        # 2. Fetch oldest snapshot content to compare bio / links
        if oldest_snapshot:
            try:
                hist_resp = await client.get(oldest_snapshot["wayback_url"], timeout=4.0)
                if hist_resp.status_code == 200:
                    soup = BeautifulSoup(hist_resp.text, "html.parser")
                    meta_desc = soup.find("meta", property="og:description") or soup.find("meta", attrs={"name": "description"})
                    if meta_desc and meta_desc.get("content"):
                        historical_bio = meta_desc["content"].strip()
                    elif soup.title:
                        historical_bio = soup.title.get_text().strip()
            except Exception:
                pass

    return {
        "status": "success" if snapshots else "no_hits",
        "url": clean_url,
        "total_snapshots": len(snapshots),
        "oldest_snapshot": oldest_snapshot,
        "latest_snapshot": latest_snapshot,
        "historical_bio": historical_bio[:300] if historical_bio else ""
    }
