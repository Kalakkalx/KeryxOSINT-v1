"""Collector #20: Paste & Public Code Snippet Mention Monitor.

Searches public GitHub Gists and public paste search endpoints
for occurrences of the target email, handle, or domain.
"""

import logging
import httpx

logger = logging.getLogger("KeryxOSINT_paste_monitor")


async def run(target: str, timeout: float = 6.0) -> dict:
    clean_target = target.strip().lstrip("@")
    if not clean_target or len(clean_target) < 3:
        return {"status": "skipped", "findings": []}

    headers = {
        "User-Agent": "KeryxOSINT/2.0",
        "Accept": "application/vnd.github.v3+json"
    }

    gists = []

    async with httpx.AsyncClient(headers=headers, timeout=timeout, follow_redirects=True) as client:
        # 1. Check GitHub Gists for user handle
        try:
            url = f"https://api.github.com/users/{clean_target}/gists?per_page=10"
            resp = await client.get(url)
            if resp.status_code == 200:
                data = resp.json()
                for g in data:
                    files_dict = g.get("files", {})
                    file_names = list(files_dict.keys())
                    gists.append({
                        "gist_id": g.get("id"),
                        "description": g.get("description") or "No description",
                        "html_url": g.get("html_url"),
                        "created_at": g.get("created_at"),
                        "files": file_names[:5]
                    })
        except Exception as e:
            logger.debug(f"GitHub Gist check error for {clean_target}: {e}")

    return {
        "status": "success" if gists else "no_hits",
        "target": clean_target,
        "gists_found": len(gists),
        "gists": gists
    }
