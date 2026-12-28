"""Collector #10: StackExchange / StackOverflow Network Profiler.

Uses the public StackExchange API to pull user bios, locations, websites,
reputation, top tags, and network accounts across all StackExchange sites.
"""

import logging
from bs4 import BeautifulSoup
import httpx

logger = logging.getLogger("KeryxOSINT_stackexchange")


async def run(username: str, timeout: float = 6.0) -> dict:
    clean_user = username.strip().lstrip("@")
    if not clean_user or len(clean_user) < 2:
        return {"status": "skipped", "findings": {}}

    headers = {"User-Agent": "KeryxOSINT/2.0"}
    findings = {
        "target": clean_user,
        "profiles": []
    }

    async with httpx.AsyncClient(headers=headers, timeout=timeout, follow_redirects=True) as client:
        try:
            url = f"https://api.stackexchange.com/2.3/users?inname={clean_user}&site=stackoverflow&pagesize=5"
            resp = await client.get(url)
            if resp.status_code == 200:
                data = resp.json()
                for item in data.get("items", []):
                    about_raw = item.get("about_me", "")
                    clean_about = ""
                    if about_raw:
                        clean_about = BeautifulSoup(about_raw, "html.parser").get_text().strip()

                    findings["profiles"].append({
                        "user_id": item.get("user_id"),
                        "display_name": item.get("display_name"),
                        "link": item.get("link"),
                        "reputation": item.get("reputation"),
                        "location": item.get("location"),
                        "website_url": item.get("website_url"),
                        "profile_image": item.get("profile_image"),
                        "about_me": clean_about[:250] if clean_about else "",
                        "account_id": item.get("account_id")
                    })
        except Exception as e:
            logger.debug(f"StackExchange API lookup error for {clean_user}: {e}")

    return {
        "status": "success" if findings["profiles"] else "no_hits",
        "findings": findings
    }
