"""Collector #15: Link-in-Bio Aggregator Deep Parser.

Dedicated parser for Linktree, Beacons, Bio.link, Bento.me, Carrd,
and GitHub Pages (*.github.io) to extract every outbound social, payment, or contact link in one sweep.
"""

import re
import logging
from urllib.parse import urlparse
from bs4 import BeautifulSoup
import httpx

logger = logging.getLogger("KeryxOSINT_linktree_parser")

AGGREGATOR_DOMAINS = [
    "linktr.ee", "beacons.ai", "bio.link", "bento.me",
    "carrd.co", "github.io"
]


def is_link_in_bio_url(url: str) -> bool:
    try:
        netloc = urlparse(url).netloc.lower()
        return any(agg in netloc for agg in AGGREGATOR_DOMAINS)
    except Exception:
        return False


async def run(url: str, timeout: float = 6.0) -> dict:
    clean_url = url.strip()
    if not clean_url or not clean_url.startswith("http"):
        return {"status": "skipped", "links": []}

    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
    }

    outbound_links = []
    social_profiles = []
    payment_links = []
    page_title = ""

    async with httpx.AsyncClient(headers=headers, timeout=timeout, follow_redirects=True) as client:
        try:
            resp = await client.get(clean_url)
            if resp.status_code == 200:
                soup = BeautifulSoup(resp.text, "html.parser")
                if soup.title:
                    page_title = soup.title.get_text().strip()

                for a in soup.find_all("a", href=True):
                    href = a.get("href", "").strip()
                    if not href.startswith("http"):
                        continue
                    # Ignore internal aggregator links
                    parsed = urlparse(href)
                    netloc = parsed.netloc.lower()
                    if any(agg in netloc for agg in ("linktr.ee", "cookie", "privacy", "terms", "support")):
                        continue

                    link_text = a.get_text().strip()
                    item = {"url": href, "title": link_text or netloc, "domain": netloc}

                    # Classify social profiles vs payments vs general
                    if any(soc in netloc for soc in ("instagram.com", "twitter.com", "x.com", "github.com", "linkedin.com", "youtube.com", "tiktok.com", "telegram.me", "t.me", "spotify.com")):
                        social_profiles.append(item)
                    elif any(pay in netloc for pay in ("paypal.me", "buymeacoffee.com", "ko-fi.com", "patreon.com", "venmo.com", "cash.app")):
                        payment_links.append(item)
                    else:
                        outbound_links.append(item)

        except Exception as e:
            logger.debug(f"Link-in-bio parser error for {clean_url}: {e}")

    return {
        "status": "success" if (social_profiles or payment_links or outbound_links) else "no_hits",
        "url": clean_url,
        "page_title": page_title,
        "social_profiles": social_profiles,
        "payment_links": payment_links,
        "outbound_links": outbound_links[:25]
    }
