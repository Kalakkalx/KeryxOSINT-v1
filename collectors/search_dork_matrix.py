"""Collector #11: Google / Bing / DuckDuckGo Automated Dork Matrix.

Generates and runs targeted public search queries:
- site:linkedin.com/in/ "target"
- site:instagram.com "target"
- site:github.com "target"
- "target" filetype:pdf
- "target" "@gmail.com"
Parses clean organic titles, URLs, and snippets via public search endpoints.
"""

import re
import logging
from urllib.parse import quote_plus
from bs4 import BeautifulSoup
import httpx

logger = logging.getLogger("KeryxOSINT_dork_matrix")


def generate_dorks(target: str) -> list[str]:
    clean = target.strip().lstrip("@")
    return [
        f'site:linkedin.com/in/ "{clean}"',
        f'site:github.com "{clean}"',
        f'site:instagram.com "{clean}"',
        f'"{clean}" filetype:pdf',
        f'"{clean}" "@gmail.com"'
    ]


async def run(target: str, timeout: float = 6.0) -> dict:
    clean_target = target.strip()
    if not clean_target:
        return {"status": "skipped", "results": []}

    dorks = generate_dorks(clean_target)
    results = []

    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
    }

    async with httpx.AsyncClient(headers=headers, timeout=timeout, follow_redirects=True) as client:
        for dork in dorks[:3]:  # Top 3 high-signal queries to respect rate limits
            try:
                # DuckDuckGo HTML endpoint
                url = f"https://html.duckduckgo.com/html/?q={quote_plus(dork)}"
                resp = await client.get(url)
                if resp.status_code == 200:
                    soup = BeautifulSoup(resp.text, "html.parser")
                    for result in soup.find_all("div", class_="result")[:4]:
                        title_el = result.find("a", class_="result__a")
                        snippet_el = result.find("a", class_="result__snippet")
                        url_el = result.find("a", class_="result__url")

                        if title_el and title_el.get("href"):
                            raw_href = title_el["href"]
                            # Clean DuckDuckGo redirect wrapper if present
                            actual_url = raw_href
                            if "uddg=" in raw_href:
                                match = re.search(r"uddg=([^&]+)", raw_href)
                                if match:
                                    import urllib.parse
                                    actual_url = urllib.parse.unquote(match.group(1))

                            results.append({
                                "dork_query": dork,
                                "title": title_el.get_text().strip(),
                                "url": actual_url,
                                "snippet": snippet_el.get_text().strip() if snippet_el else ""
                            })
            except Exception as e:
                logger.debug(f"Dork execution error for '{dork}': {e}")

    return {
        "status": "success" if results else "no_hits",
        "target": clean_target,
        "total_results": len(results),
        "results": results[:15]
    }
