"""Collector #19: Company & Startup Registry Public Search.

Queries open corporate directories (OpenCorporates public search snippets)
when an organization or studio name is pivoted to verify incorporation status,
jurisdiction, and directors.
"""

import logging
from urllib.parse import quote_plus
from bs4 import BeautifulSoup
import httpx

logger = logging.getLogger("KeryxOSINT_company_registry")


async def run(company_name: str, timeout: float = 6.0) -> dict:
    clean_name = company_name.strip()
    if not clean_name or len(clean_name) < 3:
        return {"status": "skipped", "findings": []}

    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
    }

    companies = []

    async with httpx.AsyncClient(headers=headers, timeout=timeout, follow_redirects=True) as client:
        # 1. Query OpenCorporates HTML search snippet
        try:
            url = f"https://opencorporates.com/companies?q={quote_plus(clean_name)}"
            resp = await client.get(url)
            if resp.status_code == 200:
                soup = BeautifulSoup(resp.text, "html.parser")
                for row in soup.find_all("li", class_="company")[:5]:
                    a_tag = row.find("a", class_="company_search_result")
                    if a_tag:
                        name = a_tag.get_text().strip()
                        href = a_tag.get("href", "")
                        jurisdiction = ""
                        jur_tag = row.find(class_="jurisdiction")
                        if jur_tag:
                            jurisdiction = jur_tag.get_text().strip()
                        status_tag = row.find(class_="status")
                        status = status_tag.get_text().strip() if status_tag else "Registered"

                        companies.append({
                            "company_name": name,
                            "jurisdiction": jurisdiction,
                            "status": status,
                            "url": f"https://opencorporates.com{href}" if href.startswith("/") else href
                        })
        except Exception as e:
            logger.debug(f"OpenCorporates scrape error for {clean_name}: {e}")

    return {
        "status": "success" if companies else "no_hits",
        "query": clean_name,
        "companies": companies
    }
