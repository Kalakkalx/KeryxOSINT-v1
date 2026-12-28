"""Collector #18: Academic, Patent & Research Paper Lookup.

Queries free open academic APIs (api.openalex.org) by full name or institution
to find published papers, co-authors, and academic affiliations.
"""

import logging
from urllib.parse import quote_plus
import httpx

logger = logging.getLogger("KeryxOSINT_academic")


async def run(query: str, timeout: float = 6.0) -> dict:
    clean_q = query.strip()
    if not clean_q or len(clean_q) < 3:
        return {"status": "skipped", "findings": {}}

    headers = {"User-Agent": "KeryxOSINT/2.0 (mailto:osint@local.security)"}
    findings = {
        "target": clean_q,
        "authors": [],
        "publications": []
    }

    async with httpx.AsyncClient(headers=headers, timeout=timeout, follow_redirects=True) as client:
        # 1. Query OpenAlex for author profiles
        try:
            author_url = f"https://api.openalex.org/authors?search={quote_plus(clean_q)}&per_page=3"
            resp = await client.get(author_url)
            if resp.status_code == 200:
                data = resp.json()
                for item in data.get("results", []):
                    last_known_inst = item.get("last_known_institution") or {}
                    findings["authors"].append({
                        "name": item.get("display_name"),
                        "institution": last_known_inst.get("display_name"),
                        "institution_country": last_known_inst.get("country_code"),
                        "works_count": item.get("works_count", 0),
                        "cited_by_count": item.get("cited_by_count", 0),
                        "openalex_id": item.get("id"),
                        "orcid": item.get("orcid")
                    })
        except Exception as e:
            logger.debug(f"OpenAlex author query error for {clean_q}: {e}")

        # 2. Query OpenAlex for research works / publications
        try:
            works_url = f"https://api.openalex.org/works?search={quote_plus(clean_q)}&per_page=5"
            resp = await client.get(works_url)
            if resp.status_code == 200:
                data = resp.json()
                for work in data.get("results", []):
                    findings["publications"].append({
                        "title": work.get("display_name") or work.get("title"),
                        "publication_year": work.get("publication_year"),
                        "doi": work.get("doi"),
                        "cited_by_count": work.get("cited_by_count", 0),
                        "host_venue": work.get("host_venue", {}).get("display_name")
                    })
        except Exception:
            pass

    return {
        "status": "success" if (findings["authors"] or findings["publications"]) else "no_hits",
        "findings": findings
    }
