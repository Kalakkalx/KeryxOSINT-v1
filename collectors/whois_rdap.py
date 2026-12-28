"""Collector #7: WHOIS / RDAP & Reverse Registrant/NS Correlation.

Queries open RDAP/WHOIS endpoints (rdap.org) for domain registration dates,
registrar info, and shared nameservers.
"""

import logging
from urllib.parse import urlparse
import httpx

logger = logging.getLogger("KeryxOSINT_whois_rdap")


async def run(domain: str, timeout: float = 6.0) -> dict:
    clean_domain = domain.strip().lower()
    if clean_domain.startswith("http"):
        clean_domain = urlparse(clean_domain).netloc
    clean_domain = clean_domain.split(":")[0].lstrip("www.")

    if not clean_domain or "." not in clean_domain:
        return {"status": "skipped", "findings": {}}

    headers = {
        "User-Agent": "KeryxOSINT/2.0",
        "Accept": "application/json, application/rdap+json"
    }

    findings = {
        "domain": clean_domain,
        "registrar": "",
        "creation_date": "",
        "expiration_date": "",
        "last_updated": "",
        "nameservers": [],
        "status": []
    }

    async with httpx.AsyncClient(headers=headers, timeout=timeout, follow_redirects=True) as client:
        try:
            url = f"https://rdap.org/domain/{clean_domain}"
            resp = await client.get(url)
            if resp.status_code == 200:
                data = resp.json()
                findings["status"] = data.get("status", [])

                # Events: registration, expiration, last changed
                for ev in data.get("events", []):
                    action = ev.get("eventAction", "")
                    date_val = ev.get("eventDate", "")
                    if action in ("registration", "transfer"):
                        findings["creation_date"] = date_val[:10]
                    elif action == "expiration":
                        findings["expiration_date"] = date_val[:10]
                    elif action == "last changed":
                        findings["last_updated"] = date_val[:10]

                # Entities: Registrar
                for entity in data.get("entities", []):
                    roles = entity.get("roles", [])
                    if "registrar" in roles:
                        vcard = entity.get("vcardArray", [])
                        if len(vcard) > 1:
                            for item in vcard[1]:
                                if item[0] == "fn":
                                    findings["registrar"] = item[3]
                                    break
                        if not findings["registrar"] and entity.get("handle"):
                            findings["registrar"] = entity.get("handle")

                # Nameservers
                for ns in data.get("nameservers", []):
                    ldh = ns.get("ldhName")
                    if ldh:
                        findings["nameservers"].append(ldh.lower())
        except Exception as e:
            logger.debug(f"RDAP query error for {clean_domain}: {e}")

    return {
        "status": "success" if (findings["creation_date"] or findings["registrar"]) else "no_hits",
        "findings": findings
    }
