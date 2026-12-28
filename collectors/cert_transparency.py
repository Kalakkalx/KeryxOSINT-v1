"""Collector #4: Certificate Transparency (crt.sh) Subdomain & Org Pivot.

Queries crt.sh JSON logs for any discovered domain or organization name
to enumerate all historical SSL subdomains and Subject Alternative Names (SANs).
"""

import logging
from urllib.parse import urlparse
import httpx

logger = logging.getLogger("KeryxOSINT_crt_sh")


async def run(domain_or_org: str, timeout: float = 7.0) -> dict:
    clean_target = domain_or_org.strip().lower()
    if clean_target.startswith("http"):
        clean_target = urlparse(clean_target).netloc
    clean_target = clean_target.split(":")[0].lstrip("www.")

    if not clean_target or len(clean_target) < 3:
        return {"status": "skipped", "subdomains": []}

    headers = {
        "User-Agent": "KeryxOSINT/2.0",
        "Accept": "application/json"
    }

    subdomains = set()
    issuers = set()

    async with httpx.AsyncClient(headers=headers, timeout=timeout, follow_redirects=True) as client:
        try:
            url = f"https://crt.sh/?q=%.{clean_target}&output=json"
            resp = await client.get(url)
            if resp.status_code == 200:
                data = resp.json()
                for cert in data[:150]:
                    name_value = cert.get("name_value", "")
                    for name in name_value.splitlines():
                        name_clean = name.strip().lower().lstrip("*.")
                        if name_clean and "." in name_clean:
                            subdomains.add(name_clean)
                    issuer = cert.get("issuer_name", "")
                    if issuer:
                        # Extract common name or org from issuer
                        issuers.add(issuer.split(",")[0].strip())
        except Exception as e:
            logger.debug(f"crt.sh query error for {clean_target}: {e}")

    sub_list = sorted(list(subdomains))
    return {
        "status": "success" if sub_list else "no_hits",
        "target": clean_target,
        "total_subdomains": len(sub_list),
        "subdomains": sub_list[:100],
        "issuers": list(issuers)[:5]
    }
