import re
import logging
import httpx
from urllib.parse import urlparse

logger = logging.getLogger("KeryxOSINT_cert_transparency")


def extract_domain(query: str) -> str | None:
    """Extracts a root domain from an email, URL, or plain domain string."""
    clean = query.strip().lower()
    if "@" in clean:
        parts = clean.split("@")
        return parts[-1] if "." in parts[-1] else None

    if clean.startswith(("http://", "https://")):
        parsed = urlparse(clean)
        return parsed.netloc

    if "." in clean and not re.search(r"\s", clean):
        return clean.strip("/")

    return None


COMMON_EMAIL_PROVIDERS = {
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "icloud.com",
    "protonmail.com", "proton.me", "mail.com", "aol.com", "zoho.com", "yandex.com"
}


async def query_certificate_transparency(target_domain: str) -> dict:
    """Queries crt.sh (free Certificate Transparency logs) to discover logged

    subdomains, registered hostnames, and SSL certificate timeline.
    """
    domain = extract_domain(target_domain)
    if not domain or domain in COMMON_EMAIL_PROVIDERS:
        return {"has_data": False, "reason": "Standard provider or invalid domain"}

    url = f"https://crt.sh/?q={domain}&output=json"
    headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) KeryxOSINT-CT-Scanner/2.5"}

    try:
        async with httpx.AsyncClient(timeout=10.0, headers=headers) as client:
            res = await client.get(url)
            if res.status_code == 200:
                data = res.json()
                if not isinstance(data, list):
                    return {"has_data": False}

                unique_subdomains = set()
                issuers = set()
                records = []

                for cert in data[:40]:  # limit to top 40 certs
                    name_value = cert.get("name_value", "")
                    for sub in name_value.split("\n"):
                        sub_clean = sub.strip().lower()
                        if sub_clean and sub_clean.endswith(domain) and "*" not in sub_clean:
                            unique_subdomains.add(sub_clean)

                    issuer_name = cert.get("issuer_name", "")
                    if "O=" in issuer_name:
                        match = re.search(r"O=([^,]+)", issuer_name)
                        if match:
                            issuers.add(match.group(1).strip('"'))

                return {
                    "has_data": len(unique_subdomains) > 0,
                    "target_domain": domain,
                    "discovered_subdomains": sorted(list(unique_subdomains)),
                    "issuers": sorted(list(issuers)),
                    "total_certificates_found": len(data)
                }
    except Exception as e:
        logger.debug(f"crt.sh CT search failed: {e}")

    return {"has_data": False}
