"""Collector #16: Email Provider & MX/SMTP-Safe Existence Check.

Verifies domain MX validity and expands disposable, role-based,
and corporate email classification alongside existing registration checks without sending spam.
"""

import logging
import httpx

logger = logging.getLogger("KeryxOSINT_email_mx")

DISPOSABLE_DOMAINS = {
    "mailinator.com", "tempmail.com", "10minutemail.com", "guerrillamail.com",
    "sharklasers.com", "yopmail.com", "throwawaymail.com", "trashmail.com",
    "getairmail.com", "temp-mail.org", "fakeinbox.com", "dispostable.com"
}

FREE_MAIL_PROVIDERS = {
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "icloud.com",
    "protonmail.com", "proton.me", "zoho.com", "aol.com", "mail.com"
}

ROLE_BASED_PREFIXES = {
    "admin", "support", "info", "contact", "sales", "help", "security",
    "postmaster", "hostmaster", "billing", "press", "legal", "jobs", "team"
}


async def run(email: str, timeout: float = 5.0) -> dict:
    clean_email = email.strip().lower()
    if not clean_email or "@" not in clean_email:
        return {"status": "skipped", "findings": {}}

    prefix, domain = clean_email.split("@", 1)

    findings = {
        "email": clean_email,
        "prefix": prefix,
        "domain": domain,
        "has_mx": False,
        "mx_servers": [],
        "is_disposable": domain in DISPOSABLE_DOMAINS,
        "is_free_provider": domain in FREE_MAIL_PROVIDERS,
        "is_role_based": prefix in ROLE_BASED_PREFIXES,
        "classification": "Corporate / Custom Domain"
    }

    if findings["is_disposable"]:
        findings["classification"] = "Disposable / Temporary"
    elif findings["is_free_provider"]:
        findings["classification"] = "Free Consumer Webmail"
    elif findings["is_role_based"]:
        findings["classification"] = "Role-Based / Generic Inbox"

    # Query Google DoH for MX records
    try:
        url = f"https://dns.google/resolve?name={domain}&type=MX"
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.get(url)
            if resp.status_code == 200:
                data = resp.json()
                for ans in data.get("Answer", []):
                    mx_val = ans.get("data", "").strip()
                    if mx_val:
                        findings["mx_servers"].append(mx_val)
                if findings["mx_servers"]:
                    findings["has_mx"] = True
    except Exception as e:
        logger.debug(f"DoH MX check error for {domain}: {e}")

    return {
        "status": "success",
        "findings": findings
    }
