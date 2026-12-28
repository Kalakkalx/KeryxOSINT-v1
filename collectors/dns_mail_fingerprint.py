"""Collector #6: DNS, SPF, DMARC & MX Mail Provider Fingerprinting.

Inspects TXT, MX, NS, and SOA records on discovered domains using HTTP DNS-over-HTTPS
to identify exact email providers (Google Workspace, Zoho, ProtonMail, Microsoft 365)
and third-party SaaS tools listed in SPF includes (SendGrid, Mailgun, Zendesk, Salesforce).
"""

import re
import logging
from urllib.parse import urlparse
import httpx

logger = logging.getLogger("KeryxOSINT_dns_fingerprint")

PROVIDER_PATTERNS = {
    "Google Workspace": [r"google\.com", r"googlemail\.com", r"aspmx\.l\.google\.com", r"_spf\.google\.com"],
    "Microsoft 365 / Outlook": [r"outlook\.com", r"protection\.outlook\.com", r"spf\.protection\.outlook\.com"],
    "Proton Mail": [r"protonmail\.ch", r"mailroute\.protonmail\.ch", r"_spf\.protonmail\.ch"],
    "Zoho Mail": [r"zoho\.com", r"zohomail\.com", r"transmail\.net", r"zoho\.in"],
    "Fastmail": [r"fastmail\.com", r"messagingengine\.com"],
    "iCloud Mail": [r"icloud\.com", r"apple\.com", r"mail\.me\.com"],
    "Amazon SES": [r"amazonses\.com"],
    "SendGrid": [r"sendgrid\.net"],
    "Mailgun": [r"mailgun\.org"],
    "Postmark": [r"postmarkapp\.com"]
}

SAAS_SPF_PATTERNS = {
    "SendGrid": r"sendgrid\.net",
    "Mailgun": r"mailgun\.org",
    "Zendesk": r"mail[0-9]*\.zendesk\.com",
    "Salesforce": r"_spf\.salesforce\.com",
    "HubSpot": r"hubspot\.com|hubspotemail\.net",
    "Stripe": r"stripe\.com",
    "Mailchimp": r"servers\.mcsv\.net",
    "Freshdesk": r"freshdesk\.com",
    "Intercom": r"intercom\.com"
}


async def _query_doh(domain: str, record_type: str, client: httpx.AsyncClient) -> list[str]:
    records = []
    try:
        url = f"https://dns.google/resolve?name={domain}&type={record_type}"
        resp = await client.get(url, timeout=3.5)
        if resp.status_code == 200:
            data = resp.json()
            for ans in data.get("Answer", []):
                val = ans.get("data", "").strip('"')
                if val:
                    records.append(val)
    except Exception as e:
        logger.debug(f"DoH query error {domain} {record_type}: {e}")
    return records


async def run(domain: str, timeout: float = 6.0) -> dict:
    clean_domain = domain.strip().lower()
    if clean_domain.startswith("http"):
        clean_domain = urlparse(clean_domain).netloc
    clean_domain = clean_domain.split(":")[0].lstrip("www.")

    if not clean_domain or "." not in clean_domain:
        return {"status": "skipped", "findings": {}}

    findings = {
        "domain": clean_domain,
        "mx_records": [],
        "txt_records": [],
        "ns_records": [],
        "spf_record": None,
        "dmarc_record": None,
        "identified_email_provider": "Unknown / Self-Hosted",
        "saas_integrations": [],
        "has_dmarc_enforcement": False
    }

    async with httpx.AsyncClient(timeout=timeout) as client:
        # 1. Fetch MX records
        mx_raw = await _query_doh(clean_domain, "MX", client)
        findings["mx_records"] = mx_raw

        # 2. Fetch TXT records (SPF)
        txt_raw = await _query_doh(clean_domain, "TXT", client)
        findings["txt_records"] = txt_raw

        # 3. Fetch NS records
        ns_raw = await _query_doh(clean_domain, "NS", client)
        findings["ns_records"] = ns_raw

        # 4. Fetch DMARC record
        dmarc_raw = await _query_doh(f"_dmarc.{clean_domain}", "TXT", client)
        for d in dmarc_raw:
            if "v=dmarc1" in d.lower():
                findings["dmarc_record"] = d
                if "p=reject" in d.lower() or "p=quarantine" in d.lower():
                    findings["has_dmarc_enforcement"] = True

    # Parse SPF
    all_txt = " ".join(findings["txt_records"])
    spf_match = re.search(r"v=spf1\s+([^\"\']+)", all_txt, re.IGNORECASE)
    if spf_match:
        findings["spf_record"] = spf_match.group(0)

    # Provider identification across MX and SPF
    combined_dns_text = " ".join(findings["mx_records"] + findings["txt_records"]).lower()
    for provider, patterns in PROVIDER_PATTERNS.items():
        if any(re.search(pat, combined_dns_text) for pat in patterns):
            findings["identified_email_provider"] = provider
            break

    # SaaS tool identification from SPF includes
    if findings["spf_record"]:
        for saas, pat in SAAS_SPF_PATTERNS.items():
            if re.search(pat, findings["spf_record"], re.IGNORECASE):
                if saas not in findings["saas_integrations"]:
                    findings["saas_integrations"].append(saas)

    return {
        "status": "success" if (findings["mx_records"] or findings["txt_records"]) else "no_hits",
        "findings": findings
    }
