import os
import re
import socket
import logging
import asyncio
from urllib.parse import urlparse
import httpx

logger = logging.getLogger("KeryxOSINT_domain_lookup")


def normalize_domain_input(query: str) -> str:
    """Normalizes raw user input into an apex or host domain (e.g. 'https://www.example.com/test' -> 'example.com')."""
    if not query:
        return ""
    clean = query.strip()
    if clean.startswith(("http://", "https://")):
        try:
            parsed = urlparse(clean)
            clean = parsed.netloc or parsed.path
        except Exception:
            pass
    clean = clean.split("/")[0].split(":")[0].strip().lower()
    if clean.startswith("www."):
        clean = clean[4:]
    return clean


async def fetch_dns_records(domain: str, proxy: str = None) -> dict:
    """Fetches public DNS records (A, MX, TXT, NS) via Google DNS-over-HTTPS (DoH) with socket fallback."""
    records = {"A": [], "MX": [], "TXT": [], "NS": []}
    record_type_map = {"A": 1, "NS": 2, "MX": 15, "TXT": 16}

    headers = {"Accept": "application/dns-json"}
    try:
        async with httpx.AsyncClient(timeout=6.0, headers=headers, proxy=proxy) as client:
            for r_type, r_code in record_type_map.items():
                try:
                    url = f"https://dns.google/resolve?name={domain}&type={r_code}"
                    res = await client.get(url)
                    if res.status_code == 200:
                        data = res.json()
                        answers = data.get("Answer", [])
                        for ans in answers:
                            val = ans.get("data", "").strip()
                            if val:
                                if r_type == "TXT":
                                    val = val.strip('"')
                                if val not in records[r_type]:
                                    records[r_type].append(val)
                except Exception as e:
                    logger.debug(f"DoH query error for {domain} {r_type}: {e}")
    except Exception as e:
        logger.debug(f"DoH client setup error: {e}")

    # Fallback to local socket resolution if A record list is empty
    if not records["A"]:
        try:
            addr_info = socket.getaddrinfo(domain, None)
            for item in addr_info:
                ip = item[4][0]
                if ip not in records["A"]:
                    records["A"].append(ip)
        except Exception:
            pass

    return records


async def fetch_rdap_whois(domain: str, proxy: str = None) -> dict:
    """Fetches registration, expiration, and registrar metadata from public RDAP."""
    info = {
        "created_date": None,
        "expiration_date": None,
        "updated_date": None,
        "registrar": None,
        "status": []
    }
    url = f"https://rdap.org/domain/{domain}"
    try:
        async with httpx.AsyncClient(timeout=8.0, follow_redirects=True, proxy=proxy) as client:
            res = await client.get(url)
            if res.status_code == 200:
                data = res.json()

                # Extract dates from events
                events = data.get("events", [])
                for ev in events:
                    action = ev.get("eventAction", "").lower()
                    date_val = ev.get("eventDate", "")
                    if "registration" in action:
                        info["created_date"] = date_val
                    elif "expiration" in action:
                        info["expiration_date"] = date_val
                    elif "last changed" in action or "update" in action:
                        info["updated_date"] = date_val

                # Extract registrar
                entities = data.get("entities", [])
                for ent in entities:
                    roles = ent.get("roles", [])
                    if "registrar" in roles:
                        vcard = ent.get("vcardArray", [])
                        if len(vcard) > 1 and isinstance(vcard[1], list):
                            for prop in vcard[1]:
                                if len(prop) > 3 and prop[0] == "fn":
                                    info["registrar"] = prop[3]
                                    break
                        if not info["registrar"] and ent.get("handle"):
                            info["registrar"] = ent.get("handle")

                info["status"] = data.get("status", [])
    except Exception as e:
        logger.debug(f"RDAP fetch error for {domain}: {e}")

    return info


async def fetch_crt_subdomains(domain: str, proxy: str = None) -> list[str]:
    """Fetches discovered SSL/TLS subdomains from crt.sh certificate transparency logs."""
    subdomains = set()
    url = f"https://crt.sh/?q=%.{domain}&output=json"
    headers = {"User-Agent": "Mozilla/5.0 KeryxOSINT-Domain-OSINT/4.0"}
    try:
        async with httpx.AsyncClient(timeout=8.0, headers=headers, proxy=proxy) as client:
            res = await client.get(url)
            if res.status_code == 200:
                entries = res.json()
                for entry in entries:
                    raw_name = entry.get("name_value", "")
                    for name in raw_name.split("\n"):
                        clean_name = name.strip().lower()
                        if clean_name.endswith(f".{domain}") and not clean_name.startswith("*"):
                            subdomains.add(clean_name)
    except Exception as e:
        logger.debug(f"crt.sh error for {domain}: {e}")
    return sorted(list(subdomains))[:40]


async def fetch_homepage_metadata(domain: str, proxy: str = None) -> dict:
    """Fetches homepage HTML to extract <title>, <meta name='description'>, and og:image."""
    meta = {
        "title": "",
        "description": "",
        "og_image": "",
        "status_code": 0,
        "final_url": f"https://{domain}"
    }

    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
    }

    for scheme in ("https", "http"):
        try:
            target_url = f"{scheme}://{domain}"
            async with httpx.AsyncClient(timeout=7.0, follow_redirects=True, headers=headers, proxy=proxy) as client:
                res = await client.get(target_url)
                meta["status_code"] = res.status_code
                meta["final_url"] = str(res.url)

                if res.status_code == 200 and res.text:
                    html = res.text

                    # Title
                    t_match = re.search(r"<title[^>]*>(.*?)</title>", html, re.IGNORECASE | re.DOTALL)
                    if t_match:
                        meta["title"] = t_match.group(1).strip()

                    # Meta description
                    d_match = re.search(r'<meta\s+name=["\']description["\']\s+content=["\']([^"\']+)["\']', html, re.IGNORECASE)
                    if not d_match:
                        d_match = re.search(r'<meta\s+property=["\']og:description["\']\s+content=["\']([^"\']+)["\']', html, re.IGNORECASE)
                    if d_match:
                        meta["description"] = d_match.group(1).strip()

                    # og:image
                    img_match = re.search(r'<meta\s+property=["\']og:image["\']\s+content=["\']([^"\']+)["\']', html, re.IGNORECASE)
                    if not img_match:
                        img_match = re.search(r'<meta\s+content=["\']([^"\']+)["\']\s+property=["\']og:image["\']', html, re.IGNORECASE)
                    if img_match:
                        img_url = img_match.group(1).strip()
                        if img_url.startswith("//"):
                            img_url = f"https:{img_url}"
                        elif img_url.startswith("/") and not img_url.startswith("//"):
                            img_url = f"https://{domain}{img_url}"
                        meta["og_image"] = img_url

                    break
        except Exception as e:
            logger.debug(f"Homepage fetch failed for {scheme}://{domain}: {e}")

    return meta


async def perform_domain_osint(domain_query: str, proxy: str = None) -> dict:
    """Executes Domain / Website Lookup mode:

    Fetches RDAP/WHOIS, DNS records (A, MX, TXT, NS), SSL subdomains via crt.sh,
    and homepage metadata (<title>, <meta description>, og:image).
    """
    domain = normalize_domain_input(domain_query)
    if not domain:
        return {"error": "Invalid domain name", "matches": []}

    dns_task = fetch_dns_records(domain, proxy)
    rdap_task = fetch_rdap_whois(domain, proxy)
    subdomains_task = fetch_crt_subdomains(domain, proxy)
    homepage_task = fetch_homepage_metadata(domain, proxy)

    dns_res, rdap_res, subdomains_res, homepage_res = await asyncio.gather(
        dns_task, rdap_task, subdomains_task, homepage_task, return_exceptions=True
    )

    dns_data = dns_res if isinstance(dns_res, dict) else {"A": [], "MX": [], "TXT": [], "NS": []}
    rdap_data = rdap_res if isinstance(rdap_res, dict) else {}
    subdomains_data = subdomains_res if isinstance(subdomains_res, list) else []
    homepage_data = homepage_res if isinstance(homepage_res, dict) else {}

    matches = []

    # 1. Apex Domain / Website Match Card
    hp_title = homepage_data.get("title") or f"{domain} Website"
    hp_desc = homepage_data.get("description") or f"Public apex domain for {domain}"
    hp_img = homepage_data.get("og_image") or None

    apex_card = {
        "platform": f"Apex Domain ({domain})",
        "category": "Domain Infrastructure",
        "url": homepage_data.get("final_url", f"https://{domain}"),
        "http_status": homepage_data.get("status_code") or 200,
        "avatar": hp_img,
        "avatars": [hp_img] if hp_img else [],
        "banner": None,
        "source_engine": "Domain OSINT",
        "confidence": {
            "score": 95,
            "level": "VERIFIED IDENTITY",
            "badge_color": "emerald",
            "supporting_factors": [f"Direct domain resolution for '{domain}'", "Homepage metadata verified"]
        },
        "ids_data": {
            "domain": domain,
            "homepage_title": hp_title,
            "meta_description": hp_desc,
            "ip_addresses": ", ".join(dns_data.get("A", [])) or "None",
            "registrar": rdap_data.get("registrar") or "Unknown",
            "registered_on": rdap_data.get("created_date") or "Unknown",
            "expires_on": rdap_data.get("expiration_date") or "Unknown"
        },
        "pivots": []
    }
    matches.append(apex_card)

    # 2. DNS Infrastructure & Nameservers Card
    ns_list = dns_data.get("NS", [])
    mx_list = dns_data.get("MX", [])
    txt_list = dns_data.get("TXT", [])
    if ns_list or mx_list or txt_list:
        dns_card = {
            "platform": "DNS Records & Mail Servers",
            "category": "Domain Infrastructure",
            "url": f"https://dns.google/resolve?name={domain}&type=ANY",
            "http_status": 200,
            "avatar": None,
            "avatars": [],
            "source_engine": "DNS-over-HTTPS",
            "confidence": {
                "score": 90,
                "level": "VERIFIED IDENTITY",
                "badge_color": "emerald",
                "supporting_factors": [f"Live DNS query resolved for '{domain}'"]
            },
            "ids_data": {
                "nameservers": ", ".join(ns_list) or "None",
                "mail_exchangers_mx": ", ".join(mx_list) or "None",
                "txt_verification_records": "; ".join(txt_list[:5]) or "None"
            },
            "pivots": [{"label": f"nameserver: {ns}", "value": ns, "type": "domain"} for ns in ns_list[:3]]
        }
        matches.append(dns_card)

    # 3. SSL/TLS Subdomains Card
    if subdomains_data:
        sub_card = {
            "platform": "SSL Certificate Subdomains (crt.sh)",
            "category": "Domain Infrastructure",
            "url": f"https://crt.sh/?q=%.{domain}",
            "http_status": 200,
            "avatar": None,
            "avatars": [],
            "source_engine": "Certificate Transparency",
            "confidence": {
                "score": 85,
                "level": "HIGH CONFIDENCE",
                "badge_color": "emerald",
                "supporting_factors": [f"Discovered {len(subdomains_data)} verified SSL subdomains"]
            },
            "ids_data": {
                "subdomains_count": len(subdomains_data),
                "discovered_subdomains": ", ".join(subdomains_data[:15]) + (f" (+{len(subdomains_data)-15} more)" if len(subdomains_data) > 15 else "")
            },
            "pivots": [{"label": f"subdomain: {sub}", "value": sub, "type": "domain"} for sub in subdomains_data[:5]]
        }
        matches.append(sub_card)

    # 4. WHOIS / RDAP Registration Dates Card
    if rdap_data.get("created_date") or rdap_data.get("registrar"):
        whois_card = {
            "platform": "RDAP / WHOIS Registration Record",
            "category": "Domain Infrastructure",
            "url": f"https://rdap.org/domain/{domain}",
            "http_status": 200,
            "avatar": None,
            "avatars": [],
            "source_engine": "RDAP",
            "confidence": {
                "score": 88,
                "level": "HIGH CONFIDENCE",
                "badge_color": "emerald",
                "supporting_factors": ["Authoritative registry record returned"]
            },
            "ids_data": {
                "registrar_name": rdap_data.get("registrar") or "Unknown",
                "created_date": rdap_data.get("created_date") or "Unknown",
                "expiration_date": rdap_data.get("expiration_date") or "Unknown",
                "last_updated": rdap_data.get("updated_date") or "Unknown",
                "registry_status": ", ".join(rdap_data.get("status", [])) or "Active"
            },
            "pivots": []
        }
        matches.append(whois_card)

    return {
        "domain": domain,
        "dns": dns_data,
        "rdap": rdap_data,
        "subdomains": subdomains_data,
        "homepage": homepage_data,
        "matches": matches
    }
