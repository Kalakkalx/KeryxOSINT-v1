"""Modules 601-640: Threat Intel, CVE/Exploit, Malware, Dark Web & Leak Feeds.

All 40 modules are 100% free, zero-API-key checks returning the MODULE_CONTRACT.md schema:
  {"module": str, "category": str, "found": bool, "identifier": str,
   "url": str | None, "data": dict, "error": str | None}
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import csv
import hashlib
import io
import ipaddress
import re
import threading
import time
from typing import Any, Callable
from urllib.parse import quote, urlparse

try:
    from modules.free_batch_01 import (
        make_result,
        safe_get,
        safe_json,
        safe_post,
    )
except ImportError:  # pragma: no cover
    from free_batch_01 import (  # type: ignore
        make_result,
        safe_get,
        safe_json,
        safe_post,
    )

try:
    from modules.free_batch_321_370 import _dork_ddg_bing
except ImportError:  # pragma: no cover
    try:
        from free_batch_321_370 import _dork_ddg_bing  # type: ignore
    except ImportError:  # pragma: no cover
        def _dork_ddg_bing(query: str, limit: int = 10) -> tuple[list[dict[str, str]], list[str]]:
            return [], ["_dork_ddg_bing helper unavailable"]


_CACHE_LOCK = threading.Lock()
_FEED_CACHE: dict[str, tuple[float, Any]] = {}
_CACHE_TTL = 600.0

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


def _clean_host(value: str) -> str:
    raw = (value or "").strip()
    if "://" in raw:
        raw = urlparse(raw).netloc or raw
    return raw.split("/", 1)[0].split(":", 1)[0].strip().lower()


def _is_valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address((value or "").strip())
        return True
    except ValueError:
        return False


def _clean_asn(value: str) -> str:
    raw = (value or "").strip().upper()
    if raw.startswith("AS"):
        raw = raw[2:]
    return f"AS{raw}" if raw.isdigit() else ""


def _cached_get_text(url: str, ttl: float = _CACHE_TTL) -> tuple[str | None, str | None]:
    now = time.time()
    with _CACHE_LOCK:
        cached = _FEED_CACHE.get(url)
        if cached and (now - cached[0]) < ttl:
            return cached[1], None

    resp, err, _ = safe_get(url, timeout=12)
    if err or resp is None:
        return None, err or "No response"
    if resp.status_code != 200:
        return None, f"HTTP {resp.status_code}"
    text = resp.text or ""
    with _CACHE_LOCK:
        _FEED_CACHE[url] = (now, text)
    return text, None


def _cached_get_json(url: str, ttl: float = _CACHE_TTL) -> tuple[Any, str | None]:
    now = time.time()
    with _CACHE_LOCK:
        cached = _FEED_CACHE.get(url)
        if cached and (now - cached[0]) < ttl:
            return cached[1], None

    resp, err, _ = safe_get(url, timeout=12)
    if err or resp is None:
        return None, err or "No response"
    if resp.status_code != 200:
        return None, f"HTTP {resp.status_code}"
    data = safe_json(resp)
    if data is None:
        return None, "Invalid JSON response"
    with _CACHE_LOCK:
        _FEED_CACHE[url] = (now, data)
    return data, None


def _dork_check(
    module_name: str,
    category: str,
    identifier: str,
    dork_query: str,
    search_url: str | None = None,
    limit: int = 10,
) -> dict[str, Any]:
    target = (identifier or "").strip()
    if not target:
        return make_result(module_name, category, identifier, error="Empty target")
    hits, errs = _dork_ddg_bing(dork_query, limit=limit)
    err_msg = "; ".join(errs) if (not hits and errs) else None
    return make_result(
        module_name,
        category,
        target,
        found=bool(hits),
        url=search_url or f"https://duckduckgo.com/?q={quote(dork_query)}",
        data={"query": dork_query, "hit_count": len(hits), "hits": hits},
        error=err_msg,
    )


# ---------------------------------------------------------------------------
# 601-619: Abuse.ch, IP/Network Threat Intel & Sandbox Dorks
# ---------------------------------------------------------------------------

def check_urlhaus_host_api(host: str) -> dict[str, Any]:
    """601: Query URLhaus host API for malicious URLs hosted on a domain or IP."""
    cleaned = _clean_host(host)
    api_url = "https://urlhaus-api.abuse.ch/v1/host/"
    if not cleaned:
        return make_result("urlhaus_host_api", "threat_intel", host, error="Invalid host")
    resp, err, _ = safe_post(api_url, form_data={"host": cleaned})
    if err or resp is None:
        return make_result("urlhaus_host_api", "threat_intel", cleaned, url=api_url, error=err or "No response")
    data = safe_json(resp) or {}
    if data.get("query_status") != "ok":
        return make_result("urlhaus_host_api", "threat_intel", cleaned, url=data.get("urlhaus_reference"), data={"query_status": data.get("query_status")})
    urls = data.get("urls") or []
    return make_result(
        "urlhaus_host_api",
        "threat_intel",
        cleaned,
        found=bool(urls) or int(data.get("url_count") or 0) > 0,
        url=data.get("urlhaus_reference"),
        data={
            "url_count": data.get("url_count", len(urls)),
            "blacklists": data.get("blacklists", {}),
            "urls": urls[:15],
        },
    )


def check_urlhaus_url_api(target_url: str) -> dict[str, Any]:
    """602: Query URLhaus URL API for malware distribution status of a specific URL."""
    raw = (target_url or "").strip()
    api_url = "https://urlhaus-api.abuse.ch/v1/url/"
    if not raw.startswith(("http://", "https://")):
        raw = f"http://{raw}" if raw else ""
    if not raw:
        return make_result("urlhaus_url_api", "threat_intel", target_url, error="Empty URL")
    resp, err, _ = safe_post(api_url, form_data={"url": raw})
    if err or resp is None:
        return make_result("urlhaus_url_api", "threat_intel", raw, url=api_url, error=err or "No response")
    data = safe_json(resp) or {}
    if data.get("query_status") != "ok":
        return make_result("urlhaus_url_api", "threat_intel", raw, data={"query_status": data.get("query_status")})
    return make_result(
        "urlhaus_url_api",
        "threat_intel",
        raw,
        found=True,
        url=data.get("urlhaus_reference"),
        data={
            "id": data.get("id"),
            "url_status": data.get("url_status"),
            "threat": data.get("threat"),
            "tags": data.get("tags") or [],
            "date_added": data.get("date_added"),
            "payloads": (data.get("payloads") or [])[:10],
        },
    )


def check_threatfox_ioc_api(ioc: str) -> dict[str, Any]:
    """603: Search ThreatFox IOC API for IP, domain, URL, or hash indicators."""
    cleaned = (ioc or "").strip()
    api_url = "https://threatfox-api.abuse.ch/api/v1/"
    if not cleaned:
        return make_result("threatfox_ioc_api", "threat_intel", ioc, error="Empty IOC")
    resp, err, _ = safe_post(api_url, json_body={"query": "search_ioc", "search_term": cleaned})
    if err or resp is None:
        return make_result("threatfox_ioc_api", "threat_intel", cleaned, url=api_url, error=err or "No response")
    data = safe_json(resp) or {}
    items = data.get("data")
    if data.get("query_status") != "ok" or not isinstance(items, list) or not items:
        return make_result("threatfox_ioc_api", "threat_intel", cleaned, data={"query_status": data.get("query_status")})
    return make_result(
        "threatfox_ioc_api",
        "threat_intel",
        cleaned,
        found=True,
        url=f"https://threatfox.abuse.ch/browse.php?search=ioc%3A{quote(cleaned)}",
        data={"match_count": len(items), "iocs": items[:10]},
    )


def check_malwarebazaar_hash_api(file_hash: str) -> dict[str, Any]:
    """604: Query MalwareBazaar API for MD5/SHA1/SHA256 malware sample metadata."""
    cleaned = (file_hash or "").strip().lower()
    api_url = "https://mb-api.abuse.ch/api/v1/"
    if not _HEX_RE.match(cleaned) or len(cleaned) not in (32, 40, 64):
        return make_result("malwarebazaar_hash_api", "malware", file_hash, error="Invalid MD5/SHA1/SHA256 hash")
    resp, err, _ = safe_post(api_url, form_data={"query": "get_info", "hash": cleaned})
    if err or resp is None:
        return make_result("malwarebazaar_hash_api", "malware", cleaned, url=api_url, error=err or "No response")
    data = safe_json(resp) or {}
    items = data.get("data")
    if data.get("query_status") != "ok" or not isinstance(items, list) or not items:
        return make_result("malwarebazaar_hash_api", "malware", cleaned, data={"query_status": data.get("query_status")})
    sample = items[0] if isinstance(items[0], dict) else {}
    return make_result(
        "malwarebazaar_hash_api",
        "malware",
        cleaned,
        found=True,
        url=f"https://bazaar.abuse.ch/sample/{sample.get('sha256_hash', cleaned)}/",
        data={
            "sha256_hash": sample.get("sha256_hash"),
            "file_name": sample.get("file_name"),
            "file_type": sample.get("file_type"),
            "signature": sample.get("signature"),
            "tags": sample.get("tags") or [],
            "first_seen": sample.get("first_seen"),
        },
    )


def check_feodo_c2_ipblocklist(ip: str) -> dict[str, Any]:
    """605: Check an IP against Abuse.ch Feodo Tracker C2 JSON blocklist."""
    cleaned = (ip or "").strip()
    feed_url = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
    if not _is_valid_ip(cleaned):
        return make_result("feodo_c2_ipblocklist", "threat_intel", ip, error="Invalid IP address")
    entries, err = _cached_get_json(feed_url)
    if err:
        return make_result("feodo_c2_ipblocklist", "threat_intel", cleaned, url=feed_url, error=err)
    matches = [e for e in (entries or []) if isinstance(e, dict) and e.get("ip_address") == cleaned]
    return make_result(
        "feodo_c2_ipblocklist",
        "threat_intel",
        cleaned,
        found=bool(matches),
        url="https://feodotracker.abuse.ch/blocklist/",
        data={"matches": matches[:10]},
    )


def check_sslbl_ja3_fingerprints(ja3_hash: str) -> dict[str, Any]:
    """606: Check a JA3 MD5 fingerprint against Abuse.ch SSLBL JA3 CSV."""
    cleaned = (ja3_hash or "").strip().lower()
    feed_url = "https://sslbl.abuse.ch/blacklist/ja3_fingerprints.csv"
    if not _HEX_RE.match(cleaned) or len(cleaned) != 32:
        return make_result("sslbl_ja3_fingerprints", "malware", ja3_hash, error="Invalid 32-char JA3 MD5 hash")
    text, err = _cached_get_text(feed_url)
    if err or text is None:
        return make_result("sslbl_ja3_fingerprints", "malware", cleaned, url=feed_url, error=err)
    matches: list[dict[str, str]] = []
    for row in csv.reader(io.StringIO(text)):
        if not row or row[0].startswith("#"):
            continue
        if row[0].strip().lower() == cleaned:
            matches.append({
                "ja3_md5": row[0].strip(),
                "first_seen": row[1].strip() if len(row) > 1 else "",
                "last_seen": row[2].strip() if len(row) > 2 else "",
                "listing_reason": row[3].strip() if len(row) > 3 else "",
            })
    return make_result(
        "sslbl_ja3_fingerprints",
        "malware",
        cleaned,
        found=bool(matches),
        url="https://sslbl.abuse.ch/ja3-fingerprints/",
        data={"matches": matches},
    )


def check_sslbl_ipblacklist(ip: str) -> dict[str, Any]:
    """607: Check an IP against Abuse.ch SSLBL malicious SSL certificate IP blacklist."""
    cleaned = (ip or "").strip()
    feed_url = "https://sslbl.abuse.ch/blacklist/sslipblacklist.csv"
    if not _is_valid_ip(cleaned):
        return make_result("sslbl_ipblacklist", "threat_intel", ip, error="Invalid IP address")
    text, err = _cached_get_text(feed_url)
    if err or text is None:
        return make_result("sslbl_ipblacklist", "threat_intel", cleaned, url=feed_url, error=err)
    matches: list[dict[str, str]] = []
    for row in csv.reader(io.StringIO(text)):
        if not row or row[0].startswith("#"):
            continue
        if len(row) >= 2 and row[1].strip() == cleaned:
            matches.append({
                "first_seen": row[0].strip(),
                "dst_ip": row[1].strip(),
                "dst_port": row[2].strip() if len(row) > 2 else "",
            })
    return make_result(
        "sslbl_ipblacklist",
        "threat_intel",
        cleaned,
        found=bool(matches),
        url="https://sslbl.abuse.ch/blacklist/",
        data={"matches": matches[:15]},
    )


def check_urlscan_ip_search(ip: str) -> dict[str, Any]:
    """608: Query urlscan.io public search API for recent scans involving an IP."""
    cleaned = (ip or "").strip()
    if not _is_valid_ip(cleaned):
        return make_result("urlscan_ip_search", "threat_intel", ip, error="Invalid IP address")
    api_url = f"https://urlscan.io/api/v1/search/?q=ip:{quote(cleaned)}&size=10"
    resp, err, _ = safe_get(api_url)
    if err or resp is None:
        return make_result("urlscan_ip_search", "threat_intel", cleaned, url=api_url, error=err or "No response")
    if resp.status_code != 200:
        return make_result("urlscan_ip_search", "threat_intel", cleaned, url=api_url, error=f"HTTP {resp.status_code}")
    data = safe_json(resp) or {}
    results = data.get("results") or []
    summary = [
        {
            "url": (r.get("page") or {}).get("url"),
            "domain": (r.get("page") or {}).get("domain"),
            "asn": (r.get("page") or {}).get("asn"),
            "time": (r.get("task") or {}).get("time"),
            "report": r.get("result"),
        }
        for r in results[:10]
        if isinstance(r, dict)
    ]
    return make_result(
        "urlscan_ip_search",
        "threat_intel",
        cleaned,
        found=bool(summary),
        url=f"https://urlscan.io/search/#ip:{quote(cleaned)}",
        data={"total": data.get("total", len(summary)), "results": summary},
    )


def check_greynoise_community_ip(ip: str) -> dict[str, Any]:
    """609: Query GreyNoise Community API for internet scanner/RIOT classification."""
    cleaned = (ip or "").strip()
    if not _is_valid_ip(cleaned):
        return make_result("greynoise_community_ip", "threat_intel", ip, error="Invalid IP address")
    api_url = f"https://api.greynoise.io/v3/community/{quote(cleaned)}"
    resp, err, _ = safe_get(api_url)
    if err or resp is None:
        return make_result("greynoise_community_ip", "threat_intel", cleaned, url=api_url, error=err or "No response")
    if resp.status_code == 404:
        return make_result("greynoise_community_ip", "threat_intel", cleaned, url=f"https://viz.greynoise.io/ip/{cleaned}")
    if resp.status_code != 200:
        return make_result("greynoise_community_ip", "threat_intel", cleaned, url=api_url, error=f"HTTP {resp.status_code}")
    data = safe_json(resp) or {}
    found = bool(data.get("noise") or data.get("riot") or data.get("classification"))
    return make_result(
        "greynoise_community_ip",
        "threat_intel",
        cleaned,
        found=found,
        url=data.get("link") or f"https://viz.greynoise.io/ip/{cleaned}",
        data={
            "noise": data.get("noise"),
            "riot": data.get("riot"),
            "classification": data.get("classification"),
            "name": data.get("name"),
            "last_seen": data.get("last_seen"),
        },
    )


def check_shodan_internetdb_ip(ip: str) -> dict[str, Any]:
    """610: Query Shodan InternetDB for open ports, CPEs, tags, and CVEs on an IP."""
    cleaned = (ip or "").strip()
    if not _is_valid_ip(cleaned):
        return make_result("shodan_internetdb_ip", "threat_intel", ip, error="Invalid IP address")
    api_url = f"https://internetdb.shodan.io/{quote(cleaned)}"
    resp, err, _ = safe_get(api_url)
    if err or resp is None:
        return make_result("shodan_internetdb_ip", "threat_intel", cleaned, url=api_url, error=err or "No response")
    if resp.status_code == 404:
        return make_result("shodan_internetdb_ip", "threat_intel", cleaned, url=f"https://www.shodan.io/host/{cleaned}")
    if resp.status_code != 200:
        return make_result("shodan_internetdb_ip", "threat_intel", cleaned, url=api_url, error=f"HTTP {resp.status_code}")
    data = safe_json(resp) or {}
    has_data = any(bool(data.get(k)) for k in ("ports", "hostnames", "cpes", "vulns", "tags"))
    return make_result(
        "shodan_internetdb_ip",
        "threat_intel",
        cleaned,
        found=has_data,
        url=f"https://www.shodan.io/host/{cleaned}",
        data={
            "ports": data.get("ports") or [],
            "hostnames": data.get("hostnames") or [],
            "cpes": data.get("cpes") or [],
            "vulns": data.get("vulns") or [],
            "tags": data.get("tags") or [],
        },
    )


def check_bgpview_ip_asn(ip: str) -> dict[str, Any]:
    """611: Query BGPView API for IP prefix, ASN ownership, and RIR allocation."""
    cleaned = (ip or "").strip()
    if not _is_valid_ip(cleaned):
        return make_result("bgpview_ip_asn", "network_intel", ip, error="Invalid IP address")
    api_url = f"https://api.bgpview.io/ip/{quote(cleaned)}"
    resp, err, _ = safe_get(api_url)
    if err or resp is None:
        return make_result("bgpview_ip_asn", "network_intel", cleaned, url=api_url, error=err or "No response")
    if resp.status_code != 200:
        return make_result("bgpview_ip_asn", "network_intel", cleaned, url=api_url, error=f"HTTP {resp.status_code}")
    payload = safe_json(resp) or {}
    inner = payload.get("data") or {}
    prefixes = inner.get("prefixes") or []
    return make_result(
        "bgpview_ip_asn",
        "network_intel",
        cleaned,
        found=payload.get("status") == "ok" and bool(prefixes),
        url=f"https://bgpview.io/ip/{cleaned}",
        data={
            "ptr_record": inner.get("ptr_record"),
            "rir_allocation": inner.get("rir_allocation"),
            "prefixes": prefixes[:5],
        },
    )


def check_ripestat_abuse_contact(ip: str) -> dict[str, Any]:
    """612: Query RIPEstat abuse-contact-finder API for an IP or prefix."""
    cleaned = (ip or "").strip()
    if not cleaned:
        return make_result("ripestat_abuse_contact", "network_intel", ip, error="Empty resource")
    api_url = f"https://stat.ripe.net/data/abuse-contact-finder/data.json?resource={quote(cleaned)}"
    resp, err, _ = safe_get(api_url)
    if err or resp is None:
        return make_result("ripestat_abuse_contact", "network_intel", cleaned, url=api_url, error=err or "No response")
    if resp.status_code != 200:
        return make_result("ripestat_abuse_contact", "network_intel", cleaned, url=api_url, error=f"HTTP {resp.status_code}")
    payload = safe_json(resp) or {}
    inner = payload.get("data") or {}
    contacts = inner.get("abuse_contacts") or []
    anti_abuse = inner.get("anti_abuse_contacts") or {}
    return make_result(
        "ripestat_abuse_contact",
        "network_intel",
        cleaned,
        found=bool(contacts or anti_abuse.get("abuse_c")),
        url=f"https://stat.ripe.net/app/launchpad/{quote(cleaned)}",
        data={
            "abuse_contacts": contacts,
            "anti_abuse_contacts": anti_abuse,
            "holder_info": inner.get("holder_info"),
        },
    )


def check_ripestat_announced_prefixes(asn: str) -> dict[str, Any]:
    """613: Query RIPEstat announced-prefixes API for all IPv4/IPv6 prefixes of an ASN."""
    cleaned = _clean_asn(asn)
    if not cleaned:
        return make_result("ripestat_announced_prefixes", "network_intel", asn, error="Invalid ASN")
    api_url = f"https://stat.ripe.net/data/announced-prefixes/data.json?resource={quote(cleaned)}"
    resp, err, _ = safe_get(api_url)
    if err or resp is None:
        return make_result("ripestat_announced_prefixes", "network_intel", cleaned, url=api_url, error=err or "No response")
    if resp.status_code != 200:
        return make_result("ripestat_announced_prefixes", "network_intel", cleaned, url=api_url, error=f"HTTP {resp.status_code}")
    payload = safe_json(resp) or {}
    prefixes = (payload.get("data") or {}).get("prefixes") or []
    return make_result(
        "ripestat_announced_prefixes",
        "network_intel",
        cleaned,
        found=bool(prefixes),
        url=f"https://stat.ripe.net/app/launchpad/{cleaned}",
        data={
            "prefix_count": len(prefixes),
            "prefixes": [p.get("prefix") for p in prefixes[:30] if isinstance(p, dict)],
        },
    )


def check_abuseipdb_dork(target: str) -> dict[str, Any]:
    """614: Search public AbuseIPDB reputation mentions via search dork."""
    cleaned = (target or "").strip()
    return _dork_check(
        "abuseipdb_dork",
        "threat_intel",
        cleaned,
        f'site:abuseipdb.com/check "{cleaned}"',
        search_url=f"https://www.abuseipdb.com/check/{quote(cleaned)}",
    )


def check_talos_reputation_dork(target: str) -> dict[str, Any]:
    """615: Search Cisco Talos Intelligence reputation mentions via public dork."""
    cleaned = (target or "").strip()
    return _dork_check(
        "talos_reputation_dork",
        "threat_intel",
        cleaned,
        f'site:talosintelligence.com "{cleaned}"',
        search_url=f"https://talosintelligence.com/reputation_center/lookup?search={quote(cleaned)}",
    )


def check_virustotal_public_dork(target: str) -> dict[str, Any]:
    """616: Search public VirusTotal GUI mentions for IP/domain/hash via dork."""
    cleaned = (target or "").strip()
    return _dork_check(
        "virustotal_public_dork",
        "threat_intel",
        cleaned,
        f'site:virustotal.com "{cleaned}"',
        search_url=f"https://www.virustotal.com/gui/search/{quote(cleaned)}",
    )


def check_hybrid_analysis_dork(target: str) -> dict[str, Any]:
    """617: Search public Hybrid-Analysis sandbox reports via dork."""
    cleaned = (target or "").strip()
    return _dork_check(
        "hybrid_analysis_dork",
        "malware",
        cleaned,
        f'site:hybrid-analysis.com "{cleaned}"',
        search_url=f"https://www.hybrid-analysis.com/search?query={quote(cleaned)}",
    )


def check_anyrun_sandbox_dork(target: str) -> dict[str, Any]:
    """618: Search public Any.Run interactive sandbox tasks via dork."""
    cleaned = (target or "").strip()
    return _dork_check(
        "anyrun_sandbox_dork",
        "malware",
        cleaned,
        f'site:app.any.run "{cleaned}"',
        search_url="https://app.any.run/submissions/",
    )


def check_joesandbox_dork(target: str) -> dict[str, Any]:
    """619: Search public JoeSandbox malware analysis reports via dork."""
    cleaned = (target or "").strip()
    return _dork_check(
        "joesandbox_dork",
        "malware",
        cleaned,
        f'site:joesandbox.com "{cleaned}"',
        search_url=f"https://www.joesandbox.com/search?q={quote(cleaned)}",
    )


# ---------------------------------------------------------------------------
# 620-630: Dark Web, Ransomware, CVE/Exploit & Hash/Breach Feeds
# ---------------------------------------------------------------------------

def check_ahmia_onion_search(query: str) -> dict[str, Any]:
    """620: Search Ahmia.fi clearnet Tor onion index for dark web mentions."""
    cleaned = (query or "").strip()
    if not cleaned:
        return make_result("ahmia_onion_search", "dark_web", query, error="Empty query")
    url = f"https://ahmia.fi/search/?q={quote(cleaned)}"
    resp, err, _ = safe_get(url)
    if err or resp is None:
        return make_result("ahmia_onion_search", "dark_web", cleaned, url=url, error=err or "No response")
    if resp.status_code != 200:
        return make_result("ahmia_onion_search", "dark_web", cleaned, url=url, error=f"HTTP {resp.status_code}")
    body = resp.text or ""
    onions = sorted(set(re.findall(r"https?://[a-z2-7]{16,56}\.onion[^\s\"'<>]*", body, re.IGNORECASE)))
    titles = re.findall(r'<li class="result">.*?<h4>\s*<a[^>]*>(.*?)</a>', body, re.DOTALL | re.IGNORECASE)
    clean_titles = [re.sub(r"<[^>]+>", "", t).strip() for t in titles[:10]]
    return make_result(
        "ahmia_onion_search",
        "dark_web",
        cleaned,
        found=bool(onions or clean_titles),
        url=url,
        data={"onion_count": len(onions), "onions": onions[:15], "titles": clean_titles},
    )


def check_ransomware_live_victims(query: str) -> dict[str, Any]:
    """621: Search Ransomware.live v2 API for claimed ransomware victims."""
    cleaned = (query or "").strip()
    if not cleaned:
        return make_result("ransomware_live_victims", "dark_web", query, error="Empty query")
    api_url = f"https://api.ransomware.live/v2/searchvictims/{quote(cleaned)}"
    resp, err, _ = safe_get(api_url)
    if err or resp is None:
        return make_result("ransomware_live_victims", "dark_web", cleaned, url=api_url, error=err or "No response")
    if resp.status_code != 200:
        return make_result("ransomware_live_victims", "dark_web", cleaned, url=api_url, error=f"HTTP {resp.status_code}")
    data = safe_json(resp)
    victims = data if isinstance(data, list) else []
    return make_result(
        "ransomware_live_victims",
        "dark_web",
        cleaned,
        found=bool(victims),
        url=f"https://www.ransomware.live/#/search?q={quote(cleaned)}",
        data={"victim_count": len(victims), "victims": victims[:15]},
    )


def check_ransomware_live_groups(query: str) -> dict[str, Any]:
    """622: Search Ransomware.live v2 groups directory for ransomware group profiles."""
    cleaned = (query or "").strip().lower()
    api_url = "https://api.ransomware.live/v2/groups"
    if not cleaned:
        return make_result("ransomware_live_groups", "dark_web", query, error="Empty query")
    groups, err = _cached_get_json(api_url, ttl=900.0)
    if err:
        return make_result("ransomware_live_groups", "dark_web", cleaned, url=api_url, error=err)
    matches = []
    for g in (groups or []):
        if not isinstance(g, dict):
            continue
        blob = f"{g.get('name', '')} {g.get('description', '')}".lower()
        if cleaned in blob:
            matches.append({
                "name": g.get("name"),
                "description": (g.get("description") or "")[:240],
                "locations_count": len(g.get("locations") or []),
            })
    return make_result(
        "ransomware_live_groups",
        "dark_web",
        cleaned,
        found=bool(matches),
        url="https://www.ransomware.live/groups",
        data={"match_count": len(matches), "groups": matches[:15]},
    )


def check_cisa_kev_catalog(cve_or_keyword: str) -> dict[str, Any]:
    """623: Check CISA Known Exploited Vulnerabilities (KEV) JSON catalog."""
    cleaned = (cve_or_keyword or "").strip().lower()
    feed_url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    if not cleaned:
        return make_result("cisa_kev_catalog", "cve_exploit", cve_or_keyword, error="Empty query")
    catalog, err = _cached_get_json(feed_url, ttl=900.0)
    if err or not isinstance(catalog, dict):
        return make_result("cisa_kev_catalog", "cve_exploit", cleaned, url=feed_url, error=err or "Invalid catalog")
    vulns = catalog.get("vulnerabilities") or []
    matches = []
    for v in vulns:
        if not isinstance(v, dict):
            continue
        blob = " ".join(
            str(v.get(k) or "") for k in ("cveID", "vendorProject", "product", "vulnerabilityName")
        ).lower()
        if cleaned in blob:
            matches.append({
                "cveID": v.get("cveID"),
                "vendorProject": v.get("vendorProject"),
                "product": v.get("product"),
                "vulnerabilityName": v.get("vulnerabilityName"),
                "dateAdded": v.get("dateAdded"),
                "dueDate": v.get("dueDate"),
                "knownRansomwareCampaignUse": v.get("knownRansomwareCampaignUse"),
            })
    return make_result(
        "cisa_kev_catalog",
        "cve_exploit",
        cve_or_keyword.strip(),
        found=bool(matches),
        url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        data={"match_count": len(matches), "vulnerabilities": matches[:15]},
    )


def check_epss_cve_score(cve_id: str) -> dict[str, Any]:
    """624: Query FIRST.org EPSS API for CVE exploitation probability score."""
    cleaned = (cve_id or "").strip().upper()
    if not _CVE_RE.match(cleaned):
        return make_result("epss_cve_score", "cve_exploit", cve_id, error="Invalid CVE ID")
    api_url = f"https://api.first.org/data/v1/epss?cve={quote(cleaned)}"
    resp, err, _ = safe_get(api_url)
    if err or resp is None:
        return make_result("epss_cve_score", "cve_exploit", cleaned, url=api_url, error=err or "No response")
    if resp.status_code != 200:
        return make_result("epss_cve_score", "cve_exploit", cleaned, url=api_url, error=f"HTTP {resp.status_code}")
    payload = safe_json(resp) or {}
    items = payload.get("data") or []
    if not items:
        return make_result("epss_cve_score", "cve_exploit", cleaned, url=api_url)
    entry = items[0]
    return make_result(
        "epss_cve_score",
        "cve_exploit",
        cleaned,
        found=True,
        url=api_url,
        data={
            "cve": entry.get("cve"),
            "epss": entry.get("epss"),
            "percentile": entry.get("percentile"),
            "date": entry.get("date"),
        },
    )


def check_nvd_cve_v2(cve_id: str) -> dict[str, Any]:
    """625: Query NIST NVD CVE 2.0 API for CVSS scores, descriptions, and references."""
    cleaned = (cve_id or "").strip().upper()
    if not _CVE_RE.match(cleaned):
        return make_result("nvd_cve_v2", "cve_exploit", cve_id, error="Invalid CVE ID")
    api_url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={quote(cleaned)}"
    resp, err, _ = safe_get(api_url, timeout=10)
    if err or resp is None:
        return make_result("nvd_cve_v2", "cve_exploit", cleaned, url=api_url, error=err or "No response")
    if resp.status_code != 200:
        return make_result("nvd_cve_v2", "cve_exploit", cleaned, url=api_url, error=f"HTTP {resp.status_code}")
    payload = safe_json(resp) or {}
    vulns = payload.get("vulnerabilities") or []
    if not vulns:
        return make_result("nvd_cve_v2", "cve_exploit", cleaned, url=f"https://nvd.nist.gov/vuln/detail/{cleaned}")
    cve_obj = (vulns[0] or {}).get("cve") or {}
    descs = [d.get("value") for d in (cve_obj.get("descriptions") or []) if d.get("lang") == "en"]
    return make_result(
        "nvd_cve_v2",
        "cve_exploit",
        cleaned,
        found=True,
        url=f"https://nvd.nist.gov/vuln/detail/{cleaned}",
        data={
            "id": cve_obj.get("id"),
            "vulnStatus": cve_obj.get("vulnStatus"),
            "published": cve_obj.get("published"),
            "description": descs[0] if descs else "",
            "metrics": cve_obj.get("metrics") or {},
        },
    )


def check_osv_dev_query(package_or_commit: str) -> dict[str, Any]:
    """626: Query OSV.dev vulnerability database by package name or Git commit hash."""
    cleaned = (package_or_commit or "").strip()
    api_url = "https://api.osv.dev/v1/query"
    if not cleaned:
        return make_result("osv_dev_query", "cve_exploit", package_or_commit, error="Empty package/commit")
    if _HEX_RE.match(cleaned) and len(cleaned) == 40:
        body: dict[str, Any] = {"commit": cleaned.lower()}
    else:
        body = {"package": {"name": cleaned}}
    resp, err, _ = safe_post(api_url, json_body=body)
    if err or resp is None:
        return make_result("osv_dev_query", "cve_exploit", cleaned, url=api_url, error=err or "No response")
    if resp.status_code != 200:
        return make_result("osv_dev_query", "cve_exploit", cleaned, url=api_url, error=f"HTTP {resp.status_code}")
    data = safe_json(resp) or {}
    vulns = data.get("vulns") or []
    summary = [
        {"id": v.get("id"), "summary": v.get("summary"), "aliases": v.get("aliases") or []}
        for v in vulns[:15]
        if isinstance(v, dict)
    ]
    return make_result(
        "osv_dev_query",
        "cve_exploit",
        cleaned,
        found=bool(summary),
        url=f"https://osv.dev/list?q={quote(cleaned)}",
        data={"vuln_count": len(vulns), "vulns": summary},
    )


def check_github_advisories_cve(cve_id: str) -> dict[str, Any]:
    """627: Query GitHub Security Advisories public REST API by CVE ID."""
    cleaned = (cve_id or "").strip().upper()
    if not _CVE_RE.match(cleaned):
        return make_result("github_advisories_cve", "cve_exploit", cve_id, error="Invalid CVE ID")
    api_url = f"https://api.github.com/advisories?cve_id={quote(cleaned)}"
    resp, err, _ = safe_get(api_url, headers={"Accept": "application/vnd.github+json"})
    if err or resp is None:
        return make_result("github_advisories_cve", "cve_exploit", cleaned, url=api_url, error=err or "No response")
    if resp.status_code != 200:
        return make_result("github_advisories_cve", "cve_exploit", cleaned, url=api_url, error=f"HTTP {resp.status_code}")
    items = safe_json(resp)
    if not isinstance(items, list) or not items:
        return make_result("github_advisories_cve", "cve_exploit", cleaned, url=f"https://github.com/advisories?query={cleaned}")
    advisories = [
        {
            "ghsa_id": a.get("ghsa_id"),
            "severity": a.get("severity"),
            "summary": a.get("summary"),
            "html_url": a.get("html_url"),
        }
        for a in items[:10]
        if isinstance(a, dict)
    ]
    return make_result(
        "github_advisories_cve",
        "cve_exploit",
        cleaned,
        found=bool(advisories),
        url=advisories[0].get("html_url") if advisories else api_url,
        data={"advisories": advisories},
    )


def check_circl_cve_lookup(cve_id: str) -> dict[str, Any]:
    """628: Query CIRCL CVE Search public API for vulnerability metadata."""
    cleaned = (cve_id or "").strip().upper()
    if not _CVE_RE.match(cleaned):
        return make_result("circl_cve_lookup", "cve_exploit", cve_id, error="Invalid CVE ID")
    api_url = f"https://cve.circl.lu/api/cve/{quote(cleaned)}"
    resp, err, _ = safe_get(api_url)
    if err or resp is None:
        return make_result("circl_cve_lookup", "cve_exploit", cleaned, url=api_url, error=err or "No response")
    if resp.status_code == 404:
        return make_result("circl_cve_lookup", "cve_exploit", cleaned, url=f"https://cve.circl.lu/cve/{cleaned}")
    if resp.status_code != 200:
        return make_result("circl_cve_lookup", "cve_exploit", cleaned, url=api_url, error=f"HTTP {resp.status_code}")
    data = safe_json(resp)
    if not isinstance(data, dict) or not (data.get("id") or data.get("cveMetadata")):
        return make_result("circl_cve_lookup", "cve_exploit", cleaned, url=f"https://cve.circl.lu/cve/{cleaned}")
    return make_result(
        "circl_cve_lookup",
        "cve_exploit",
        cleaned,
        found=True,
        url=f"https://cve.circl.lu/cve/{cleaned}",
        data={
            "id": data.get("id") or (data.get("cveMetadata") or {}).get("cveId"),
            "cvss": data.get("cvss"),
            "summary": data.get("summary") or "",
            "cwe": data.get("cwe"),
        },
    )


def check_circl_hashlookup(file_hash: str) -> dict[str, Any]:
    """629: Query CIRCL Hashlookup (NSRL/known-good file database) by MD5/SHA1/SHA256."""
    cleaned = (file_hash or "").strip().lower()
    algo_map = {32: "md5", 40: "sha1", 64: "sha256"}
    algo = algo_map.get(len(cleaned))
    if not algo or not _HEX_RE.match(cleaned):
        return make_result("circl_hashlookup", "malware", file_hash, error="Invalid MD5/SHA1/SHA256 hash")
    api_url = f"https://hashlookup.circl.lu/lookup/{algo}/{cleaned}"
    resp, err, _ = safe_get(api_url)
    if err or resp is None:
        return make_result("circl_hashlookup", "malware", cleaned, url=api_url, error=err or "No response")
    if resp.status_code == 404:
        return make_result("circl_hashlookup", "malware", cleaned, url=api_url)
    if resp.status_code != 200:
        return make_result("circl_hashlookup", "malware", cleaned, url=api_url, error=f"HTTP {resp.status_code}")
    data = safe_json(resp)
    if not isinstance(data, dict) or not data:
        return make_result("circl_hashlookup", "malware", cleaned, url=api_url)
    return make_result(
        "circl_hashlookup",
        "malware",
        cleaned,
        found=True,
        url=api_url,
        data={
            "FileName": data.get("FileName"),
            "FileSize": data.get("FileSize"),
            "KnownMalicious": data.get("KnownMalicious"),
            "ProductCode": data.get("ProductCode"),
            "SHA-256": data.get("SHA-256"),
        },
    )


def check_hibp_pwned_passwords(password_or_sha1: str) -> dict[str, Any]:
    """630: Check HIBP Pwned Passwords via k-anonymity SHA-1 5-char prefix range API."""
    raw = password_or_sha1 or ""
    if not raw:
        return make_result("hibp_pwned_passwords", "leak_feeds", password_or_sha1, error="Empty input")
    if _HEX_RE.match(raw.strip()) and len(raw.strip()) == 40:
        sha1_hex = raw.strip().upper()
    else:
        sha1_hex = hashlib.sha1(raw.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1_hex[:5], sha1_hex[5:]
    api_url = f"https://api.pwnedpasswords.com/range/{prefix}"
    resp, err, _ = safe_get(api_url)
    if err or resp is None:
        return make_result("hibp_pwned_passwords", "leak_feeds", prefix, url=api_url, error=err or "No response")
    if resp.status_code != 200:
        return make_result("hibp_pwned_passwords", "leak_feeds", prefix, url=api_url, error=f"HTTP {resp.status_code}")
    count = 0
    for line in (resp.text or "").splitlines():
        parts = line.strip().split(":", 1)
        if len(parts) == 2 and parts[0].upper() == suffix:
            try:
                count = int(parts[1])
            except ValueError:
                count = 1
            break
    return make_result(
        "hibp_pwned_passwords",
        "leak_feeds",
        f"{prefix}...",
        found=count > 0,
        url="https://haveibeenpwned.com/Passwords",
        data={"sha1_prefix": prefix, "pwned_count": count},
    )


# ---------------------------------------------------------------------------
# 631-640: Exploit/Paste Dorks, Stealer Logs & Breach Analytics
# ---------------------------------------------------------------------------

def check_exploitdb_dork(target: str) -> dict[str, Any]:
    """631: Search Exploit-DB public entries via search dork."""
    cleaned = (target or "").strip()
    return _dork_check(
        "exploitdb_dork",
        "cve_exploit",
        cleaned,
        f'site:exploit-db.com "{cleaned}"',
        search_url=f"https://www.exploit-db.com/search?q={quote(cleaned)}",
    )


def check_packetstorm_dork(target: str) -> dict[str, Any]:
    """632: Search PacketStormSecurity public advisories/exploits via dork."""
    cleaned = (target or "").strip()
    return _dork_check(
        "packetstorm_dork",
        "cve_exploit",
        cleaned,
        f'site:packetstormsecurity.com "{cleaned}"',
        search_url=f"https://packetstormsecurity.com/search/?q={quote(cleaned)}",
    )


def check_pastebin_dork(target: str) -> dict[str, Any]:
    """633: Search Pastebin public paste mentions via dork."""
    cleaned = (target or "").strip()
    return _dork_check(
        "pastebin_dork",
        "leak_feeds",
        cleaned,
        f'site:pastebin.com "{cleaned}"',
    )


def check_rentry_ghostbin_dork(target: str) -> dict[str, Any]:
    """634: Search Rentry and Ghostbin paste mentions via dork."""
    cleaned = (target or "").strip()
    return _dork_check(
        "rentry_ghostbin_dork",
        "leak_feeds",
        cleaned,
        f'(site:rentry.co OR site:rentry.org OR site:ghostbin.me) "{cleaned}"',
    )


def check_github_gist_mentions(query: str) -> dict[str, Any]:
    """635: Search GitHub public code/gist mentions (API with dork fallback)."""
    cleaned = (query or "").strip()
    if not cleaned:
        return make_result("github_gist_mentions", "leak_feeds", query, error="Empty query")
    api_url = f"https://api.github.com/search/code?q={quote(cleaned)}&per_page=10"
    resp, err, _ = safe_get(api_url, headers={"Accept": "application/vnd.github+json"})
    if resp is not None and resp.status_code == 200:
        data = safe_json(resp) or {}
        items = data.get("items") or []
        hits = [
            {"name": i.get("name"), "repo": (i.get("repository") or {}).get("full_name"), "url": i.get("html_url")}
            for i in items[:10]
            if isinstance(i, dict)
        ]
        return make_result(
            "github_gist_mentions",
            "leak_feeds",
            cleaned,
            found=bool(hits),
            url=f"https://gist.github.com/search?q={quote(cleaned)}",
            data={"source": "github_api", "total_count": data.get("total_count", len(hits)), "hits": hits},
        )
    return _dork_check(
        "github_gist_mentions",
        "leak_feeds",
        cleaned,
        f'site:gist.github.com "{cleaned}"',
        search_url=f"https://gist.github.com/search?q={quote(cleaned)}",
    )


def check_gitlab_snippets_dork(target: str) -> dict[str, Any]:
    """636: Search GitLab public snippets for target mentions via dork."""
    cleaned = (target or "").strip()
    return _dork_check(
        "gitlab_snippets_dork",
        "leak_feeds",
        cleaned,
        f'(site:gitlab.com/*/snippets OR site:gitlab.com/-/snippets) "{cleaned}"',
    )


def check_hudsonrock_cavalier_email(email: str) -> dict[str, Any]:
    """637: Query Hudson Rock Cavalier API for infostealer infections by email."""
    cleaned = (email or "").strip().lower()
    if "@" not in cleaned:
        return make_result("hudsonrock_cavalier_email", "leak_feeds", email, error="Invalid email address")
    api_url = f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?email={quote(cleaned)}"
    resp, err, _ = safe_get(api_url)
    if err or resp is None:
        return make_result("hudsonrock_cavalier_email", "leak_feeds", cleaned, url=api_url, error=err or "No response")
    if resp.status_code != 200:
        return make_result("hudsonrock_cavalier_email", "leak_feeds", cleaned, url=api_url, error=f"HTTP {resp.status_code}")
    data = safe_json(resp) or {}
    stealers = data.get("stealers") or []
    return make_result(
        "hudsonrock_cavalier_email",
        "leak_feeds",
        cleaned,
        found=bool(stealers),
        url=api_url,
        data={"stealer_count": len(stealers), "stealers": stealers[:10]},
    )


def check_hudsonrock_cavalier_username(username: str) -> dict[str, Any]:
    """638: Query Hudson Rock Cavalier API for infostealer infections by username."""
    cleaned = (username or "").strip()
    if not cleaned:
        return make_result("hudsonrock_cavalier_username", "leak_feeds", username, error="Empty username")
    api_url = f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-username?username={quote(cleaned)}"
    resp, err, _ = safe_get(api_url)
    if err or resp is None:
        return make_result("hudsonrock_cavalier_username", "leak_feeds", cleaned, url=api_url, error=err or "No response")
    if resp.status_code != 200:
        return make_result("hudsonrock_cavalier_username", "leak_feeds", cleaned, url=api_url, error=f"HTTP {resp.status_code}")
    data = safe_json(resp) or {}
    stealers = data.get("stealers") or []
    return make_result(
        "hudsonrock_cavalier_username",
        "leak_feeds",
        cleaned,
        found=bool(stealers),
        url=api_url,
        data={"stealer_count": len(stealers), "stealers": stealers[:10]},
    )


def check_xposedornot_breach_analytics(email: str) -> dict[str, Any]:
    """639: Query XposedOrNot v1 breach-analytics API for email data breach exposure."""
    cleaned = (email or "").strip().lower()
    if "@" not in cleaned:
        return make_result("xposedornot_breach_analytics", "leak_feeds", email, error="Invalid email address")
    api_url = f"https://api.xposedornot.com/v1/breach-analytics?email={quote(cleaned)}"
    resp, err, _ = safe_get(api_url)
    if err or resp is None:
        return make_result("xposedornot_breach_analytics", "leak_feeds", cleaned, url=api_url, error=err or "No response")
    if resp.status_code == 404:
        return make_result("xposedornot_breach_analytics", "leak_feeds", cleaned, url=f"https://xposedornot.com/")
    if resp.status_code != 200:
        return make_result("xposedornot_breach_analytics", "leak_feeds", cleaned, url=api_url, error=f"HTTP {resp.status_code}")
    data = safe_json(resp) or {}
    exposed = data.get("ExposedBreaches") or {}
    details = exposed.get("breaches_details") if isinstance(exposed, dict) else []
    details = details if isinstance(details, list) else []
    return make_result(
        "xposedornot_breach_analytics",
        "leak_feeds",
        cleaned,
        found=bool(details),
        url="https://xposedornot.com/",
        data={
            "breach_count": len(details),
            "breaches": details[:15],
            "breach_metrics": data.get("BreachMetrics") or {},
        },
    )


def check_leak_breach_dorks(target: str) -> dict[str, Any]:
    """640: Search public breach, dump, combo, and stealer mentions via dork."""
    cleaned = (target or "").strip()
    return _dork_check(
        "leak_breach_dorks",
        "leak_feeds",
        cleaned,
        f'"{cleaned}" (leak OR breach OR dump OR combo OR stealer)',
    )


# ---------------------------------------------------------------------------
# Export Registry & Orchestrator (Modules 601-640)
# ---------------------------------------------------------------------------

BATCH_601_640_MODULES: dict[str, Callable[[str], dict[str, Any]]] = {
    "check_urlhaus_host_api": check_urlhaus_host_api,
    "check_urlhaus_url_api": check_urlhaus_url_api,
    "check_threatfox_ioc_api": check_threatfox_ioc_api,
    "check_malwarebazaar_hash_api": check_malwarebazaar_hash_api,
    "check_feodo_c2_ipblocklist": check_feodo_c2_ipblocklist,
    "check_sslbl_ja3_fingerprints": check_sslbl_ja3_fingerprints,
    "check_sslbl_ipblacklist": check_sslbl_ipblacklist,
    "check_urlscan_ip_search": check_urlscan_ip_search,
    "check_greynoise_community_ip": check_greynoise_community_ip,
    "check_shodan_internetdb_ip": check_shodan_internetdb_ip,
    "check_bgpview_ip_asn": check_bgpview_ip_asn,
    "check_ripestat_abuse_contact": check_ripestat_abuse_contact,
    "check_ripestat_announced_prefixes": check_ripestat_announced_prefixes,
    "check_abuseipdb_dork": check_abuseipdb_dork,
    "check_talos_reputation_dork": check_talos_reputation_dork,
    "check_virustotal_public_dork": check_virustotal_public_dork,
    "check_hybrid_analysis_dork": check_hybrid_analysis_dork,
    "check_anyrun_sandbox_dork": check_anyrun_sandbox_dork,
    "check_joesandbox_dork": check_joesandbox_dork,
    "check_ahmia_onion_search": check_ahmia_onion_search,
    "check_ransomware_live_victims": check_ransomware_live_victims,
    "check_ransomware_live_groups": check_ransomware_live_groups,
    "check_cisa_kev_catalog": check_cisa_kev_catalog,
    "check_epss_cve_score": check_epss_cve_score,
    "check_nvd_cve_v2": check_nvd_cve_v2,
    "check_osv_dev_query": check_osv_dev_query,
    "check_github_advisories_cve": check_github_advisories_cve,
    "check_circl_cve_lookup": check_circl_cve_lookup,
    "check_circl_hashlookup": check_circl_hashlookup,
    "check_hibp_pwned_passwords": check_hibp_pwned_passwords,
    "check_exploitdb_dork": check_exploitdb_dork,
    "check_packetstorm_dork": check_packetstorm_dork,
    "check_pastebin_dork": check_pastebin_dork,
    "check_rentry_ghostbin_dork": check_rentry_ghostbin_dork,
    "check_github_gist_mentions": check_github_gist_mentions,
    "check_gitlab_snippets_dork": check_gitlab_snippets_dork,
    "check_hudsonrock_cavalier_email": check_hudsonrock_cavalier_email,
    "check_hudsonrock_cavalier_username": check_hudsonrock_cavalier_username,
    "check_xposedornot_breach_analytics": check_xposedornot_breach_analytics,
    "check_leak_breach_dorks": check_leak_breach_dorks,
}

BATCH_FUNCTIONS = BATCH_601_640_MODULES

_TARGET_ROUTING: dict[str, tuple[str, ...]] = {
    "ip": (
        "check_urlhaus_host_api",
        "check_threatfox_ioc_api",
        "check_feodo_c2_ipblocklist",
        "check_sslbl_ipblacklist",
        "check_urlscan_ip_search",
        "check_greynoise_community_ip",
        "check_shodan_internetdb_ip",
        "check_bgpview_ip_asn",
        "check_ripestat_abuse_contact",
        "check_abuseipdb_dork",
        "check_talos_reputation_dork",
        "check_virustotal_public_dork",
        "check_pastebin_dork",
        "check_leak_breach_dorks",
    ),
    "domain": (
        "check_urlhaus_host_api",
        "check_threatfox_ioc_api",
        "check_talos_reputation_dork",
        "check_virustotal_public_dork",
        "check_hybrid_analysis_dork",
        "check_anyrun_sandbox_dork",
        "check_ahmia_onion_search",
        "check_ransomware_live_victims",
        "check_pastebin_dork",
        "check_rentry_ghostbin_dork",
        "check_github_gist_mentions",
        "check_gitlab_snippets_dork",
        "check_leak_breach_dorks",
    ),
    "url": (
        "check_urlhaus_url_api",
        "check_urlhaus_host_api",
        "check_threatfox_ioc_api",
        "check_virustotal_public_dork",
        "check_anyrun_sandbox_dork",
        "check_ahmia_onion_search",
    ),
    "asn": (
        "check_ripestat_announced_prefixes",
        "check_ripestat_abuse_contact",
    ),
    "hash": (
        "check_threatfox_ioc_api",
        "check_malwarebazaar_hash_api",
        "check_sslbl_ja3_fingerprints",
        "check_circl_hashlookup",
        "check_hibp_pwned_passwords",
        "check_virustotal_public_dork",
        "check_hybrid_analysis_dork",
        "check_anyrun_sandbox_dork",
        "check_joesandbox_dork",
    ),
    "cve": (
        "check_cisa_kev_catalog",
        "check_epss_cve_score",
        "check_nvd_cve_v2",
        "check_github_advisories_cve",
        "check_circl_cve_lookup",
        "check_exploitdb_dork",
        "check_packetstorm_dork",
        "check_github_gist_mentions",
    ),
    "package": (
        "check_osv_dev_query",
        "check_cisa_kev_catalog",
        "check_exploitdb_dork",
        "check_packetstorm_dork",
    ),
    "email": (
        "check_hudsonrock_cavalier_email",
        "check_xposedornot_breach_analytics",
        "check_ahmia_onion_search",
        "check_pastebin_dork",
        "check_rentry_ghostbin_dork",
        "check_github_gist_mentions",
        "check_gitlab_snippets_dork",
        "check_leak_breach_dorks",
    ),
    "username": (
        "check_hudsonrock_cavalier_username",
        "check_ahmia_onion_search",
        "check_pastebin_dork",
        "check_rentry_ghostbin_dork",
        "check_github_gist_mentions",
        "check_gitlab_snippets_dork",
        "check_leak_breach_dorks",
    ),
    "company": (
        "check_ransomware_live_victims",
        "check_ransomware_live_groups",
        "check_ahmia_onion_search",
        "check_cisa_kev_catalog",
        "check_pastebin_dork",
        "check_github_gist_mentions",
        "check_leak_breach_dorks",
    ),
    "keyword": (
        "check_ahmia_onion_search",
        "check_ransomware_live_victims",
        "check_ransomware_live_groups",
        "check_cisa_kev_catalog",
        "check_exploitdb_dork",
        "check_packetstorm_dork",
        "check_pastebin_dork",
        "check_rentry_ghostbin_dork",
        "check_github_gist_mentions",
        "check_gitlab_snippets_dork",
        "check_leak_breach_dorks",
    ),
}


def run_batch_601_640(target_type: str, target_value: str) -> list[dict[str, Any]]:
    """Run applicable Threat Intel, CVE/Exploit, Malware, Dark Web & Leak Feed checks."""
    t_type = (target_type or "keyword").strip().lower()
    if t_type == "port":
        t_type = "ip"
    elif t_type in ("person", "phone", "crypto"):
        t_type = "keyword"

    fn_names = _TARGET_ROUTING.get(t_type, _TARGET_ROUTING["keyword"])
    results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=6) as executor:
        futures = {
            executor.submit(BATCH_601_640_MODULES[name], target_value): name
            for name in fn_names
            if name in BATCH_601_640_MODULES
        }
        for future in as_completed(futures):
            name = futures[future]
            try:
                results.append(future.result())
            except Exception as exc:
                results.append(make_result(name, "threat_intel", target_value, error=str(exc)))
    return results
