"""35 zero-API-key OSINT modules (186-220): Extended Infra, Threat Feeds, Certs, Gov/Open Data & Forensics."""

from __future__ import annotations

import html
import io
import ipaddress
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable
from urllib.parse import quote, urlparse

from modules.free_batch_01 import (
    make_result,
    resolve_dns_records,
    safe_get,
    safe_json,
    safe_post,
)
from modules.free_batch_91_120 import _cached_text_ip_lookup, _parse_plain_ip_lines

try:
    from PIL import ExifTags, Image
    HAS_PILLOW = True
except ImportError:
    HAS_PILLOW = False

try:
    import phonenumbers
    from phonenumbers import carrier as pn_carrier, geocoder as pn_geocoder, timezone as pn_tz
    HAS_PHONENUMBERS = True
except ImportError:
    HAS_PHONENUMBERS = False


_CACHE_TTL_SECONDS = 3600.0
_feed_lock = threading.Lock()
_feed_cache: dict[str, dict[str, Any]] = {}


def _clean_domain(domain: str) -> str:
    raw = (domain or "").strip().lower()
    if not raw:
        return ""
    if "://" in raw:
        parsed = urlparse(raw)
        raw = parsed.netloc or parsed.path
    else:
        raw = raw.split("/", 1)[0]
    return raw.split(":", 1)[0].strip(".")


def _clean_ip(ip: str) -> str:
    try:
        return str(ipaddress.ip_address((ip or "").strip()))
    except ValueError:
        return ""


def _clean_asn_num(asn: str) -> str:
    raw = (asn or "").strip().upper()
    if raw.startswith("AS"):
        raw = raw[2:].strip()
    return raw if raw.isdigit() else ""


# =============================================================================
# [Modules 186-220]
# =============================================================================

def check_certspotter_subdomains(domain: str) -> dict[str, Any]:
    """186. Query SSLMate Cert Spotter API for subdomain issuances."""
    module, category = "certspotter_subdomains", "Domains & DNS"
    dom = _clean_domain(domain)
    if not dom or "." not in dom:
        return make_result(module, category, dom, error="Invalid domain")

    endpoint = "https://api.certspotter.com/v1/issuances"
    resp, err, meta = safe_get(
        endpoint,
        params={"domain": dom, "include_subdomains": "true", "expand": "dns_names"},
    )
    if err or resp is None:
        return make_result(module, category, dom, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, dom, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, list):
        return make_result(module, category, dom, error=j_err or "Unexpected response format")

    subs = sorted({
        str(name).strip().lower().lstrip("*.")
        for item in payload if isinstance(item, dict)
        for name in (item.get("dns_names") or [])
        if name
    })
    return make_result(
        module,
        category,
        dom,
        found=bool(subs),
        url=f"https://crt.sh/?q=%25.{quote(dom, safe='')}" if subs else None,
        data={"total_unique": len(subs), "subdomains": subs[:100]},
    )


def check_subdomain_center(domain: str) -> dict[str, Any]:
    """187. Query subdomain.center passive subdomain API."""
    module, category = "subdomain_center", "Domains & DNS"
    dom = _clean_domain(domain)
    if not dom or "." not in dom:
        return make_result(module, category, dom, error="Invalid domain")

    endpoint = "https://api.subdomain.center/"
    resp, err, meta = safe_get(endpoint, params={"domain": dom})
    if err or resp is None:
        return make_result(module, category, dom, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, dom, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, list):
        return make_result(module, category, dom, error=j_err or "Unexpected response format")

    subs = sorted({str(s).strip().lower() for s in payload if isinstance(s, str) and s.strip()})
    return make_result(
        module,
        category,
        dom,
        found=bool(subs),
        url=f"https://api.subdomain.center/?domain={quote(dom, safe='')}" if subs else None,
        data={"total_unique": len(subs), "subdomains": subs[:100]},
    )


def check_bufferover_dns(domain: str) -> dict[str, Any]:
    """188. Query BufferOver passive DNS API (graceful fallback if offline)."""
    module, category = "bufferover_dns", "Domains & DNS"
    dom = _clean_domain(domain)
    if not dom or "." not in dom:
        return make_result(module, category, dom, error="Invalid domain")

    endpoint = "https://dns.bufferover.run/dns"
    resp, err, meta = safe_get(endpoint, params={"q": f".{dom}"})
    if err or resp is None:
        return make_result(module, category, dom, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, dom, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, dom, error=j_err or "Unexpected response format")

    records = [str(r) for r in (payload.get("FDNS_A") or [])[:100]]
    return make_result(
        module,
        category,
        dom,
        found=bool(records),
        url=f"https://dns.bufferover.run/dns?q=.{quote(dom, safe='')}" if records else None,
        data={"record_count": len(records), "fdns_a": records},
    )


def check_rapiddns_subdomains(domain: str) -> dict[str, Any]:
    """189. Scrape RapidDNS subdomain table (capped at top 100)."""
    module, category = "rapiddns_subdomains", "Domains & DNS"
    dom = _clean_domain(domain)
    if not dom or "." not in dom:
        return make_result(module, category, dom, error="Invalid domain")

    endpoint = f"https://rapiddns.io/subdomain/{quote(dom, safe='')}?full=1"
    resp, err, meta = safe_get(endpoint, headers={"Accept": "text/html"})
    if err or resp is None:
        return make_result(module, category, dom, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, dom, data=meta, error=f"HTTP {resp.status_code}")

    subs = sorted({
        m.lower()
        for m in re.findall(rf"\b([a-zA-Z0-9.-]+\.{re.escape(dom)})\b", resp.text or "")
    })
    return make_result(
        module,
        category,
        dom,
        found=bool(subs),
        url=endpoint if subs else None,
        data={"total_unique": len(subs), "subdomains": subs[:100]},
    )


def check_threatminer_domain(domain: str) -> dict[str, Any]:
    """190. Query ThreatMiner domain API (rt=5) for subdomains."""
    module, category = "threatminer_domain", "Threat Intel"
    dom = _clean_domain(domain)
    if not dom or "." not in dom:
        return make_result(module, category, dom, error="Invalid domain")

    endpoint = "https://api.threatminer.org/v2/domain.php"
    resp, err, meta = safe_get(endpoint, params={"q": dom, "rt": 5})
    if err or resp is None:
        return make_result(module, category, dom, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, dom, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or str(payload.get("status_code")) != "200":
        return make_result(module, category, dom, found=False)

    results = [str(s) for s in (payload.get("results") or []) if s]
    return make_result(
        module,
        category,
        dom,
        found=bool(results),
        url=f"https://www.threatminer.org/domain.php?q={quote(dom, safe='')}" if results else None,
        data={"subdomain_count": len(results), "subdomains": results[:100]},
    )


def check_threatminer_ip(ip: str) -> dict[str, Any]:
    """191. Query ThreatMiner host API (rt=2) for passive DNS on an IP."""
    module, category = "threatminer_ip", "Threat Intel"
    ip_clean = _clean_ip(ip)
    if not ip_clean:
        return make_result(module, category, (ip or "").strip(), error="Invalid IP address")

    endpoint = "https://api.threatminer.org/v2/host.php"
    resp, err, meta = safe_get(endpoint, params={"q": ip_clean, "rt": 2})
    if err or resp is None:
        return make_result(module, category, ip_clean, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, ip_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or str(payload.get("status_code")) != "200":
        return make_result(module, category, ip_clean, found=False)

    results = (payload.get("results") or [])[:50]
    return make_result(
        module,
        category,
        ip_clean,
        found=bool(results),
        url=f"https://www.threatminer.org/host.php?q={ip_clean}" if results else None,
        data={"record_count": len(results), "passive_dns": results},
    )


def check_mnemonic_passive_dns(query: str) -> dict[str, Any]:
    """192. Query Mnemonic PassiveDNS v3 API for an IP or domain (cap top 50)."""
    module, category = "mnemonic_passive_dns", "Domains & DNS"
    q = (query or "").strip().lower()
    if not q:
        return make_result(module, category, q, error="Empty query")

    endpoint = f"https://api.mnemonic.no/pdns/v3/{quote(q, safe='')}"
    resp, err, meta = safe_get(endpoint, params={"limit": 50})
    if err or resp is None:
        return make_result(module, category, q, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, q, found=False)
    if resp.status_code != 200:
        return make_result(module, category, q, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, q, error=j_err or "Unexpected response format")

    records = [
        {
            "query": r.get("query"),
            "answer": r.get("answer"),
            "rrtype": r.get("rrtype"),
            "firstSeenTimestamp": r.get("firstSeenTimestamp"),
            "lastSeenTimestamp": r.get("lastSeenTimestamp"),
        }
        for r in (payload.get("data") or [])[:50] if isinstance(r, dict)
    ]
    return make_result(
        module,
        category,
        q,
        found=bool(records),
        url=endpoint if records else None,
        data={"record_count": len(records), "records": records},
    )


def check_circl_hashlookup(sha256_or_md5: str) -> dict[str, Any]:
    """193. Query CIRCL hashlookup (auto-detect MD5/SHA1/SHA256)."""
    module, category = "circl_hashlookup", "Threat Intel"
    h = (sha256_or_md5 or "").strip().lower()
    algo_map = {32: "md5", 40: "sha1", 64: "sha256"}
    algo = algo_map.get(len(h)) if re.fullmatch(r"[0-9a-f]+", h) else None
    if not algo:
        return make_result(module, category, h, error="Invalid MD5/SHA1/SHA256 hash")

    endpoint = f"https://hashlookup.circl.lu/lookup/{algo}/{h}"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, h, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, h, found=False)
    if resp.status_code != 200:
        return make_result(module, category, h, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, h, error=j_err or "Unexpected response format")

    return make_result(
        module,
        category,
        h,
        found=bool(payload),
        url=endpoint,
        data=payload,
    )


def check_malwarebazaar_hash(file_hash: str) -> dict[str, Any]:
    """194. Query abuse.ch MalwareBazaar for malware sample metadata by hash."""
    module, category = "malwarebazaar_hash", "Threat Intel"
    h = (file_hash or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{32,64}", h):
        return make_result(module, category, h, error="Invalid file hash")

    endpoint = "https://mb-api.abuse.ch/api/v1/"
    resp, err, meta = safe_post(endpoint, form_data={"query": "get_info", "hash": h})
    if err or resp is None:
        return make_result(module, category, h, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, h, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, h, error=j_err or "Unexpected response format")

    if payload.get("query_status") != "ok":
        return make_result(module, category, h, found=False)

    items = payload.get("data") or []
    sample = items[0] if isinstance(items, list) and items and isinstance(items[0], dict) else {}
    return make_result(
        module,
        category,
        h,
        found=bool(sample),
        url=f"https://bazaar.abuse.ch/sample/{sample.get('sha256_hash', h)}/" if sample else None,
        data={
            "sha256_hash": sample.get("sha256_hash"),
            "file_name": sample.get("file_name"),
            "file_type": sample.get("file_type"),
            "signature": sample.get("signature"),
            "first_seen": sample.get("first_seen"),
            "tags": sample.get("tags") or [],
        },
    )


def check_openphish_feed(domain_or_url: str) -> dict[str, Any]:
    """195. Check domain or URL against OpenPhish community feed (1-hour cache)."""
    module, category = "openphish_feed", "Threat Intel"
    target = (domain_or_url or "").strip().lower()
    if not target:
        return make_result(module, category, target, error="Empty target")

    feed_url = "https://openphish.com/feed.txt"
    now = time.monotonic()
    with _feed_lock:
        entry = _feed_cache.get(feed_url)
        if not entry or (now - entry["ts"] > _CACHE_TTL_SECONDS):
            resp, err, meta = safe_get(feed_url)
            if err or resp is None:
                return make_result(module, category, target, data=meta, error=err)
            if resp.status_code != 200:
                return make_result(module, category, target, data=meta, error=f"HTTP {resp.status_code}")
            urls = [ln.strip().lower() for ln in (resp.text or "").splitlines() if ln.strip()]
            entry = {"ts": now, "urls": urls}
            _feed_cache[feed_url] = entry
        urls = entry["urls"]

    dom = _clean_domain(target)
    matches = [u for u in urls if target in u or (dom and dom in u)][:10]
    return make_result(
        module,
        category,
        target,
        found=bool(matches),
        url="https://openphish.com/" if matches else None,
        data={"listed": bool(matches), "match_count": len(matches), "matches": matches, "feed_size": len(urls)},
    )


def check_phishtank_checkurl(url: str) -> dict[str, Any]:
    """196. Check URL/domain against cached PhishTank online-valid feed."""
    module, category = "phishtank_checkurl", "Threat Intel"
    target = (url or "").strip().lower()
    if not target:
        return make_result(module, category, target, error="Empty URL")

    feed_url = "http://data.phishtank.com/data/online-valid.json"
    now = time.monotonic()
    with _feed_lock:
        entry = _feed_cache.get(feed_url)
        if not entry or (now - entry["ts"] > _CACHE_TTL_SECONDS):
            resp, err, meta = safe_get(feed_url)
            if err or resp is None:
                return make_result(module, category, target, data=meta, error=err)
            if resp.status_code != 200:
                return make_result(module, category, target, data=meta, error=f"HTTP {resp.status_code}")
            payload, j_err = safe_json(resp)
            if j_err or not isinstance(payload, list):
                return make_result(module, category, target, error=j_err or "Unexpected response format")
            entry = {"ts": now, "items": payload}
            _feed_cache[feed_url] = entry
        items = entry["items"]

    dom = _clean_domain(target)
    matches = []
    for it in items:
        if not isinstance(it, dict):
            continue
        u = str(it.get("url") or "").lower()
        if target in u or (dom and dom in u):
            matches.append({"phish_id": it.get("phish_id"), "url": it.get("url"), "target": it.get("target")})
            if len(matches) >= 10:
                break

    return make_result(
        module,
        category,
        target,
        found=bool(matches),
        url="https://phishtank.org/" if matches else None,
        data={"listed": bool(matches), "matches": matches, "feed_size": len(items)},
    )


def check_greensnow_blocklist(ip: str) -> dict[str, Any]:
    """197. Check IP against GreenSnow blocklist (1-hour cache)."""
    return _cached_text_ip_lookup(
        "greensnow_blocklist",
        "Threat Intel",
        ip,
        "https://blocklist.greensnow.co/greensnow.txt",
        parser=_parse_plain_ip_lines,
        reference_url="https://greensnow.co/",
    )


def check_emergingthreats_compromised(ip: str) -> dict[str, Any]:
    """198. Check IP against EmergingThreats compromised IPs list (1-hour cache)."""
    return _cached_text_ip_lookup(
        "emergingthreats_compromised",
        "Threat Intel",
        ip,
        "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
        parser=_parse_plain_ip_lines,
        reference_url="https://rules.emergingthreats.net/",
    )


def check_binarydefense_banlist(ip: str) -> dict[str, Any]:
    """199. Check IP against Binary Defense Artillery banlist (1-hour cache)."""
    return _cached_text_ip_lookup(
        "binarydefense_banlist",
        "Threat Intel",
        ip,
        "https://www.binarydefense.com/banlist.txt",
        parser=_parse_plain_ip_lines,
        reference_url="https://www.binarydefense.com/",
    )


def check_ip_api_isp_asn(ip: str) -> dict[str, Any]:
    """200. Query api.ipapi.is for VPN/proxy/Tor/datacenter, ISP, and ASN details."""
    module, category = "ip_api_isp_asn", "IP & Threat Intel"
    ip_clean = _clean_ip(ip)
    if not ip_clean:
        return make_result(module, category, (ip or "").strip(), error="Invalid IP address")

    endpoint = "https://api.ipapi.is/"
    resp, err, meta = safe_get(endpoint, params={"q": ip_clean})
    if err or resp is None:
        return make_result(module, category, ip_clean, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, ip_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or payload.get("error"):
        return make_result(module, category, ip_clean, found=False, error=payload.get("error") if isinstance(payload, dict) else j_err)

    return make_result(
        module,
        category,
        ip_clean,
        found=bool(payload.get("ip")),
        url=f"https://api.ipapi.is/?q={ip_clean}",
        data={
            "ip": payload.get("ip"),
            "is_datacenter": payload.get("is_datacenter"),
            "is_vpn": payload.get("is_vpn"),
            "is_proxy": payload.get("is_proxy"),
            "is_tor": payload.get("is_tor"),
            "is_abuser": payload.get("is_abuser"),
            "company": payload.get("company") or {},
            "asn": payload.get("asn") or {},
            "location": payload.get("location") or {},
        },
    )


def check_rdap_asn(asn: str) -> dict[str, Any]:
    """201. Query RDAP autnum endpoint for ASN registration details."""
    module, category = "rdap_asn", "IP & Threat Intel"
    asn_num = _clean_asn_num(asn)
    if not asn_num:
        return make_result(module, category, (asn or "").strip(), error="Invalid ASN")

    endpoint = f"https://rdap.org/autnum/{asn_num}"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, f"AS{asn_num}", data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, f"AS{asn_num}", found=False)
    if resp.status_code != 200:
        return make_result(module, category, f"AS{asn_num}", data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or payload.get("errorCode"):
        return make_result(module, category, f"AS{asn_num}", found=False)

    events = {e.get("eventAction"): e.get("eventDate") for e in (payload.get("events") or []) if isinstance(e, dict)}
    return make_result(
        module,
        category,
        f"AS{asn_num}",
        found=bool(payload.get("handle") or payload.get("name")),
        url=endpoint,
        data={
            "handle": payload.get("handle"),
            "name": payload.get("name"),
            "country": payload.get("country"),
            "rir_whois": payload.get("port43"),
            "registration_date": events.get("registration"),
            "last_changed": events.get("last changed"),
        },
    )


def check_peeringdb_asn(asn: str) -> dict[str, Any]:
    """202. Query PeeringDB for ASN network type, traffic, website, and peering policy."""
    module, category = "peeringdb_asn", "IP & Threat Intel"
    asn_num = _clean_asn_num(asn)
    if not asn_num:
        return make_result(module, category, (asn or "").strip(), error="Invalid ASN")

    endpoint = "https://www.peeringdb.com/api/net"
    resp, err, meta = safe_get(endpoint, params={"asn": asn_num})
    if err or resp is None:
        return make_result(module, category, f"AS{asn_num}", data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, f"AS{asn_num}", data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, f"AS{asn_num}", error=j_err or "Unexpected response format")

    items = payload.get("data") or []
    if not items or not isinstance(items[0], dict):
        return make_result(module, category, f"AS{asn_num}", found=False)

    net = items[0]
    return make_result(
        module,
        category,
        f"AS{asn_num}",
        found=True,
        url=f"https://www.peeringdb.com/net/{net.get('id')}" if net.get("id") else None,
        data={
            "id": net.get("id"),
            "name": net.get("name"),
            "aka": net.get("aka"),
            "website": net.get("website"),
            "info_type": net.get("info_type"),
            "info_traffic": net.get("info_traffic"),
            "policy_general": net.get("policy_general"),
            "irr_as_set": net.get("irr_as_set"),
        },
    )


def check_whois_history_wayback(domain: str) -> dict[str, Any]:
    """203. Query Wayback CDX for historical WHOIS/RDAP snapshots of a domain."""
    module, category = "whois_history_wayback", "Domains & DNS"
    dom = _clean_domain(domain)
    if not dom or "." not in dom:
        return make_result(module, category, dom, error="Invalid domain")

    endpoint = "http://web.archive.org/cdx/search/cdx"
    snapshots: list[dict[str, str]] = []
    for target_pat in (f"rdap.org/domain/{dom}", f"whois.domaintools.com/{dom}"):
        resp, err, _ = safe_get(endpoint, params={"url": target_pat, "output": "json", "limit": 10})
        if err or resp is None or resp.status_code != 200:
            continue
        payload, j_err = safe_json(resp)
        if not j_err and isinstance(payload, list) and len(payload) > 1:
            hdr = payload[0]
            for row in payload[1:]:
                if isinstance(row, list) and len(row) == len(hdr):
                    item = dict(zip(hdr, row))
                    snapshots.append({
                        "timestamp": item.get("timestamp", ""),
                        "original": item.get("original", ""),
                        "archive_url": f"https://web.archive.org/web/{item.get('timestamp')}/{item.get('original')}",
                    })

    return make_result(
        module,
        category,
        dom,
        found=bool(snapshots),
        url=snapshots[0]["archive_url"] if snapshots else None,
        data={"snapshot_count": len(snapshots), "snapshots": snapshots[:15]},
    )


def check_well_known_openid_security(domain: str) -> dict[str, Any]:
    """204. Probe /.well-known/openid-configuration, assetlinks, apple-app-site-association, and change-password."""
    module, category = "well_known_openid_security", "Web Recon"
    dom = _clean_domain(domain)
    if not dom or "." not in dom:
        return make_result(module, category, dom, error="Invalid domain")

    paths = (
        "/.well-known/openid-configuration",
        "/.well-known/assetlinks.json",
        "/.well-known/apple-app-site-association",
        "/.well-known/change-password",
    )
    discovered: dict[str, Any] = {}
    for p in paths:
        resp, err, _ = safe_get(f"https://{dom}{p}")
        if err or resp is None or resp.status_code != 200:
            continue
        ctype = (resp.headers.get("Content-Type") or "").lower()
        body = (resp.text or "").strip()
        if "text/html" in ctype and p != "/.well-known/change-password":
            continue
        if p == "/.well-known/change-password":
            discovered[p] = {"status": resp.status_code, "final_url": resp.url}
        else:
            parsed, j_err = safe_json(resp)
            if not j_err and parsed:
                discovered[p] = parsed if isinstance(parsed, dict) else {"items": parsed[:10] if isinstance(parsed, list) else str(parsed)[:200]}

    return make_result(
        module,
        category,
        dom,
        found=bool(discovered),
        url=f"https://{dom}{next(iter(discovered))}" if discovered else None,
        data={"endpoints_found": list(discovered.keys()), "details": discovered},
    )


def check_dns_srv_common(domain: str) -> dict[str, Any]:
    """205. Probe common enterprise SRV records via dnspython."""
    module, category = "dns_srv_common", "Domains & DNS"
    dom = _clean_domain(domain)
    if not dom or "." not in dom:
        return make_result(module, category, dom, error="Invalid domain")

    services = ("_sip._tls", "_xmpp-client._tcp", "_autodiscover._tcp", "_caldav._tcp")
    found_srvs: dict[str, list[dict[str, Any]]] = {}
    last_err: str | None = None
    for svc in services:
        raw, err = resolve_dns_records(f"{svc}.{dom}", "SRV")
        if err:
            last_err = err
        if raw:
            found_srvs[svc] = [
                {
                    "priority": int(r.priority),
                    "weight": int(r.weight),
                    "port": int(r.port),
                    "target": str(r.target).rstrip("."),
                }
                for r in raw
            ]

    return make_result(
        module,
        category,
        dom,
        found=bool(found_srvs),
        url=f"https://{dom}" if found_srvs else None,
        data={"srv_records": found_srvs},
        error=last_err if not found_srvs else None,
    )


def check_wappalyzer_light_signatures(domain: str) -> dict[str, Any]:
    """206. Fingerprint CMS, frameworks, CDN, and hosting from HTML, cookies, and headers."""
    module, category = "wappalyzer_light_signatures", "Web Recon"
    dom = _clean_domain(domain)
    if not dom or "." not in dom:
        return make_result(module, category, dom, error="Invalid domain")

    endpoint = f"https://{dom}"
    resp, err, meta = safe_get(endpoint, headers={"Accept": "text/html,application/xhtml+xml,*/*"})
    if err or resp is None:
        return make_result(module, category, dom, data=meta, error=err)

    text = (resp.text or "")[:131072]
    text_low = text.lower()
    hdrs_str = " ".join(f"{k}:{v}" for k, v in resp.headers.items()).lower()
    cookies_str = " ".join(resp.cookies.keys()).lower()
    gen_m = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']', text, re.IGNORECASE)
    generator = gen_m.group(1).strip() if gen_m else None

    techs: list[str] = []
    checks = (
        ("WordPress", "wp-content/" in text_low or "wp-includes/" in text_low or (generator and "wordpress" in generator.lower())),
        ("Next.js", "/_next/static" in text_low or "__next_data__" in text_low or "x-nextjs" in hdrs_str),
        ("React", "data-reactroot" in text_low or "react-dom" in text_low or "__next_data__" in text_low),
        ("Shopify", "cdn.shopify.com" in text_low or "shopify" in hdrs_str),
        ("Cloudflare", "cf-ray" in hdrs_str or "cloudflare" in hdrs_str or "__cf_bm" in cookies_str),
        ("Vercel", "x-vercel-id" in hdrs_str or "server:vercel" in hdrs_str),
        ("Netlify", "x-nf-request-id" in hdrs_str or "server:netlify" in hdrs_str),
        ("AWS / CloudFront", "x-amz-cf-id" in hdrs_str or "cloudfront" in hdrs_str or "amazonaws.com" in text_low),
    )
    for label, matched in checks:
        if matched:
            techs.append(label)

    return make_result(
        module,
        category,
        dom,
        found=bool(techs or generator),
        url=resp.url or endpoint,
        data={"technologies": techs, "generator": generator, "server": resp.headers.get("Server")},
    )


def check_github_org_members_public(org: str) -> dict[str, Any]:
    """207. List public members of a GitHub organization."""
    module, category = "github_org_members_public", "Dev"
    org_clean = (org or "").strip().lstrip("@")
    if not org_clean:
        return make_result(module, category, org_clean, error="Empty organization name")

    endpoint = f"https://api.github.com/orgs/{quote(org_clean, safe='')}/public_members"
    resp, err, meta = safe_get(endpoint, params={"per_page": 30}, headers={"Accept": "application/vnd.github+json"})
    if err or resp is None:
        return make_result(module, category, org_clean, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, org_clean, found=False)
    if resp.status_code != 200:
        return make_result(module, category, org_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, list):
        return make_result(module, category, org_clean, error=j_err or "Unexpected response format")

    members = [
        {"login": m.get("login"), "html_url": m.get("html_url"), "avatar_url": m.get("avatar_url")}
        for m in payload[:30] if isinstance(m, dict) and m.get("login")
    ]
    return make_result(
        module,
        category,
        org_clean,
        found=bool(members),
        url=f"https://github.com/orgs/{quote(org_clean, safe='')}/people" if members else None,
        data={"member_count": len(members), "members": members},
    )


def check_gdelt_news_mentions(query: str) -> dict[str, Any]:
    """208. Search GDELT Project global news index for mentions of query."""
    module, category = "gdelt_news_mentions", "Media & News"
    q = (query or "").strip()
    if not q:
        return make_result(module, category, q, error="Empty query")

    endpoint = "https://api.gdeltproject.org/api/v2/doc/doc"
    resp, err, meta = safe_get(
        endpoint,
        params={"query": f'"{q}"', "mode": "ArtList", "maxrecords": 10, "format": "json"},
    )
    if err or resp is None:
        return make_result(module, category, q, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, q, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, q, found=False)

    articles = [
        {
            "title": a.get("title"),
            "url": a.get("url"),
            "domain": a.get("domain"),
            "seendate": a.get("seendate"),
            "sourcecountry": a.get("sourcecountry"),
        }
        for a in (payload.get("articles") or [])[:10] if isinstance(a, dict)
    ]
    return make_result(
        module,
        category,
        q,
        found=bool(articles),
        url=articles[0]["url"] if articles else None,
        data={"article_count": len(articles), "articles": articles},
    )


def check_internet_archive_search(query: str) -> dict[str, Any]:
    """209. Search Internet Archive catalog metadata."""
    module, category = "internet_archive_search", "Web Recon"
    q = (query or "").strip()
    if not q:
        return make_result(module, category, q, error="Empty query")

    endpoint = "https://archive.org/advancedsearch.php"
    resp, err, meta = safe_get(endpoint, params={"q": q, "output": "json", "rows": 10})
    if err or resp is None:
        return make_result(module, category, q, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, q, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, q, error=j_err or "Unexpected response format")

    response_obj = payload.get("response") or {}
    docs = [
        {
            "identifier": d.get("identifier"),
            "title": d.get("title"),
            "mediatype": d.get("mediatype"),
            "date": d.get("date"),
            "url": f"https://archive.org/details/{d.get('identifier')}" if d.get("identifier") else None,
        }
        for d in (response_obj.get("docs") or [])[:10] if isinstance(d, dict)
    ]
    return make_result(
        module,
        category,
        q,
        found=bool(docs),
        url=f"https://archive.org/search?query={quote(q, safe='')}" if docs else None,
        data={"num_found": response_obj.get("numFound", len(docs)), "docs": docs},
    )


def check_courtlistener_opinions(query: str) -> dict[str, Any]:
    """210. Search CourtListener US legal opinions and case records."""
    module, category = "courtlistener_opinions", "Legal & Gov"
    q = (query or "").strip()
    if not q:
        return make_result(module, category, q, error="Empty query")

    endpoint = "https://www.courtlistener.com/api/rest/v3/search/"
    resp, err, meta = safe_get(endpoint, params={"q": q, "format": "json"})
    if err or resp is None:
        return make_result(module, category, q, data=meta, error=err)
    if resp.status_code in (401, 403):
        return make_result(module, category, q, data={**meta, "rate_limited": True}, error=f"HTTP {resp.status_code}")
    if resp.status_code != 200:
        return make_result(module, category, q, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, q, error=j_err or "Unexpected response format")

    cases = [
        {
            "caseName": r.get("caseName"),
            "court": r.get("court"),
            "dateFiled": r.get("dateFiled"),
            "docketNumber": r.get("docketNumber"),
            "absolute_url": f"https://www.courtlistener.com{r.get('absolute_url')}" if r.get("absolute_url") else None,
        }
        for r in (payload.get("results") or [])[:5] if isinstance(r, dict)
    ]
    return make_result(
        module,
        category,
        q,
        found=bool(cases),
        url=cases[0]["absolute_url"] if cases else None,
        data={"count": payload.get("count", len(cases)), "results": cases},
    )


def check_open_corporates_free_search(query: str) -> dict[str, Any]:
    """211. Search OpenCorporates company registry (handles rate-limit/auth gracefully)."""
    module, category = "open_corporates_free_search", "Corporate"
    q = (query or "").strip()
    if not q:
        return make_result(module, category, q, error="Empty query")

    endpoint = "https://api.opencorporates.com/v0.4/companies/search"
    resp, err, meta = safe_get(endpoint, params={"q": q})
    if err or resp is None:
        return make_result(module, category, q, data=meta, error=err)
    if resp.status_code in (401, 403):
        return make_result(module, category, q, data={**meta, "rate_limited": True}, error=f"HTTP {resp.status_code}")
    if resp.status_code != 200:
        return make_result(module, category, q, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, q, error=j_err or "Unexpected response format")

    companies = []
    for item in (((payload.get("results") or {}).get("companies")) or [])[:5]:
        co = (item.get("company") or {}) if isinstance(item, dict) else {}
        if co.get("name"):
            companies.append({
                "name": co.get("name"),
                "company_number": co.get("company_number"),
                "jurisdiction_code": co.get("jurisdiction_code"),
                "current_status": co.get("current_status"),
                "opencorporates_url": co.get("opencorporates_url"),
            })
    return make_result(
        module,
        category,
        q,
        found=bool(companies),
        url=companies[0]["opencorporates_url"] if companies else None,
        data={"company_count": len(companies), "companies": companies},
    )


def check_worldbank_procurement_debarred(name: str) -> dict[str, Any]:
    """212. Check World Bank / UN debarred entities via OpenSanctions or World Bank public API."""
    module, category = "worldbank_procurement_debarred", "Sanctions & Watchlists"
    q = (name or "").strip()
    if not q:
        return make_result(module, category, q, error="Empty entity name")

    endpoint = "https://api.opensanctions.org/search/sanctions"
    resp, err, meta = safe_get(endpoint, params={"q": q, "limit": 5})
    if not err and resp is not None and resp.status_code == 200:
        payload, j_err = safe_json(resp)
        if not j_err and isinstance(payload, dict):
            hits = [
                {
                    "id": r.get("id"),
                    "caption": r.get("caption"),
                    "datasets": r.get("datasets") or [],
                    "score": r.get("score"),
                }
                for r in (payload.get("results") or [])[:5] if isinstance(r, dict)
            ]
            return make_result(
                module,
                category,
                q,
                found=bool(hits),
                url=f"https://www.opensanctions.org/search/?q={quote(q, safe='')}" if hits else None,
                data={"match_count": len(hits), "matches": hits},
            )

    if resp is not None and resp.status_code in (401, 403, 429):
        return make_result(module, category, q, data={**meta, "rate_limited": True}, error=f"HTTP {resp.status_code}")
    return make_result(module, category, q, data=meta, error=err or "Sanctions lookup unavailable")


def check_fda_recall_enforcement(company_name: str) -> dict[str, Any]:
    """213. Query openFDA enforcement reports by recalling firm name."""
    module, category = "fda_recall_enforcement", "Legal & Gov"
    q = (company_name or "").strip()
    if not q:
        return make_result(module, category, q, error="Empty company name")

    endpoint = "https://api.fda.gov/food/enforcement.json"
    resp, err, meta = safe_get(endpoint, params={"search": f'recalling_firm:"{q}"', "limit": 5})
    if err or resp is None:
        return make_result(module, category, q, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, q, found=False)
    if resp.status_code != 200:
        return make_result(module, category, q, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, q, error=j_err or "Unexpected response format")

    recalls = [
        {
            "recall_number": r.get("recall_number"),
            "recalling_firm": r.get("recalling_firm"),
            "reason_for_recall": (r.get("reason_for_recall") or "")[:250],
            "classification": r.get("classification"),
            "status": r.get("status"),
            "report_date": r.get("report_date"),
        }
        for r in (payload.get("results") or [])[:5] if isinstance(r, dict)
    ]
    return make_result(
        module,
        category,
        q,
        found=bool(recalls),
        url="https://www.accessdata.fda.gov/scripts/ires/" if recalls else None,
        data={"recall_count": len(recalls), "recalls": recalls},
    )


def check_uspto_patentsview(inventor_or_org: str) -> dict[str, Any]:
    """214. Query USPTO PatentsView API (or OpenAlex patent/works fallback if key-gated)."""
    module, category = "uspto_patentsview", "Corporate"
    q = (inventor_or_org or "").strip()
    if not q:
        return make_result(module, category, q, error="Empty inventor or org")

    endpoint = "https://search.patentsview.org/api/v1/patent/"
    resp, err, meta = safe_post(
        endpoint,
        json_body={"q": {"_text_any": {"patent_title": q}}, "o": {"size": 5}},
    )
    if not err and resp is not None and resp.status_code == 200:
        payload, j_err = safe_json(resp)
        if not j_err and isinstance(payload, dict):
            patents = (payload.get("patents") or [])[:5]
            return make_result(
                module,
                category,
                q,
                found=bool(patents),
                url=f"https://patents.google.com/?q={quote(q, safe='')}" if patents else None,
                data={"patent_count": len(patents), "patents": patents},
            )

    # Graceful OpenAlex works fallback if PatentsView v1 requires API key
    oa_resp, oa_err, oa_meta = safe_get("https://api.openalex.org/works", params={"search": q, "per-page": 5})
    if oa_err or oa_resp is None or oa_resp.status_code != 200:
        return make_result(module, category, q, data=oa_meta or meta, error=oa_err or err)
    oa_json, j_err = safe_json(oa_resp)
    if j_err or not isinstance(oa_json, dict):
        return make_result(module, category, q, found=False)
    works = [
        {"id": w.get("id"), "title": w.get("title"), "publication_year": w.get("publication_year")}
        for w in (oa_json.get("results") or [])[:5] if isinstance(w, dict)
    ]
    return make_result(
        module,
        category,
        q,
        found=bool(works),
        url=f"https://patents.google.com/?q={quote(q, safe='')}" if works else None,
        data={"fallback_source": "OpenAlex", "work_count": len(works), "works": works},
    )


def check_eth_erc20_ens_reverse(address: str) -> dict[str, Any]:
    """215. Reverse primary ENS lookup for a 0x Ethereum address."""
    module, category = "eth_erc20_ens_reverse", "Crypto & Web3"
    addr = (address or "").strip()
    if not re.fullmatch(r"0x[a-fA-F0-9]{40}", addr):
        return make_result(module, category, addr, found=False)

    endpoint = f"https://api.ensideas.com/ens/resolve/{addr}"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, addr, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, addr, found=False)
    if resp.status_code != 200:
        return make_result(module, category, addr, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not payload.get("name"):
        return make_result(module, category, addr, found=False)

    ens_name = payload["name"]
    return make_result(
        module,
        category,
        addr,
        found=True,
        url=f"https://app.ens.domains/{quote(ens_name, safe='')}",
        data={
            "address": payload.get("address") or addr,
            "name": ens_name,
            "displayName": payload.get("displayName"),
            "avatar": payload.get("avatar"),
        },
    )


def check_blockchair_stats_free(address: str) -> dict[str, Any]:
    """216. Query Blockchair free Bitcoin address dashboard."""
    module, category = "blockchair_stats_free", "Crypto & Web3"
    addr = (address or "").strip()
    if not re.fullmatch(r"(?:bc1|[13])[a-zA-HJ-NP-Z0-9]{25,62}", addr):
        return make_result(module, category, addr, found=False)

    endpoint = f"https://api.blockchair.com/bitcoin/dashboards/address/{quote(addr, safe='')}"
    resp, err, meta = safe_get(endpoint, params={"limit": 5})
    if err or resp is None:
        return make_result(module, category, addr, data=meta, error=err)
    if resp.status_code in (400, 404):
        return make_result(module, category, addr, found=False)
    if resp.status_code != 200:
        return make_result(module, category, addr, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, addr, error=j_err or "Unexpected response format")

    addr_data = ((payload.get("data") or {}).get(addr) or {}).get("address") or {}
    if not addr_data or int(addr_data.get("transaction_count") or 0) == 0:
        return make_result(module, category, addr, found=False)

    return make_result(
        module,
        category,
        addr,
        found=True,
        url=f"https://blockchair.com/bitcoin/address/{quote(addr, safe='')}",
        data={
            "balance_satoshis": addr_data.get("balance"),
            "balance_usd": addr_data.get("balance_usd"),
            "received": addr_data.get("received"),
            "spent": addr_data.get("spent"),
            "transaction_count": addr_data.get("transaction_count"),
            "first_seen_receiving": addr_data.get("first_seen_receiving"),
            "last_seen_receiving": addr_data.get("last_seen_receiving"),
        },
    )


def check_solana_signatures(address: str) -> dict[str, Any]:
    """217. Query Solana mainnet JSON-RPC getSignaturesForAddress (limit 5)."""
    module, category = "solana_signatures", "Crypto & Web3"
    addr = (address or "").strip()
    if not re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]{32,44}", addr):
        return make_result(module, category, addr, found=False)

    endpoint = "https://api.mainnet-beta.solana.com"
    resp, err, meta = safe_post(
        endpoint,
        json_body={"jsonrpc": "2.0", "id": 1, "method": "getSignaturesForAddress", "params": [addr, {"limit": 5}]},
    )
    if err or resp is None:
        return make_result(module, category, addr, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, addr, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or payload.get("error"):
        return make_result(module, category, addr, found=False)

    sigs = payload.get("result") or []
    if not isinstance(sigs, list) or not sigs:
        return make_result(module, category, addr, found=False)

    return make_result(
        module,
        category,
        addr,
        found=True,
        url=f"https://solscan.io/account/{addr}",
        data={
            "signature_count": len(sigs),
            "signatures": [
                {"signature": s.get("signature"), "slot": s.get("slot"), "blockTime": s.get("blockTime")}
                for s in sigs[:5] if isinstance(s, dict)
            ],
        },
    )


def _dms_to_deg(dms: Any, ref: str | None) -> float | None:
    try:
        vals = [float(x) for x in dms]
        if len(vals) != 3:
            return None
        deg = vals[0] + vals[1] / 60.0 + vals[2] / 3600.0
        if ref and ref.upper() in ("S", "W"):
            deg = -deg
        return round(deg, 6)
    except Exception:
        return None


def check_exif_url_metadata(image_url: str) -> dict[str, Any]:
    """218. Download image (max 5MB) and extract EXIF camera, timestamp, software, and GPS."""
    module, category = "exif_url_metadata", "Forensics"
    u = (image_url or "").strip()
    if not u.startswith(("http://", "https://")):
        return make_result(module, category, u, error="Invalid image URL")
    if not HAS_PILLOW:
        return make_result(module, category, u, error="Pillow is not installed")

    resp, err, meta = safe_get(u)
    if err or resp is None:
        return make_result(module, category, u, data=meta, error=err)
    if resp.status_code != 200 or not resp.content:
        return make_result(module, category, u, found=False)
    if len(resp.content) > 5 * 1024 * 1024:
        return make_result(module, category, u, error="Image exceeds 5MB limit")

    try:
        img = Image.open(io.BytesIO(resp.content))
        raw_exif = img.getexif()
    except Exception as exc:
        return make_result(module, category, u, error=f"Image decode error: {exc}")

    if not raw_exif:
        return make_result(module, category, u, found=False)

    tag_map = {ExifTags.TAGS.get(k, str(k)): v for k, v in raw_exif.items()}
    gps_ifd = {}
    try:
        gps_raw = raw_exif.get_ifd(0x8825)
        if gps_raw:
            gps_ifd = {ExifTags.GPSTAGS.get(k, str(k)): v for k, v in gps_raw.items()}
    except Exception:
        pass

    lat = _dms_to_deg(gps_ifd.get("GPSLatitude"), gps_ifd.get("GPSLatitudeRef")) if gps_ifd else None
    lon = _dms_to_deg(gps_ifd.get("GPSLongitude"), gps_ifd.get("GPSLongitudeRef")) if gps_ifd else None

    extracted = {
        "make": str(tag_map.get("Make")) if tag_map.get("Make") else None,
        "model": str(tag_map.get("Model")) if tag_map.get("Model") else None,
        "datetime": str(tag_map.get("DateTimeOriginal") or tag_map.get("DateTime")) if (tag_map.get("DateTimeOriginal") or tag_map.get("DateTime")) else None,
        "software": str(tag_map.get("Software")) if tag_map.get("Software") else None,
        "gps_lat": lat,
        "gps_lon": lon,
    }
    has_data = any(v is not None for v in extracted.values())
    return make_result(
        module,
        category,
        u,
        found=has_data,
        url=u if has_data else None,
        data=extracted,
    )


def check_phone_libphonenumber_osint(phone: str) -> dict[str, Any]:
    """219. Parse E.164 phone number via libphonenumber (country, carrier, line type, timezone)."""
    module, category = "phone_libphonenumber_osint", "Telecom"
    raw = (phone or "").strip()
    if not raw:
        return make_result(module, category, raw, error="Empty phone number")
    if not HAS_PHONENUMBERS:
        return make_result(module, category, raw, error="phonenumbers is not installed")

    try:
        parsed = phonenumbers.parse(raw, None if raw.startswith("+") else "US")
    except phonenumbers.NumberParseException as exc:
        return make_result(module, category, raw, found=False, error=str(exc))

    is_valid = phonenumbers.is_valid_number(parsed)
    e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
    num_type = phonenumbers.number_type(parsed)
    type_names = {
        phonenumbers.PhoneNumberType.MOBILE: "MOBILE",
        phonenumbers.PhoneNumberType.FIXED_LINE: "FIXED_LINE",
        phonenumbers.PhoneNumberType.FIXED_LINE_OR_MOBILE: "FIXED_LINE_OR_MOBILE",
        phonenumbers.PhoneNumberType.VOIP: "VOIP",
        phonenumbers.PhoneNumberType.TOLL_FREE: "TOLL_FREE",
    }
    return make_result(
        module,
        category,
        e164,
        found=is_valid,
        data={
            "e164": e164,
            "is_valid": is_valid,
            "country_code": parsed.country_code,
            "region_code": phonenumbers.region_code_for_number(parsed),
            "location": pn_geocoder.description_for_number(parsed, "en"),
            "carrier": pn_carrier.name_for_number(parsed, "en"),
            "line_type": type_names.get(num_type, str(num_type)),
            "timezones": list(pn_tz.time_zones_for_number(parsed)),
        },
    )


def check_mediawiki_user_contribs(username: str) -> dict[str, Any]:
    """220. Query English Wikipedia user contributions via MediaWiki API."""
    module, category = "mediawiki_user_contribs", "Knowledge Graph"
    user_clean = (username or "").strip().lstrip("@")
    if not user_clean:
        return make_result(module, category, user_clean, error="Empty username")

    endpoint = "https://en.wikipedia.org/w/api.php"
    resp, err, meta = safe_get(
        endpoint,
        params={
            "action": "query",
            "list": "usercontribs",
            "ucuser": user_clean,
            "uclimit": 10,
            "format": "json",
        },
    )
    if err or resp is None:
        return make_result(module, category, user_clean, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, user_clean, error=j_err or "Unexpected response format")

    contribs = [
        {
            "title": c.get("title"),
            "timestamp": c.get("timestamp"),
            "comment": c.get("comment"),
            "revid": c.get("revid"),
        }
        for c in (((payload.get("query") or {}).get("usercontribs")) or [])[:10] if isinstance(c, dict)
    ]
    return make_result(
        module,
        category,
        user_clean,
        found=bool(contribs),
        url=f"https://en.wikipedia.org/wiki/Special:Contributions/{quote(user_clean, safe='')}" if contribs else None,
        data={"contrib_count": len(contribs), "contributions": contribs},
    )


# =============================================================================
# Orchestrator
# =============================================================================

_ROUTES_186_220: dict[str, tuple[Callable[[str], dict[str, Any]], ...]] = {
    "domain": (
        check_certspotter_subdomains,
        check_subdomain_center,
        check_bufferover_dns,
        check_rapiddns_subdomains,
        check_threatminer_domain,
        check_mnemonic_passive_dns,
        check_openphish_feed,
        check_phishtank_checkurl,
        check_whois_history_wayback,
        check_well_known_openid_security,
        check_dns_srv_common,
        check_wappalyzer_light_signatures,
    ),
    "url": (
        check_openphish_feed,
        check_phishtank_checkurl,
    ),
    "ip": (
        check_threatminer_ip,
        check_mnemonic_passive_dns,
        check_greensnow_blocklist,
        check_emergingthreats_compromised,
        check_binarydefense_banlist,
        check_ip_api_isp_asn,
    ),
    "asn": (
        check_rdap_asn,
        check_peeringdb_asn,
    ),
    "hash": (
        check_circl_hashlookup,
        check_malwarebazaar_hash,
    ),
    "crypto": (
        check_eth_erc20_ens_reverse,
        check_blockchair_stats_free,
        check_solana_signatures,
    ),
    "company": (
        check_github_org_members_public,
        check_gdelt_news_mentions,
        check_internet_archive_search,
        check_courtlistener_opinions,
        check_open_corporates_free_search,
        check_worldbank_procurement_debarred,
        check_fda_recall_enforcement,
        check_uspto_patentsview,
    ),
    "person": (
        check_gdelt_news_mentions,
        check_internet_archive_search,
        check_courtlistener_opinions,
        check_worldbank_procurement_debarred,
        check_uspto_patentsview,
    ),
    "username": (
        check_github_org_members_public,
        check_mediawiki_user_contribs,
    ),
    "phone": (
        check_phone_libphonenumber_osint,
    ),
    "image_url": (
        check_exif_url_metadata,
    ),
    "keyword": (
        check_gdelt_news_mentions,
        check_internet_archive_search,
        check_courtlistener_opinions,
    ),
}


def run_batch_186_220(target_type: str, target_value: str) -> list[dict[str, Any]]:
    """Run all Batch 186-220 checks matching target_type via ThreadPoolExecutor(max_workers=6)."""
    t_type = (target_type or "").strip().lower()
    t_val = (target_value or "").strip()
    checks = _ROUTES_186_220.get(t_type)
    if not t_val or not checks:
        return []

    results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=6) as executor:
        future_map = {executor.submit(fn, t_val): fn.__name__ for fn in checks}
        for fut in as_completed(future_map):
            fn_name = future_map[fut]
            try:
                results.append(fut.result())
            except Exception as exc:
                results.append(make_result(fn_name, "Error", t_val, error=str(exc)))
    return results
