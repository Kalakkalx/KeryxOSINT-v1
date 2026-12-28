"""30 zero-API-key OSINT modules (91-120): Extended Domains, Passive DNS, Threat Intel & Web Recon."""

from __future__ import annotations

import hashlib
import ipaddress
import json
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
    safe_head,
    safe_json,
    safe_xml,
)


_CACHE_TTL_SECONDS = 3600.0
_list_cache_lock = threading.Lock()
_list_caches: dict[str, dict[str, Any]] = {}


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


def _clean_bucket_name(keyword: str) -> str:
    return re.sub(r"[^a-z0-9.-]", "", (keyword or "").strip().lower()).strip(".-")


def _cached_text_ip_lookup(
    module: str,
    category: str,
    ip: str,
    list_url: str,
    *,
    parser: Callable[[str], dict[str, Any] | set[str]],
    reference_url: str | None = None,
) -> dict[str, Any]:
    """Check an IP against a 1-hour memory-cached plaintext/CSV threat feed."""
    ip_clean = _clean_ip(ip)
    if not ip_clean:
        return make_result(module, category, (ip or "").strip(), error="Invalid IP address")

    now = time.monotonic()
    with _list_cache_lock:
        entry = _list_caches.get(list_url)
        if not entry or (now - entry["ts"] > _CACHE_TTL_SECONDS):
            resp, err, meta = safe_get(list_url)
            if err or resp is None:
                return make_result(module, category, ip_clean, data=meta, error=err)
            if resp.status_code != 200:
                return make_result(module, category, ip_clean, data=meta, error=f"HTTP {resp.status_code}")
            parsed_data = parser(resp.text or "")
            entry = {"ts": now, "items": parsed_data}
            _list_caches[list_url] = entry
        items = entry["items"]

    if isinstance(items, dict):
        hit_meta = items.get(ip_clean)
        listed = hit_meta is not None
        data: dict[str, Any] = {"listed": listed, "feed_size": len(items)}
        if listed:
            data["details"] = hit_meta
    else:
        listed = ip_clean in items
        data = {"listed": listed, "feed_size": len(items)}

    return make_result(
        module,
        category,
        ip_clean,
        found=listed,
        url=reference_url if listed else None,
        data=data,
    )


def _hackertarget_query(module: str, category: str, identifier: str, endpoint: str, q_val: str) -> tuple[list[str], dict[str, Any] | None]:
    """Execute HackerTarget plain-text endpoint and handle API quota text gracefully."""
    resp, err, meta = safe_get(endpoint, params={"q": q_val})
    if err or resp is None:
        return [], make_result(module, category, identifier, data=meta, error=err)
    if resp.status_code != 200:
        return [], make_result(module, category, identifier, data=meta, error=f"HTTP {resp.status_code}")

    text = (resp.text or "").strip()
    low = text.lower()
    if not text or "error check your search parameter" in low or "no records found" in low:
        return [], make_result(module, category, identifier, found=False)
    if "api count exceeded" in low or "quota" in low:
        return [], make_result(
            module,
            category,
            identifier,
            data={"rate_limited": True, "http_status": 429},
            error="HackerTarget daily API quota exceeded",
        )
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    return lines, None


# =============================================================================
# [Modules 91-120]
# =============================================================================

def check_anubis_subdomains(domain: str) -> dict[str, Any]:
    """91. Fetch passive subdomains from AnubisDB (deduplicated, capped at 100)."""
    module, category = "anubis_subdomains", "Domains & DNS"
    dom = _clean_domain(domain)
    if not dom or "." not in dom:
        return make_result(module, category, dom, error="Invalid domain")

    endpoint = f"https://jldc.me/anubis/subdomains/{quote(dom, safe='')}"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, dom, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, dom, found=False)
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
        url=endpoint if subs else None,
        data={"total_unique": len(subs), "subdomains": subs[:100]},
    )


def check_hackertarget_hostsearch(domain: str) -> dict[str, Any]:
    """92. Query HackerTarget hostsearch for subdomain/IP mappings."""
    module, category = "hackertarget_hostsearch", "Domains & DNS"
    dom = _clean_domain(domain)
    if not dom or "." not in dom:
        return make_result(module, category, dom, error="Invalid domain")

    lines, early = _hackertarget_query(module, category, dom, "https://api.hackertarget.com/hostsearch/", dom)
    if early is not None:
        return early

    hosts = []
    for ln in lines[:100]:
        if "," in ln:
            host, ip = ln.split(",", 1)
            hosts.append({"host": host.strip(), "ip": ip.strip()})
    return make_result(
        module,
        category,
        dom,
        found=bool(hosts),
        url=f"https://api.hackertarget.com/hostsearch/?q={quote(dom, safe='')}" if hosts else None,
        data={"host_count": len(hosts), "hosts": hosts},
    )


def check_hackertarget_dnslookup(domain: str) -> dict[str, Any]:
    """93. Query HackerTarget dnslookup API."""
    module, category = "hackertarget_dnslookup", "Domains & DNS"
    dom = _clean_domain(domain)
    if not dom or "." not in dom:
        return make_result(module, category, dom, error="Invalid domain")

    lines, early = _hackertarget_query(module, category, dom, "https://api.hackertarget.com/dnslookup/", dom)
    if early is not None:
        return early

    return make_result(
        module,
        category,
        dom,
        found=bool(lines),
        url=f"https://api.hackertarget.com/dnslookup/?q={quote(dom, safe='')}" if lines else None,
        data={"record_count": len(lines), "records": lines[:100]},
    )


def check_hackertarget_pagelinks(domain: str) -> dict[str, Any]:
    """94. Extract outbound/inbound page links via HackerTarget pagelinks API."""
    module, category = "hackertarget_pagelinks", "Web Recon"
    dom = _clean_domain(domain)
    if not dom or "." not in dom:
        return make_result(module, category, dom, error="Invalid domain")

    lines, early = _hackertarget_query(module, category, dom, "https://api.hackertarget.com/pagelinks/", f"https://{dom}")
    if early is not None:
        return early

    links = [ln for ln in lines if ln.startswith(("http://", "https://"))]
    return make_result(
        module,
        category,
        dom,
        found=bool(links),
        url=f"https://{dom}" if links else None,
        data={"link_count": len(links), "links": links[:100]},
    )


def _otx_get(module: str, category: str, identifier: str, path: str, otx_web_url: str) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    endpoint = f"https://otx.alienvault.com/api/v1/{path}"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return None, make_result(module, category, identifier, data=meta, error=err)
    if resp.status_code == 404:
        return None, make_result(module, category, identifier, found=False)
    if resp.status_code != 200:
        return None, make_result(module, category, identifier, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return None, make_result(module, category, identifier, error=j_err or "Unexpected response format")
    return payload, None


def check_otx_domain_general(domain: str) -> dict[str, Any]:
    """95. Query AlienVault OTX general intelligence for a domain."""
    module, category = "otx_domain_general", "Threat Intel"
    dom = _clean_domain(domain)
    if not dom or "." not in dom:
        return make_result(module, category, dom, error="Invalid domain")

    web_url = f"https://otx.alienvault.com/indicator/domain/{quote(dom, safe='')}"
    payload, err_res = _otx_get(module, category, dom, f"indicators/domain/{quote(dom, safe='')}/general", web_url)
    if err_res is not None or payload is None:
        return err_res  # type: ignore[return-value]

    pulse_info = payload.get("pulse_info") or {}
    pulse_count = int(pulse_info.get("count") or 0)
    pulses = [p.get("name") for p in (pulse_info.get("pulses") or [])[:10] if isinstance(p, dict) and p.get("name")]
    found = bool(pulse_count or payload.get("alexa") or payload.get("whois"))

    return make_result(
        module,
        category,
        dom,
        found=found,
        url=web_url if found else None,
        data={
            "pulse_count": pulse_count,
            "pulses": pulses,
            "alexa": payload.get("alexa"),
            "whois": payload.get("whois"),
        },
    )


def check_otx_domain_passive_dns(domain: str) -> dict[str, Any]:
    """96. Query AlienVault OTX passive DNS records for a domain (cap 50)."""
    module, category = "otx_domain_passive_dns", "Domains & DNS"
    dom = _clean_domain(domain)
    if not dom or "." not in dom:
        return make_result(module, category, dom, error="Invalid domain")

    web_url = f"https://otx.alienvault.com/indicator/domain/{quote(dom, safe='')}"
    payload, err_res = _otx_get(module, category, dom, f"indicators/domain/{quote(dom, safe='')}/passive_dns", web_url)
    if err_res is not None or payload is None:
        return err_res  # type: ignore[return-value]

    records = [
        {
            "address": r.get("address"),
            "hostname": r.get("hostname"),
            "record_type": r.get("record_type"),
            "first": r.get("first"),
            "last": r.get("last"),
        }
        for r in (payload.get("passive_dns") or [])[:50] if isinstance(r, dict)
    ]
    return make_result(
        module,
        category,
        dom,
        found=bool(records),
        url=web_url if records else None,
        data={"record_count": len(records), "passive_dns": records},
    )


def check_otx_ip_general(ip: str) -> dict[str, Any]:
    """97. Query AlienVault OTX general intelligence for an IPv4 address."""
    module, category = "otx_ip_general", "Threat Intel"
    ip_clean = _clean_ip(ip)
    if not ip_clean:
        return make_result(module, category, (ip or "").strip(), error="Invalid IP address")

    web_url = f"https://otx.alienvault.com/indicator/ip/{ip_clean}"
    payload, err_res = _otx_get(module, category, ip_clean, f"indicators/IPv4/{ip_clean}/general", web_url)
    if err_res is not None or payload is None:
        return err_res  # type: ignore[return-value]

    pulse_info = payload.get("pulse_info") or {}
    pulse_count = int(pulse_info.get("count") or 0)
    found = bool(pulse_count or payload.get("asn") or payload.get("country_name"))

    return make_result(
        module,
        category,
        ip_clean,
        found=found,
        url=web_url if found else None,
        data={
            "asn": payload.get("asn"),
            "country_name": payload.get("country_name"),
            "city": payload.get("city"),
            "pulse_count": pulse_count,
            "pulses": [p.get("name") for p in (pulse_info.get("pulses") or [])[:10] if isinstance(p, dict)],
        },
    )


def check_otx_ip_passive_dns(ip: str) -> dict[str, Any]:
    """98. Query AlienVault OTX passive DNS hosted domains for an IPv4 address (cap 50)."""
    module, category = "otx_ip_passive_dns", "IP & Threat Intel"
    ip_clean = _clean_ip(ip)
    if not ip_clean:
        return make_result(module, category, (ip or "").strip(), error="Invalid IP address")

    web_url = f"https://otx.alienvault.com/indicator/ip/{ip_clean}"
    payload, err_res = _otx_get(module, category, ip_clean, f"indicators/IPv4/{ip_clean}/passive_dns", web_url)
    if err_res is not None or payload is None:
        return err_res  # type: ignore[return-value]

    records = [
        {
            "hostname": r.get("hostname"),
            "record_type": r.get("record_type"),
            "first": r.get("first"),
            "last": r.get("last"),
        }
        for r in (payload.get("passive_dns") or [])[:50] if isinstance(r, dict)
    ]
    return make_result(
        module,
        category,
        ip_clean,
        found=bool(records),
        url=web_url if records else None,
        data={"record_count": len(records), "passive_dns": records},
    )


def check_wayback_available(url_or_domain: str) -> dict[str, Any]:
    """99. Check latest available Wayback Machine snapshot for a URL or domain."""
    module, category = "wayback_available", "Web Recon"
    target = (url_or_domain or "").strip()
    if not target:
        return make_result(module, category, target, error="Empty target")

    endpoint = "https://archive.org/wayback/available"
    resp, err, meta = safe_get(endpoint, params={"url": target})
    if err or resp is None:
        return make_result(module, category, target, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, target, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, target, error=j_err or "Unexpected response format")

    closest = ((payload.get("archived_snapshots") or {}).get("closest")) or {}
    available = bool(closest.get("available") and closest.get("url"))
    return make_result(
        module,
        category,
        target,
        found=available,
        url=closest.get("url") if available else None,
        data={
            "available": available,
            "snapshot_url": closest.get("url"),
            "timestamp": closest.get("timestamp"),
            "status": closest.get("status"),
        },
    )


def check_commoncrawl_cdx(domain: str) -> dict[str, Any]:
    """100. Query Common Crawl CDX index for crawled domain URLs (cap 30)."""
    module, category = "commoncrawl_cdx", "Web Recon"
    dom = _clean_domain(domain)
    if not dom or "." not in dom:
        return make_result(module, category, dom, error="Invalid domain")

    endpoint = "https://index.commoncrawl.org/CC-MAIN-2024-51-index"
    resp, err, meta = safe_get(endpoint, params={"url": f"*.{dom}/*", "output": "json", "limit": 30})
    if err or resp is None:
        return make_result(module, category, dom, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, dom, found=False)
    if resp.status_code != 200:
        return make_result(module, category, dom, data=meta, error=f"HTTP {resp.status_code}")

    records = []
    for line in (resp.text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict) and obj.get("url"):
                records.append({
                    "url": obj.get("url"),
                    "timestamp": obj.get("timestamp"),
                    "status": obj.get("status"),
                    "mime": obj.get("mime"),
                })
        except (json.JSONDecodeError, ValueError):
            continue

    return make_result(
        module,
        category,
        dom,
        found=bool(records),
        url=f"https://index.commoncrawl.org/CC-MAIN-2024-51-index?url=*.{quote(dom, safe='')}/*" if records else None,
        data={"record_count": len(records), "records": records[:30]},
    )


def check_dns_caa(domain: str) -> dict[str, Any]:
    """101. Resolve DNS CAA records showing authorized SSL Certificate Authorities."""
    module, category = "dns_caa", "Domains & DNS"
    dom = _clean_domain(domain)
    if not dom or "." not in dom:
        return make_result(module, category, dom, error="Invalid domain")

    raw, err = resolve_dns_records(dom, "CAA")
    records = [str(r) for r in raw]
    return make_result(
        module,
        category,
        dom,
        found=bool(records),
        url=f"https://{dom}" if records else None,
        data={"domain": dom, "CAA": records},
        error=err if not records else None,
    )


def check_dns_dnskey_ds(domain: str) -> dict[str, Any]:
    """102. Resolve DNSKEY and DS records to assess DNSSEC deployment."""
    module, category = "dns_dnskey_ds", "Domains & DNS"
    dom = _clean_domain(domain)
    if not dom or "." not in dom:
        return make_result(module, category, dom, error="Invalid domain")

    dk_raw, err_dk = resolve_dns_records(dom, "DNSKEY")
    ds_raw, err_ds = resolve_dns_records(dom, "DS")
    dnskey_count = len(dk_raw)
    ds_records = [str(r) for r in ds_raw]
    found = dnskey_count > 0 or bool(ds_records)
    err = (err_dk or err_ds) if not found else None

    return make_result(
        module,
        category,
        dom,
        found=found,
        url=f"https://{dom}" if found else None,
        data={
            "domain": dom,
            "dnssec_enabled": found,
            "dnskey_count": dnskey_count,
            "ds_records": ds_records,
        },
        error=err,
    )


def check_dns_mta_sts_bimi(domain: str) -> dict[str, Any]:
    """103. Resolve TXT records for _mta-sts, _smtp._tls, and default._bimi."""
    module, category = "dns_mta_sts_bimi", "Domains & DNS"
    dom = _clean_domain(domain)
    if not dom or "." not in dom:
        return make_result(module, category, dom, error="Invalid domain")

    def _txt(host: str) -> tuple[list[str], str | None]:
        raw, err = resolve_dns_records(host, "TXT")
        out = []
        for r in raw:
            parts = [s.decode("utf-8", "replace") if isinstance(s, bytes) else str(s) for s in getattr(r, "strings", ())]
            out.append("".join(parts) if parts else str(r).strip('"'))
        return out, err

    mta_sts, err1 = _txt(f"_mta-sts.{dom}")
    tls_rpt, err2 = _txt(f"_smtp._tls.{dom}")
    bimi, err3 = _txt(f"default._bimi.{dom}")
    found = bool(mta_sts or tls_rpt or bimi)
    err = (err1 or err2 or err3) if not found else None

    return make_result(
        module,
        category,
        dom,
        found=found,
        url=f"https://{dom}" if found else None,
        data={
            "has_mta_sts": bool(mta_sts),
            "has_tls_rpt": bool(tls_rpt),
            "has_bimi": bool(bimi),
            "mta_sts": mta_sts,
            "tls_rpt": tls_rpt,
            "bimi": bimi,
        },
        error=err,
    )


def check_sitemap_xml(domain: str) -> dict[str, Any]:
    """104. Fetch /sitemap.xml and extract up to 50 <loc> URLs."""
    module, category = "sitemap_xml", "Web Recon"
    dom = _clean_domain(domain)
    if not dom or "." not in dom:
        return make_result(module, category, dom, error="Invalid domain")

    endpoint = f"https://{dom}/sitemap.xml"
    resp, err, meta = safe_get(endpoint, headers={"Accept": "application/xml, text/xml, */*"})
    if err or resp is None:
        return make_result(module, category, dom, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, dom, found=False)

    root, xml_err = safe_xml(resp.content)
    if xml_err or root is None:
        return make_result(module, category, dom, found=False)

    locs: list[str] = []
    for elem in root.iter():
        if elem.tag.lower().endswith("loc") and elem.text and elem.text.strip():
            locs.append(elem.text.strip())
            if len(locs) >= 50:
                break

    return make_result(
        module,
        category,
        dom,
        found=bool(locs),
        url=endpoint if locs else None,
        data={"loc_count": len(locs), "urls": locs},
    )


def check_ads_txt(domain: str) -> dict[str, Any]:
    """105. Check /ads.txt and /app-ads.txt and extract publisher IDs."""
    module, category = "ads_txt", "Web Recon"
    dom = _clean_domain(domain)
    if not dom or "." not in dom:
        return make_result(module, category, dom, error="Invalid domain")

    publishers: list[dict[str, str]] = []
    found_files: list[str] = []
    for path in ("/ads.txt", "/app-ads.txt"):
        url = f"https://{dom}{path}"
        resp, err, _ = safe_get(url)
        if err or resp is None or resp.status_code != 200:
            continue
        body = (resp.text or "").strip()
        ctype = (resp.headers.get("Content-Type") or "").lower()
        if not body or "text/html" in ctype or "<html" in body[:300].lower():
            continue
        found_files.append(path)
        for ln in body.splitlines():
            ln = ln.split("#", 1)[0].strip()
            parts = [p.strip() for p in ln.split(",")]
            if len(parts) >= 3 and "." in parts[0]:
                publishers.append({"network": parts[0], "publisher_id": parts[1], "relationship": parts[2]})

    return make_result(
        module,
        category,
        dom,
        found=bool(found_files),
        url=f"https://{dom}{found_files[0]}" if found_files else None,
        data={"files": found_files, "publisher_count": len(publishers), "publishers": publishers[:50]},
    )


def check_favicon_hashes(domain: str) -> dict[str, Any]:
    """106. Fetch /favicon.ico and compute MD5 and SHA256 hashes."""
    module, category = "favicon_hashes", "Web Recon"
    dom = _clean_domain(domain)
    if not dom or "." not in dom:
        return make_result(module, category, dom, error="Invalid domain")

    endpoint = f"https://{dom}/favicon.ico"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, dom, data=meta, error=err)
    if resp.status_code != 200 or not resp.content:
        return make_result(module, category, dom, found=False)

    ctype = (resp.headers.get("Content-Type") or "").lower()
    if "text/html" in ctype or resp.content[:30].lstrip().lower().startswith(b"<!doctype"):
        return make_result(module, category, dom, found=False)

    md5_hex = hashlib.md5(resp.content).hexdigest()
    sha256_hex = hashlib.sha256(resp.content).hexdigest()
    return make_result(
        module,
        category,
        dom,
        found=True,
        url=endpoint,
        data={"md5": md5_hex, "sha256": sha256_hex, "byte_size": len(resp.content)},
    )


def _fetch_domain_html(domain: str) -> tuple[str | None, str | None, str | None, dict[str, Any]]:
    dom = _clean_domain(domain)
    if not dom or "." not in dom:
        return None, None, "Invalid domain", {}
    endpoint = f"https://{dom}"
    resp, err, meta = safe_get(endpoint, headers={"Accept": "text/html,application/xhtml+xml,*/*"})
    if err or resp is None:
        return None, None, err, meta
    if resp.status_code >= 500:
        return None, None, f"HTTP {resp.status_code}", meta
    return resp.text or "", resp.url or endpoint, None, meta


def check_html_analytics_ids(domain: str) -> dict[str, Any]:
    """107. Extract Google Analytics (UA/G-), GTM, AdSense (pub-), and Meta Pixel IDs from homepage HTML."""
    module, category = "html_analytics_ids", "Web Recon"
    dom = _clean_domain(domain)
    html_text, final_url, err, meta = _fetch_domain_html(dom)
    if err or html_text is None:
        return make_result(module, category, dom, data=meta, error=err)

    ga_ua = sorted(set(re.findall(r"\bUA-\d{4,10}-\d{1,4}\b", html_text)))
    ga_4 = sorted(set(re.findall(r"\bG-[A-Z0-9]{8,12}\b", html_text)))
    gtm = sorted(set(re.findall(r"\bGTM-[A-Z0-9]{5,10}\b", html_text)))
    adsense = sorted(set(re.findall(r"\b(?:ca-)?pub-\d{10,20}\b", html_text)))
    meta_pixel = sorted(set(re.findall(r"fbq\(\s*['\"]init['\"]\s*,\s*['\"](\d{10,20})['\"]", html_text)))

    found = bool(ga_ua or ga_4 or gtm or adsense or meta_pixel)
    return make_result(
        module,
        category,
        dom,
        found=found,
        url=final_url if found else None,
        data={
            "google_analytics_ua": ga_ua,
            "google_analytics_4": ga_4,
            "google_tag_manager": gtm,
            "adsense_pub": adsense,
            "meta_pixel": meta_pixel,
        },
    )


def check_html_social_links(domain: str) -> dict[str, Any]:
    """108. Extract outbound social profile links from homepage HTML."""
    module, category = "html_social_links", "Web Recon"
    dom = _clean_domain(domain)
    html_text, final_url, err, meta = _fetch_domain_html(dom)
    if err or html_text is None:
        return make_result(module, category, dom, data=meta, error=err)

    social_domains = (
        "twitter.com", "x.com", "instagram.com", "linkedin.com",
        "github.com", "t.me", "telegram.me", "youtube.com", "youtu.be",
        "discord.gg", "discord.com",
    )
    found_links: list[str] = []
    seen: set[str] = set()
    for raw_url in re.findall(r'https?://[^\s"\'<>]+', html_text, re.IGNORECASE):
        host = (urlparse(raw_url).netloc or "").lower()
        if any(host == sd or host.endswith(f".{sd}") for sd in social_domains):
            clean_u = raw_url.rstrip(".,;)")
            if clean_u not in seen:
                seen.add(clean_u)
                found_links.append(clean_u)

    return make_result(
        module,
        category,
        dom,
        found=bool(found_links),
        url=final_url if found_links else None,
        data={"link_count": len(found_links), "social_links": found_links[:50]},
    )


def check_html_emails(domain: str) -> dict[str, Any]:
    """109. Extract public contact email addresses from homepage HTML."""
    module, category = "html_emails", "Web Recon"
    dom = _clean_domain(domain)
    html_text, final_url, err, meta = _fetch_domain_html(dom)
    if err or html_text is None:
        return make_result(module, category, dom, data=meta, error=err)

    bad_exts = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".css", ".js", ".woff", ".woff2")
    emails: list[str] = []
    seen: set[str] = set()
    for em in re.findall(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,12}\b", html_text):
        em_low = em.lower()
        if any(em_low.endswith(ext) for ext in bad_exts) or em_low.startswith("example@"):
            continue
        if em_low not in seen:
            seen.add(em_low)
            emails.append(em_low)

    return make_result(
        module,
        category,
        dom,
        found=bool(emails),
        url=final_url if emails else None,
        data={"email_count": len(emails), "emails": emails[:30]},
    )


def _check_bucket(module: str, bucket_name: str, endpoint: str) -> dict[str, Any]:
    category = "Cloud Recon"
    b_clean = _clean_bucket_name(bucket_name)
    if not b_clean:
        return make_result(module, category, (bucket_name or "").strip(), error="Invalid bucket keyword")

    resp, err, meta = safe_head(endpoint)
    if err or resp is None:
        return make_result(module, category, b_clean, data=meta, error=err)

    code = resp.status_code
    if code == 200:
        bucket_status = "open_public"
    elif code == 403:
        bucket_status = "protected_exists"
    elif code == 404:
        bucket_status = "not_found"
    else:
        bucket_status = f"http_{code}"

    exists = code in (200, 403)
    return make_result(
        module,
        category,
        b_clean,
        found=exists,
        url=endpoint if exists else None,
        data={"http_status": code, "bucket_status": bucket_status, "public": code == 200},
    )


def check_open_s3_bucket(keyword: str) -> dict[str, Any]:
    """110. Probe AWS S3 bucket existence and public/protected status."""
    b_clean = _clean_bucket_name(keyword)
    return _check_bucket("open_s3_bucket", keyword, f"https://{b_clean}.s3.amazonaws.com")


def check_open_gcs_bucket(keyword: str) -> dict[str, Any]:
    """111. Probe Google Cloud Storage bucket existence and public/protected status."""
    b_clean = _clean_bucket_name(keyword)
    return _check_bucket("open_gcs_bucket", keyword, f"https://storage.googleapis.com/{b_clean}")


def check_bgpview_ip(ip: str) -> dict[str, Any]:
    """112. Query BGPView IP endpoint for prefixes, ASN, and RIR allocation."""
    module, category = "bgpview_ip", "IP & Threat Intel"
    ip_clean = _clean_ip(ip)
    if not ip_clean:
        return make_result(module, category, (ip or "").strip(), error="Invalid IP address")

    endpoint = f"https://api.bgpview.io/ip/{ip_clean}"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, ip_clean, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, ip_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or payload.get("status") != "ok":
        return make_result(module, category, ip_clean, found=False)

    data_obj = payload.get("data") or {}
    prefixes = [
        {
            "prefix": p.get("prefix"),
            "name": p.get("name"),
            "country_code": p.get("country_code"),
            "asns": [a.get("asn") for a in (p.get("asns") or []) if isinstance(a, dict)],
        }
        for p in (data_obj.get("prefixes") or [])[:10] if isinstance(p, dict)
    ]
    rir = data_obj.get("rir_allocation") or {}
    found = bool(prefixes or rir.get("rir_name"))
    return make_result(
        module,
        category,
        ip_clean,
        found=found,
        url=f"https://bgpview.io/ip/{ip_clean}" if found else None,
        data={"prefixes": prefixes, "rir_allocation": rir, "ptr_record": data_obj.get("ptr_record")},
    )


def check_bgpview_asn(asn: str) -> dict[str, Any]:
    """113. Query BGPView ASN endpoint for name, description, country, and abuse contacts."""
    module, category = "bgpview_asn", "IP & Threat Intel"
    asn_num = _clean_asn_num(asn)
    if not asn_num:
        return make_result(module, category, (asn or "").strip(), error="Invalid ASN")

    endpoint = f"https://api.bgpview.io/asn/{asn_num}"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, f"AS{asn_num}", data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, f"AS{asn_num}", data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or payload.get("status") != "ok":
        return make_result(module, category, f"AS{asn_num}", found=False)

    d = payload.get("data") or {}
    found = bool(d.get("asn") or d.get("name"))
    return make_result(
        module,
        category,
        f"AS{asn_num}",
        found=found,
        url=f"https://bgpview.io/asn/{asn_num}" if found else None,
        data={
            "asn": d.get("asn"),
            "name": d.get("name"),
            "description_short": d.get("description_short"),
            "country_code": d.get("country_code"),
            "website": d.get("website"),
            "email_contacts": d.get("email_contacts") or [],
            "abuse_contacts": d.get("abuse_contacts") or [],
        },
    )


def check_ipwhois_free(ip: str) -> dict[str, Any]:
    """114. Query ipwho.is for geolocation, ASN, ISP, and timezone."""
    module, category = "ipwhois_free", "IP & Threat Intel"
    ip_clean = _clean_ip(ip)
    if not ip_clean:
        return make_result(module, category, (ip or "").strip(), error="Invalid IP address")

    endpoint = f"https://ipwho.is/{ip_clean}"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, ip_clean, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, ip_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, ip_clean, error=j_err or "Unexpected response format")

    if not payload.get("success"):
        return make_result(module, category, ip_clean, found=False, error=payload.get("message"))

    conn = payload.get("connection") or {}
    tz = payload.get("timezone") or {}
    return make_result(
        module,
        category,
        ip_clean,
        found=True,
        url=f"https://ipwho.is/{ip_clean}",
        data={
            "continent": payload.get("continent"),
            "country": payload.get("country"),
            "city": payload.get("city"),
            "latitude": payload.get("latitude"),
            "longitude": payload.get("longitude"),
            "asn": conn.get("asn"),
            "isp": conn.get("isp"),
            "org": conn.get("org"),
            "timezone": tz.get("id"),
        },
    )


def check_spamhaus_zen_dnsbl(ip: str) -> dict[str, Any]:
    """115. Query reversed IPv4 against zen.spamhaus.org DNSBL."""
    module, category = "spamhaus_zen_dnsbl", "Threat Intel"
    ip_clean = _clean_ip(ip)
    if not ip_clean:
        return make_result(module, category, (ip or "").strip(), error="Invalid IP address")

    ip_obj = ipaddress.ip_address(ip_clean)
    if ip_obj.version != 4:
        return make_result(module, category, ip_clean, found=False, data={"note": "IPv4 only"})

    rev_ip = ".".join(reversed(ip_clean.split(".")))
    query_host = f"{rev_ip}.zen.spamhaus.org"
    raw, err = resolve_dns_records(query_host, "A")
    codes = [str(r) for r in raw]
    return make_result(
        module,
        category,
        ip_clean,
        found=bool(codes),
        url=f"https://check.spamhaus.org/results/?query={ip_clean}" if codes else None,
        data={"listed": bool(codes), "return_codes": codes, "dnsbl_query": query_host},
        error=err if not codes else None,
    )


def _parse_sslbl_csv(text: str) -> dict[str, Any]:
    entries: dict[str, Any] = {}
    for ln in text.splitlines():
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        parts = [p.strip() for p in ln.split(",")]
        if len(parts) >= 2 and _clean_ip(parts[1]):
            entries[parts[1]] = {"firstseen": parts[0], "port": parts[2] if len(parts) > 2 else None}
    return entries


def _parse_plain_ip_lines(text: str) -> set[str]:
    ips: set[str] = set()
    for ln in text.splitlines():
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        ip_tok = ln.split()[0]
        if _clean_ip(ip_tok):
            ips.add(ip_tok)
    return ips


def check_abuse_ch_sslbl(ip: str) -> dict[str, Any]:
    """116. Check IP against abuse.ch SSL Blacklist (1-hour cache)."""
    return _cached_text_ip_lookup(
        "abuse_ch_sslbl",
        "Threat Intel",
        ip,
        "https://sslbl.abuse.ch/blacklist/sslipblacklist.csv",
        parser=_parse_sslbl_csv,
        reference_url="https://sslbl.abuse.ch/",
    )


def check_cinsscore_badguys(ip: str) -> dict[str, Any]:
    """117. Check IP against CINSscore CI Army badguys list (1-hour cache)."""
    return _cached_text_ip_lookup(
        "cinsscore_badguys",
        "Threat Intel",
        ip,
        "https://cinsscore.com/list/ci-badguys.txt",
        parser=_parse_plain_ip_lines,
        reference_url="https://cinsscore.com/",
    )


def check_blocklist_de_all(ip: str) -> dict[str, Any]:
    """118. Check IP against blocklist.de all-attackers list (1-hour cache)."""
    return _cached_text_ip_lookup(
        "blocklist_de_all",
        "Threat Intel",
        ip,
        "https://lists.blocklist.de/lists/all.txt",
        parser=_parse_plain_ip_lines,
        reference_url="https://www.blocklist.de/",
    )


def check_tor_exit_node(ip: str) -> dict[str, Any]:
    """119. Check whether IP is a public Tor exit node (1-hour cache)."""
    return _cached_text_ip_lookup(
        "tor_exit_node",
        "Threat Intel",
        ip,
        "https://check.torproject.org/torbulkexitlist",
        parser=_parse_plain_ip_lines,
        reference_url="https://metrics.torproject.org/rs.html",
    )


def check_url_redirect_chain(url: str) -> dict[str, Any]:
    """120. Follow HTTP redirects (max 10 hops) and return the hop-by-hop chain."""
    module, category = "url_redirect_chain", "Web Recon"
    raw_url = (url or "").strip()
    if not raw_url:
        return make_result(module, category, raw_url, error="Empty URL")
    if not re.match(r"^https?://", raw_url, re.IGNORECASE):
        raw_url = f"https://{raw_url}"

    resp, err, meta = safe_get(raw_url, allow_redirects=True, max_redirects=10)
    if err or resp is None:
        return make_result(module, category, raw_url, data=meta, error=err)

    chain = [{"url": h.url, "status_code": h.status_code} for h in (resp.history or [])]
    chain.append({"url": resp.url, "status_code": resp.status_code})
    return make_result(
        module,
        category,
        raw_url,
        found=True,
        url=resp.url,
        data={
            "hop_count": len(chain),
            "redirected": len(chain) > 1,
            "final_url": resp.url,
            "final_status": resp.status_code,
            "chain": chain,
        },
    )


# =============================================================================
# Orchestrator
# =============================================================================

_ROUTES_91_120: dict[str, tuple[Callable[[str], dict[str, Any]], ...]] = {
    "domain": (
        check_anubis_subdomains,
        check_hackertarget_hostsearch,
        check_hackertarget_dnslookup,
        check_hackertarget_pagelinks,
        check_otx_domain_general,
        check_otx_domain_passive_dns,
        check_wayback_available,
        check_commoncrawl_cdx,
        check_dns_caa,
        check_dns_dnskey_ds,
        check_dns_mta_sts_bimi,
        check_sitemap_xml,
        check_ads_txt,
        check_favicon_hashes,
        check_html_analytics_ids,
        check_html_social_links,
        check_html_emails,
        check_url_redirect_chain,
    ),
    "url": (
        check_wayback_available,
        check_url_redirect_chain,
    ),
    "ip": (
        check_otx_ip_general,
        check_otx_ip_passive_dns,
        check_bgpview_ip,
        check_ipwhois_free,
        check_spamhaus_zen_dnsbl,
        check_abuse_ch_sslbl,
        check_cinsscore_badguys,
        check_blocklist_de_all,
        check_tor_exit_node,
    ),
    "asn": (
        check_bgpview_asn,
    ),
    "company": (
        check_open_s3_bucket,
        check_open_gcs_bucket,
    ),
    "username": (
        check_open_s3_bucket,
        check_open_gcs_bucket,
    ),
    "keyword": (
        check_open_s3_bucket,
        check_open_gcs_bucket,
    ),
}


def run_batch_91_120(target_type: str, target_value: str) -> list[dict[str, Any]]:
    """Run all Batch 91-120 checks matching target_type via ThreadPoolExecutor(max_workers=6)."""
    t_type = (target_type or "").strip().lower()
    t_val = (target_value or "").strip()
    checks = _ROUTES_91_120.get(t_type)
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
