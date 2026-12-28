"""40 zero-API-key, 100% free OSINT modules (21-60) using requests, dnspython, ssl, and socket."""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl
import threading
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable
from urllib.parse import quote, urlparse

import requests

try:
    import dns.exception
    import dns.resolver
    import dns.reversename
    HAS_DNSPYTHON = True
except ImportError:
    HAS_DNSPYTHON = False


from modules.free_batch_01 import (
    DEFAULT_TIMEOUT,
    KERYX_USER_AGENT,
    make_result,
    resolve_dns_records,
    safe_get,
    safe_json,
    safe_post,
    safe_request,
    safe_xml,
)

USER_AGENT = KERYX_USER_AGENT
SEC_USER_AGENT = "Hollowboat-KeryxOSINT/1.0 (osint@KeryxOSINT.local)"

_feodo_lock = threading.Lock()
_feodo_cache: dict[str, Any] = {"ts": 0.0, "entries": {}}
_sec_lock = threading.Lock()
_sec_cache: dict[str, Any] = {"ts": 0.0, "rows": []}
_nominatim_lock = threading.Lock()
_nominatim_last_ts = 0.0
_CACHE_TTL_SECONDS = 3600.0

_result = make_result
_request = safe_request
_safe_json = safe_json
_resolve_dns = resolve_dns_records


def _clean_domain(domain: str) -> str:
    raw = (domain or "").strip().lower()
    if not raw:
        return ""
    if "://" in raw:
        parsed = urlparse(raw)
        raw = parsed.netloc or parsed.path
    else:
        raw = raw.split("/", 1)[0]
    raw = raw.split(":", 1)[0].strip(".")
    return raw


def _clean_ip(ip: str) -> str:
    raw = (ip or "").strip()
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        return ""


def _clean_asn(asn: str) -> str:
    raw = (asn or "").strip().upper()
    if not raw:
        return ""
    if raw.startswith("AS"):
        num = raw[2:].strip()
    else:
        num = raw
    return f"AS{num}" if num.isdigit() else ""


def _extract_vcard_field(vcard_array: Any, field_name: str) -> str | None:
    if not isinstance(vcard_array, list) or len(vcard_array) < 2:
        return None
    for prop in vcard_array[1]:
        if isinstance(prop, list) and len(prop) >= 4 and prop[0] == field_name:
            val = prop[3]
            if isinstance(val, str) and val.strip():
                return val.strip()
    return None


# =============================================================================
# [Domains, DNS & SSL — 10 Modules]
# =============================================================================

def check_domain_rdap(domain: str) -> dict[str, Any]:
    """21. Query RDAP registration metadata for a domain."""
    module, category = "domain_rdap", "Domains & DNS"
    dom = _clean_domain(domain)
    if not dom or "." not in dom:
        return _result(module, category, dom, error="Invalid domain")

    endpoint = f"https://rdap.org/domain/{quote(dom, safe='')}"
    resp, err, meta = _request("GET", endpoint)
    if err or resp is None:
        return _result(module, category, dom, data=meta, error=err)
    if resp.status_code == 404:
        return _result(module, category, dom, found=False)
    if resp.status_code != 200:
        return _result(module, category, dom, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return _result(module, category, dom, error=j_err or "Unexpected response format")
    if payload.get("errorCode"):
        return _result(module, category, dom, found=False)

    registrar = None
    for ent in payload.get("entities") or []:
        if isinstance(ent, dict) and "registrar" in (ent.get("roles") or []):
            registrar = _extract_vcard_field(ent.get("vcardArray"), "fn") or ent.get("handle")
            if registrar:
                break

    events: dict[str, str] = {}
    for ev in payload.get("events") or []:
        if isinstance(ev, dict) and ev.get("eventAction") and ev.get("eventDate"):
            events[ev["eventAction"]] = ev["eventDate"]

    nameservers = [
        ns.get("ldhName") for ns in (payload.get("nameservers") or [])
        if isinstance(ns, dict) and ns.get("ldhName")
    ]
    status = payload.get("status") or []

    return _result(
        module,
        category,
        dom,
        found=bool(payload.get("ldhName") or registrar or nameservers or status),
        url=endpoint,
        data={
            "ldhName": payload.get("ldhName") or dom,
            "registrar": registrar,
            "status": status,
            "registration_date": events.get("registration"),
            "expiration_date": events.get("expiration"),
            "last_changed": events.get("last changed"),
            "nameservers": nameservers,
        },
    )


def check_dns_a_aaaa(domain: str) -> dict[str, Any]:
    """22. Resolve A and AAAA DNS records for a domain."""
    module, category = "dns_a_aaaa", "Domains & DNS"
    dom = _clean_domain(domain)
    if not dom or "." not in dom:
        return _result(module, category, dom, error="Invalid domain")

    a_raw, err_a = _resolve_dns(dom, "A")
    aaaa_raw, err_aaaa = _resolve_dns(dom, "AAAA")
    a_records = [str(r) for r in a_raw]
    aaaa_records = [str(r) for r in aaaa_raw]
    err = err_a or err_aaaa if not (a_records or aaaa_records) else None

    return _result(
        module,
        category,
        dom,
        found=bool(a_records or aaaa_records),
        url=f"https://{dom}",
        data={"domain": dom, "A": a_records, "AAAA": aaaa_records},
        error=err,
    )


def check_dns_mx_ns_soa(domain: str) -> dict[str, Any]:
    """23. Resolve MX, NS, and SOA DNS records for a domain."""
    module, category = "dns_mx_ns_soa", "Domains & DNS"
    dom = _clean_domain(domain)
    if not dom or "." not in dom:
        return _result(module, category, dom, error="Invalid domain")

    mx_raw, err_mx = _resolve_dns(dom, "MX")
    ns_raw, err_ns = _resolve_dns(dom, "NS")
    soa_raw, err_soa = _resolve_dns(dom, "SOA")

    mx_records = sorted(
        [{"preference": int(r.preference), "exchange": str(r.exchange).rstrip(".")} for r in mx_raw],
        key=lambda x: x["preference"],
    )
    ns_records = [str(r.target).rstrip(".") for r in ns_raw]
    soa_records = [
        {
            "mname": str(r.mname).rstrip("."),
            "rname": str(r.rname).rstrip("."),
            "serial": int(r.serial),
            "refresh": int(r.refresh),
            "retry": int(r.retry),
            "expire": int(r.expire),
            "minimum": int(r.minimum),
        }
        for r in soa_raw
    ]
    found = bool(mx_records or ns_records or soa_records)
    err = (err_mx or err_ns or err_soa) if not found else None

    return _result(
        module,
        category,
        dom,
        found=found,
        url=f"https://{dom}",
        data={"domain": dom, "MX": mx_records, "NS": ns_records, "SOA": soa_records},
        error=err,
    )


def _decode_txt_rr(rr: Any) -> str:
    parts = []
    for s in getattr(rr, "strings", ()):
        parts.append(s.decode("utf-8", "replace") if isinstance(s, bytes) else str(s))
    return "".join(parts) if parts else str(rr).strip('"')


def check_dns_txt_spf_dmarc(domain: str) -> dict[str, Any]:
    """24. Resolve TXT records on domain and _dmarc.domain, flagging SPF and DMARC."""
    module, category = "dns_txt_spf_dmarc", "Domains & DNS"
    dom = _clean_domain(domain)
    if not dom or "." not in dom:
        return _result(module, category, dom, error="Invalid domain")

    txt_raw, err_txt = _resolve_dns(dom, "TXT")
    dmarc_raw, err_dmarc = _resolve_dns(f"_dmarc.{dom}", "TXT")

    txt_records = [_decode_txt_rr(r) for r in txt_raw]
    dmarc_records = [_decode_txt_rr(r) for r in dmarc_raw]
    spf_records = [t for t in txt_records if t.lower().startswith("v=spf1")]
    dmarc_valid = [t for t in dmarc_records if t.lower().startswith("v=dmarc1")]
    found = bool(txt_records or dmarc_records)
    err = (err_txt or err_dmarc) if not found else None

    return _result(
        module,
        category,
        dom,
        found=found,
        url=f"https://{dom}",
        data={
            "domain": dom,
            "has_spf": bool(spf_records),
            "has_dmarc": bool(dmarc_valid),
            "spf_records": spf_records,
            "dmarc_records": dmarc_valid,
            "txt_records": txt_records,
        },
        error=err,
    )


def check_crtsh_subdomains(domain: str) -> dict[str, Any]:
    """25. Query crt.sh Certificate Transparency logs for unique subdomains (cap 100)."""
    module, category = "crtsh_subdomains", "Domains & DNS"
    dom = _clean_domain(domain)
    if not dom or "." not in dom:
        return _result(module, category, dom, error="Invalid domain")

    resp, err, meta = _request("GET", "https://crt.sh/", params={"q": f"%.{dom}", "output": "json"})
    if err or resp is None:
        return _result(module, category, dom, data=meta, error=err)
    if resp.status_code != 200:
        return _result(module, category, dom, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, list):
        return _result(module, category, dom, error=j_err or "Unexpected response format")

    seen: set[str] = set()
    subdomains: list[str] = []
    for entry in payload:
        if not isinstance(entry, dict):
            continue
        nv = entry.get("name_value") or ""
        for line in str(nv).splitlines():
            host = line.strip().lower().lstrip("*.")
            if host and (host == dom or host.endswith(f".{dom}")) and host not in seen:
                seen.add(host)
                subdomains.append(host)

    subdomains.sort()
    return _result(
        module,
        category,
        dom,
        found=bool(subdomains),
        url=f"https://crt.sh/?q=%25.{quote(dom, safe='')}" if subdomains else None,
        data={"total_unique": len(subdomains), "subdomains": subdomains[:100]},
    )


def check_urlscan_domain(domain: str) -> dict[str, Any]:
    """26. Search urlscan.io historical scans for a domain."""
    module, category = "urlscan_domain", "Domains & DNS"
    dom = _clean_domain(domain)
    if not dom or "." not in dom:
        return _result(module, category, dom, error="Invalid domain")

    endpoint = "https://urlscan.io/api/v1/search/"
    resp, err, meta = _request("GET", endpoint, params={"q": f"domain:{dom}", "size": 10})
    if err or resp is None:
        return _result(module, category, dom, data=meta, error=err)
    if resp.status_code != 200:
        return _result(module, category, dom, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return _result(module, category, dom, error=j_err or "Unexpected response format")
    if payload.get("errorCode"):
        return _result(module, category, dom, found=False)

    scans = []
    for item in payload.get("results") or []:
        if not isinstance(item, dict):
            continue
        task = item.get("task") or {}
        page = item.get("page") or {}
        scans.append({
            "url": task.get("url"),
            "time": task.get("time"),
            "ip": page.get("ip"),
            "asn": page.get("asn"),
            "server": page.get("server"),
            "country": page.get("country"),
            "report_url": item.get("result"),
        })

    return _result(
        module,
        category,
        dom,
        found=bool(scans),
        url=f"https://urlscan.io/search/#domain:{quote(dom, safe='')}" if scans else None,
        data={"total": payload.get("total", len(scans)), "scans": scans},
    )


def check_wayback_cdx(domain: str) -> dict[str, Any]:
    """27. Query Wayback Machine CDX API for archived domain URLs."""
    module, category = "wayback_cdx", "Domains & DNS"
    dom = _clean_domain(domain)
    if not dom or "." not in dom:
        return _result(module, category, dom, error="Invalid domain")

    endpoint = "http://web.archive.org/cdx/search/cdx"
    resp, err, meta = _request(
        "GET",
        endpoint,
        params={"url": f"{dom}/*", "output": "json", "collapse": "urlkey", "limit": 50},
    )
    if err or resp is None:
        return _result(module, category, dom, data=meta, error=err)
    if resp.status_code != 200:
        return _result(module, category, dom, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, list):
        return _result(module, category, dom, error=j_err or "Unexpected response format")

    if len(payload) <= 1:
        return _result(module, category, dom, found=False)

    headers = payload[0]
    snapshots = []
    for row in payload[1:]:
        if isinstance(row, list) and len(row) == len(headers):
            item = dict(zip(headers, row))
            snapshots.append({
                "original": item.get("original"),
                "timestamp": item.get("timestamp"),
                "statuscode": item.get("statuscode"),
                "mimetype": item.get("mimetype"),
            })

    return _result(
        module,
        category,
        dom,
        found=bool(snapshots),
        url=f"https://web.archive.org/web/*/{dom}/*" if snapshots else None,
        data={"snapshot_count": len(snapshots), "snapshots": snapshots},
    )


def check_robots_security_txt(domain: str) -> dict[str, Any]:
    """28. Fetch robots.txt and /.well-known/security.txt for a domain."""
    module, category = "robots_security_txt", "Domains & DNS"
    dom = _clean_domain(domain)
    if not dom or "." not in dom:
        return _result(module, category, dom, error="Invalid domain")

    def _fetch_plain(path: str) -> tuple[bool, str | None]:
        resp, err, _ = _request("GET", f"https://{dom}{path}")
        if err or resp is None or resp.status_code != 200:
            return False, None
        ctype = (resp.headers.get("Content-Type") or "").lower()
        body = (resp.text or "").strip()
        if not body or "text/html" in ctype or "<html" in body[:300].lower():
            return False, None
        return True, body

    robots_ok, robots_body = _fetch_plain("/robots.txt")
    sec_ok, sec_body = _fetch_plain("/.well-known/security.txt")

    sitemaps: list[str] = []
    disallows: list[str] = []
    if robots_body:
        for line in robots_body.splitlines():
            low = line.strip().lower()
            if low.startswith("sitemap:"):
                sitemaps.append(line.split(":", 1)[1].strip())
            elif low.startswith("disallow:"):
                val = line.split(":", 1)[1].strip()
                if val:
                    disallows.append(val)

    sec_contacts: list[str] = []
    if sec_body:
        for line in sec_body.splitlines():
            if line.strip().lower().startswith("contact:"):
                sec_contacts.append(line.split(":", 1)[1].strip())

    found = robots_ok or sec_ok
    return _result(
        module,
        category,
        dom,
        found=found,
        url=f"https://{dom}/robots.txt" if robots_ok else (f"https://{dom}/.well-known/security.txt" if sec_ok else None),
        data={
            "has_robots_txt": robots_ok,
            "has_security_txt": sec_ok,
            "sitemaps": sitemaps[:20],
            "disallow_count": len(disallows),
            "disallow_sample": disallows[:20],
            "security_contacts": sec_contacts,
            "security_txt_preview": sec_body[:500] if sec_body else None,
        },
    )


def check_http_headers_tech(domain: str) -> dict[str, Any]:
    """29. Inspect HTTPS headers (Server, X-Powered-By, HSTS, CSP) and page <title>."""
    module, category = "http_headers_tech", "Domains & DNS"
    dom = _clean_domain(domain)
    if not dom or "." not in dom:
        return _result(module, category, dom, error="Invalid domain")

    endpoint = f"https://{dom}"
    resp, err, meta = _request("GET", endpoint, headers={"Accept": "text/html,application/xhtml+xml,*/*"})
    if err or resp is None:
        return _result(module, category, dom, data=meta, error=err)

    title_match = re.search(r"<title[^>]*>(.*?)</title>", (resp.text or "")[:65536], re.IGNORECASE | re.DOTALL)
    title = re.sub(r"\s+", " ", title_match.group(1)).strip() if title_match else None

    hdrs = resp.headers
    has_tech = bool(
        resp.status_code < 500
        and (
            title
            or hdrs.get("Server")
            or hdrs.get("X-Powered-By")
            or hdrs.get("Strict-Transport-Security")
            or hdrs.get("Content-Security-Policy")
        )
    )
    return _result(
        module,
        category,
        dom,
        found=has_tech,
        url=resp.url or endpoint,
        data={
            "status_code": resp.status_code,
            "final_url": resp.url,
            "server": hdrs.get("Server"),
            "x_powered_by": hdrs.get("X-Powered-By"),
            "hsts": hdrs.get("Strict-Transport-Security"),
            "csp": hdrs.get("Content-Security-Policy"),
            "title": title,
        },
    )


def check_ssl_cert_socket(domain: str) -> dict[str, Any]:
    """30. Perform TLS handshake on port 443 and extract issuer, SANs, and expiry."""
    module, category = "ssl_cert_socket", "Domains & DNS"
    dom = _clean_domain(domain)
    if not dom or "." not in dom:
        return _result(module, category, dom, error="Invalid domain")

    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((dom, 443), timeout=DEFAULT_TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=dom) as ssock:
                cert = ssock.getpeercert() or {}
                tls_version = ssock.version()
    except (socket.timeout, TimeoutError):
        return _result(module, category, dom, error=f"TLS handshake timed out after {DEFAULT_TIMEOUT}s")
    except (ssl.SSLError, OSError) as exc:
        return _result(module, category, dom, error=f"SSL/Socket error: {exc}")

    issuer = {k: v for rdn in cert.get("issuer", ()) for k, v in rdn}
    subject = {k: v for rdn in cert.get("subject", ()) for k, v in rdn}
    sans = [val for kind, val in cert.get("subjectAltName", ()) if kind == "DNS"]

    return _result(
        module,
        category,
        dom,
        found=bool(cert),
        url=f"https://{dom}",
        data={
            "tls_version": tls_version,
            "subject": subject,
            "issuer": issuer,
            "not_before": cert.get("notBefore"),
            "not_after": cert.get("notAfter"),
            "serial_number": cert.get("serialNumber"),
            "san_count": len(sans),
            "sans": sans[:100],
        },
    )


# =============================================================================
# [IPs, ASN, BGP & Passive Threat Intel — 10 Modules]
# =============================================================================

def check_shodan_internetdb(ip: str) -> dict[str, Any]:
    """31. Query Shodan InternetDB for open ports, hostnames, CPEs, tags, and CVEs."""
    module, category = "shodan_internetdb", "IP & Threat Intel"
    ip_clean = _clean_ip(ip)
    if not ip_clean:
        return _result(module, category, (ip or "").strip(), error="Invalid IP address")

    endpoint = f"https://internetdb.shodan.io/{ip_clean}"
    resp, err, meta = _request("GET", endpoint)
    if err or resp is None:
        return _result(module, category, ip_clean, data=meta, error=err)
    if resp.status_code == 404:
        return _result(module, category, ip_clean, found=False)
    if resp.status_code != 200:
        return _result(module, category, ip_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return _result(module, category, ip_clean, error=j_err or "Unexpected response format")

    ports = payload.get("ports") or []
    hostnames = payload.get("hostnames") or []
    cpes = payload.get("cpes") or []
    tags = payload.get("tags") or []
    vulns = payload.get("vulns") or []
    found = bool(ports or hostnames or cpes or tags or vulns)

    return _result(
        module,
        category,
        ip_clean,
        found=found,
        url=f"https://www.shodan.io/host/{ip_clean}" if found else None,
        data={
            "ip": payload.get("ip") or ip_clean,
            "ports": ports,
            "hostnames": hostnames,
            "cpes": cpes,
            "tags": tags,
            "vulns": vulns,
        },
    )


def check_ip_rdap(ip: str) -> dict[str, Any]:
    """32. Query RDAP IP registration (handle, CIDR, RIR, abuse contact)."""
    module, category = "ip_rdap", "IP & Threat Intel"
    ip_clean = _clean_ip(ip)
    if not ip_clean:
        return _result(module, category, (ip or "").strip(), error="Invalid IP address")

    endpoint = f"https://rdap.org/ip/{ip_clean}"
    resp, err, meta = _request("GET", endpoint)
    if err or resp is None:
        return _result(module, category, ip_clean, data=meta, error=err)
    if resp.status_code == 404:
        return _result(module, category, ip_clean, found=False)
    if resp.status_code != 200:
        return _result(module, category, ip_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return _result(module, category, ip_clean, error=j_err or "Unexpected response format")

    cidrs = []
    for c in payload.get("cidr0_cidrs") or []:
        if isinstance(c, dict):
            prefix = c.get("v4prefix") or c.get("v6prefix")
            length = c.get("length")
            if prefix is not None and length is not None:
                cidrs.append(f"{prefix}/{length}")

    abuse_emails: list[str] = []

    def _walk_entities(ents: Any) -> None:
        for ent in ents or []:
            if not isinstance(ent, dict):
                continue
            if "abuse" in (ent.get("roles") or []):
                em = _extract_vcard_field(ent.get("vcardArray"), "email")
                if em and em not in abuse_emails:
                    abuse_emails.append(em)
            _walk_entities(ent.get("entities"))

    _walk_entities(payload.get("entities"))
    rir = payload.get("port43")

    return _result(
        module,
        category,
        ip_clean,
        found=bool(payload.get("handle") or payload.get("name") or cidrs),
        url=endpoint,
        data={
            "handle": payload.get("handle"),
            "name": payload.get("name"),
            "country": payload.get("country"),
            "start_address": payload.get("startAddress"),
            "end_address": payload.get("endAddress"),
            "cidrs": cidrs,
            "rir_whois": rir,
            "abuse_contacts": abuse_emails,
        },
    )


def check_ripestat_network_info(ip: str) -> dict[str, Any]:
    """33. Query RIPEstat network-info for announcing ASN and prefix."""
    module, category = "ripestat_network_info", "IP & Threat Intel"
    ip_clean = _clean_ip(ip)
    if not ip_clean:
        return _result(module, category, (ip or "").strip(), error="Invalid IP address")

    endpoint = "https://stat.ripe.net/data/network-info/data.json"
    resp, err, meta = _request("GET", endpoint, params={"resource": ip_clean})
    if err or resp is None:
        return _result(module, category, ip_clean, data=meta, error=err)
    if resp.status_code != 200:
        return _result(module, category, ip_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return _result(module, category, ip_clean, error=j_err or "Unexpected response format")

    data_obj = payload.get("data") or {}
    asns = data_obj.get("asns") or []
    prefix = data_obj.get("prefix")
    found = bool(asns or prefix)

    return _result(
        module,
        category,
        ip_clean,
        found=found,
        url=f"https://stat.ripe.net/app/launchpad/{ip_clean}" if found else None,
        data={"asns": asns, "prefix": prefix},
    )


def check_ripestat_as_overview(asn: str) -> dict[str, Any]:
    """34. Query RIPEstat as-overview for ASN holder name and block."""
    module, category = "ripestat_as_overview", "IP & Threat Intel"
    asn_clean = _clean_asn(asn)
    if not asn_clean:
        return _result(module, category, (asn or "").strip(), error="Invalid ASN")

    endpoint = "https://stat.ripe.net/data/as-overview/data.json"
    resp, err, meta = _request("GET", endpoint, params={"resource": asn_clean})
    if err or resp is None:
        return _result(module, category, asn_clean, data=meta, error=err)
    if resp.status_code != 200:
        return _result(module, category, asn_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return _result(module, category, asn_clean, error=j_err or "Unexpected response format")

    data_obj = payload.get("data") or {}
    holder = data_obj.get("holder")
    block = data_obj.get("block")
    found = bool(holder or block)

    return _result(
        module,
        category,
        asn_clean,
        found=found,
        url=f"https://stat.ripe.net/app/launchpad/{asn_clean}" if found else None,
        data={
            "resource": data_obj.get("resource") or asn_clean,
            "holder": holder,
            "announced": data_obj.get("announced"),
            "block": block,
            "type": data_obj.get("type"),
        },
    )


def check_ripestat_announced_prefixes(asn: str) -> dict[str, Any]:
    """35. Query RIPEstat announced-prefixes for an ASN (cap top 50)."""
    module, category = "ripestat_announced_prefixes", "IP & Threat Intel"
    asn_clean = _clean_asn(asn)
    if not asn_clean:
        return _result(module, category, (asn or "").strip(), error="Invalid ASN")

    endpoint = "https://stat.ripe.net/data/announced-prefixes/data.json"
    resp, err, meta = _request("GET", endpoint, params={"resource": asn_clean})
    if err or resp is None:
        return _result(module, category, asn_clean, data=meta, error=err)
    if resp.status_code != 200:
        return _result(module, category, asn_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return _result(module, category, asn_clean, error=j_err or "Unexpected response format")

    raw_prefixes = (payload.get("data") or {}).get("prefixes") or []
    all_prefixes = [p.get("prefix") for p in raw_prefixes if isinstance(p, dict) and p.get("prefix")]
    v4 = [p for p in all_prefixes if ":" not in p]
    v6 = [p for p in all_prefixes if ":" in p]

    return _result(
        module,
        category,
        asn_clean,
        found=bool(all_prefixes),
        url=f"https://stat.ripe.net/app/launchpad/{asn_clean}" if all_prefixes else None,
        data={
            "total_prefixes": len(all_prefixes),
            "ipv4_count": len(v4),
            "ipv6_count": len(v6),
            "prefixes": all_prefixes[:50],
        },
    )


def check_ip_geolocation(ip: str) -> dict[str, Any]:
    """36. Query ip-api.com for IP geolocation, ISP, ASN, proxy, and hosting flags."""
    module, category = "ip_geolocation", "IP & Threat Intel"
    ip_clean = _clean_ip(ip)
    if not ip_clean:
        return _result(module, category, (ip or "").strip(), error="Invalid IP address")

    endpoint = f"http://ip-api.com/json/{ip_clean}"
    fields = "status,message,country,regionName,city,isp,org,as,reverse,proxy,hosting"
    resp, err, meta = _request("GET", endpoint, params={"fields": fields})
    if err or resp is None:
        return _result(module, category, ip_clean, data=meta, error=err)
    if resp.status_code != 200:
        return _result(module, category, ip_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return _result(module, category, ip_clean, error=j_err or "Unexpected response format")

    if payload.get("status") != "success":
        return _result(module, category, ip_clean, found=False, error=payload.get("message"))

    return _result(
        module,
        category,
        ip_clean,
        found=True,
        url=f"https://ip-api.com/#{ip_clean}",
        data={
            "country": payload.get("country"),
            "regionName": payload.get("regionName"),
            "city": payload.get("city"),
            "isp": payload.get("isp"),
            "org": payload.get("org"),
            "as": payload.get("as"),
            "reverse": payload.get("reverse"),
            "proxy": payload.get("proxy"),
            "hosting": payload.get("hosting"),
        },
    )


def check_reverse_ptr(ip: str) -> dict[str, Any]:
    """37. Perform dnspython reverse PTR lookup for an IP address."""
    module, category = "reverse_ptr", "IP & Threat Intel"
    ip_clean = _clean_ip(ip)
    if not ip_clean:
        return _result(module, category, (ip or "").strip(), error="Invalid IP address")
    if not HAS_DNSPYTHON:
        return _result(module, category, ip_clean, error="dnspython is not installed")

    try:
        rev_name = str(dns.reversename.from_address(ip_clean))
    except Exception as exc:
        return _result(module, category, ip_clean, error=f"Invalid reverse address: {exc}")

    ptr_raw, err = _resolve_dns(rev_name, "PTR")
    ptrs = [str(r.target).rstrip(".") for r in ptr_raw]
    return _result(
        module,
        category,
        ip_clean,
        found=bool(ptrs),
        data={"reverse_name": rev_name, "ptr_records": ptrs},
        error=err if not ptrs else None,
    )


def check_threatfox_ioc(ioc: str) -> dict[str, Any]:
    """38. Search abuse.ch ThreatFox IOC database."""
    module, category = "threatfox_ioc", "Threat Intel"
    ioc_clean = (ioc or "").strip()
    if not ioc_clean:
        return _result(module, category, ioc_clean, error="Empty IOC")

    endpoint = "https://threatfox-api.abuse.ch/api/v1/"
    resp, err, meta = _request("POST", endpoint, json_body={"query": "search_ioc", "search_term": ioc_clean})
    if err or resp is None:
        return _result(module, category, ioc_clean, data=meta, error=err)
    if resp.status_code != 200:
        return _result(module, category, ioc_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return _result(module, category, ioc_clean, error=j_err or "Unexpected response format")

    q_status = payload.get("query_status")
    items = payload.get("data") if isinstance(payload.get("data"), list) else []
    found = q_status == "ok" and len(items) > 0

    return _result(
        module,
        category,
        ioc_clean,
        found=found,
        url=f"https://threatfox.abuse.ch/browse.php?search=ioc%3A{quote(ioc_clean, safe='')}" if found else None,
        data={
            "query_status": q_status,
            "match_count": len(items),
            "matches": [
                {
                    "id": it.get("id"),
                    "ioc": it.get("ioc"),
                    "threat_type": it.get("threat_type"),
                    "malware": it.get("malware_printable") or it.get("malware"),
                    "confidence_level": it.get("confidence_level"),
                    "first_seen": it.get("first_seen"),
                    "tags": it.get("tags"),
                }
                for it in items[:10] if isinstance(it, dict)
            ],
        },
    )


def check_urlhaus_host(host: str) -> dict[str, Any]:
    """39. Query abuse.ch URLhaus for malicious URLs associated with a host."""
    module, category = "urlhaus_host", "Threat Intel"
    host_clean = _clean_domain(host) or (host or "").strip()
    if not host_clean:
        return _result(module, category, host_clean, error="Empty host")

    endpoint = "https://urlhaus-api.abuse.ch/v1/host/"
    resp, err, meta = _request("POST", endpoint, form_data={"host": host_clean})
    if err or resp is None:
        return _result(module, category, host_clean, data=meta, error=err)
    if resp.status_code != 200:
        return _result(module, category, host_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return _result(module, category, host_clean, error=j_err or "Unexpected response format")

    urls = payload.get("urls") or []
    found = payload.get("query_status") == "ok" and bool(urls or payload.get("url_count"))

    return _result(
        module,
        category,
        host_clean,
        found=found,
        url=payload.get("urlhaus_reference") if found else None,
        data={
            "query_status": payload.get("query_status"),
            "url_count": payload.get("url_count", len(urls)),
            "blacklists": payload.get("blacklists") or {},
            "urls": [
                {
                    "url": u.get("url"),
                    "url_status": u.get("url_status"),
                    "threat": u.get("threat"),
                    "date_added": u.get("date_added"),
                    "tags": u.get("tags"),
                }
                for u in urls[:10] if isinstance(u, dict)
            ],
        },
    )


def check_feodo_ip_blocklist(ip: str) -> dict[str, Any]:
    """40. Check IP against abuse.ch Feodo Tracker botnet C2 blocklist (1-hour cache)."""
    module, category = "feodo_ip_blocklist", "Threat Intel"
    ip_clean = _clean_ip(ip)
    if not ip_clean:
        return _result(module, category, (ip or "").strip(), error="Invalid IP address")

    now = time.monotonic()
    with _feodo_lock:
        if now - _feodo_cache["ts"] > _CACHE_TTL_SECONDS or not _feodo_cache["entries"]:
            endpoint = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
            resp, err, meta = _request("GET", endpoint)
            if err or resp is None:
                return _result(module, category, ip_clean, data=meta, error=err)
            if resp.status_code != 200:
                return _result(module, category, ip_clean, data=meta, error=f"HTTP {resp.status_code}")
            payload, j_err = _safe_json(resp)
            if j_err or not isinstance(payload, list):
                return _result(module, category, ip_clean, error=j_err or "Unexpected response format")
            entries: dict[str, dict[str, Any]] = {}
            for item in payload:
                if isinstance(item, dict) and item.get("ip_address"):
                    entries[str(item["ip_address"]).strip()] = item
            _feodo_cache["entries"] = entries
            _feodo_cache["ts"] = now

        cached_entries = _feodo_cache["entries"]
        hit = cached_entries.get(ip_clean)
        total = len(cached_entries)

    return _result(
        module,
        category,
        ip_clean,
        found=bool(hit),
        url=f"https://feodotracker.abuse.ch/browse/host/{ip_clean}/" if hit else None,
        data={"listed": bool(hit), "entry": hit or {}, "blocklist_size": total},
    )


# =============================================================================
# [Crypto & Web3 OSINT — 7 Modules]
# =============================================================================

def check_btc_mempool(address: str) -> dict[str, Any]:
    """41. Fetch Bitcoin address balance and transaction stats from mempool.space."""
    module, category = "btc_mempool", "Crypto & Web3"
    addr = (address or "").strip()
    if not addr:
        return _result(module, category, addr, error="Empty address")

    endpoint = f"https://mempool.space/api/address/{quote(addr, safe='')}"
    resp, err, meta = _request("GET", endpoint)
    if err or resp is None:
        return _result(module, category, addr, data=meta, error=err)
    if resp.status_code in (400, 404):
        return _result(module, category, addr, found=False)
    if resp.status_code != 200:
        return _result(module, category, addr, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return _result(module, category, addr, error=j_err or "Unexpected response format")

    chain = payload.get("chain_stats") or {}
    mempool = payload.get("mempool_stats") or {}
    funded = int(chain.get("funded_txo_sum") or 0)
    spent = int(chain.get("spent_txo_sum") or 0)
    tx_count = int(chain.get("tx_count") or 0) + int(mempool.get("tx_count") or 0)
    balance_sat = funded - spent
    found = funded > 0 or tx_count > 0

    return _result(
        module,
        category,
        addr,
        found=found,
        url=f"https://mempool.space/address/{quote(addr, safe='')}" if found else None,
        data={
            "address": payload.get("address") or addr,
            "funded_satoshis": funded,
            "spent_satoshis": spent,
            "balance_satoshis": balance_sat,
            "balance_btc": round(balance_sat / 1e8, 8),
            "tx_count": tx_count,
        },
    )


def check_btc_recent_txs(address: str) -> dict[str, Any]:
    """42. Fetch latest 5 Bitcoin transactions for an address from mempool.space."""
    module, category = "btc_recent_txs", "Crypto & Web3"
    addr = (address or "").strip()
    if not addr:
        return _result(module, category, addr, error="Empty address")

    endpoint = f"https://mempool.space/api/address/{quote(addr, safe='')}/txs"
    resp, err, meta = _request("GET", endpoint)
    if err or resp is None:
        return _result(module, category, addr, data=meta, error=err)
    if resp.status_code in (400, 404):
        return _result(module, category, addr, found=False)
    if resp.status_code != 200:
        return _result(module, category, addr, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, list):
        return _result(module, category, addr, error=j_err or "Unexpected response format")

    recent = []
    for tx in payload[:5]:
        if not isinstance(tx, dict):
            continue
        status = tx.get("status") or {}
        recent.append({
            "txid": tx.get("txid"),
            "confirmed": status.get("confirmed"),
            "block_time": status.get("block_time"),
            "fee": tx.get("fee"),
            "vin_count": len(tx.get("vin") or []),
            "vout_count": len(tx.get("vout") or []),
        })

    return _result(
        module,
        category,
        addr,
        found=bool(recent),
        url=f"https://mempool.space/address/{quote(addr, safe='')}" if recent else None,
        data={"tx_count_returned": len(recent), "recent_txs": recent},
    )


def check_eth_rpc_balance(address: str) -> dict[str, Any]:
    """43. Query Ethereum JSON-RPC for ETH balance and transaction count."""
    module, category = "eth_rpc_balance", "Crypto & Web3"
    addr = (address or "").strip()
    if not re.fullmatch(r"0x[a-fA-F0-9]{40}", addr):
        return _result(module, category, addr, found=False)

    endpoint = "https://eth.llamarpc.com"
    batch = [
        {"jsonrpc": "2.0", "id": 1, "method": "eth_getBalance", "params": [addr, "latest"]},
        {"jsonrpc": "2.0", "id": 2, "method": "eth_getTransactionCount", "params": [addr, "latest"]},
    ]
    resp, err, meta = _request("POST", endpoint, json_body=batch)
    if err or resp is None:
        return _result(module, category, addr, data=meta, error=err)
    if resp.status_code != 200:
        return _result(module, category, addr, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, list):
        return _result(module, category, addr, error=j_err or "Unexpected RPC response format")

    by_id = {item.get("id"): item for item in payload if isinstance(item, dict)}
    bal_hex = (by_id.get(1) or {}).get("result")
    tx_hex = (by_id.get(2) or {}).get("result")
    if not isinstance(bal_hex, str) or not isinstance(tx_hex, str):
        rpc_err = (by_id.get(1) or {}).get("error") or (by_id.get(2) or {}).get("error")
        return _result(module, category, addr, error=str(rpc_err or "Missing RPC result"))

    wei = int(bal_hex, 16)
    tx_count = int(tx_hex, 16)
    found = wei > 0 or tx_count > 0

    return _result(
        module,
        category,
        addr,
        found=found,
        url=f"https://etherscan.io/address/{addr}" if found else None,
        data={
            "address": addr,
            "balance_wei": str(wei),
            "balance_eth": round(wei / 1e18, 8),
            "tx_count": tx_count,
        },
    )


def check_ens_resolve(name_or_address: str) -> dict[str, Any]:
    """44. Resolve an ENS .eth name or reverse-resolve an Ethereum address."""
    module, category = "ens_resolve", "Crypto & Web3"
    target = (name_or_address or "").strip()
    if not target:
        return _result(module, category, target, error="Empty ENS target")
    if "." not in target and not re.fullmatch(r"0x[a-fA-F0-9]{40}", target):
        return _result(module, category, target, found=False)

    endpoint = f"https://api.ensideas.com/ens/resolve/{quote(target, safe='')}"
    resp, err, meta = _request("GET", endpoint)
    if err or resp is None:
        return _result(module, category, target, data=meta, error=err)
    if resp.status_code == 404:
        return _result(module, category, target, found=False)
    if resp.status_code != 200:
        return _result(module, category, target, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return _result(module, category, target, error=j_err or "Unexpected response format")

    resolved_addr = payload.get("address")
    ens_name = payload.get("name")
    found = bool(resolved_addr or ens_name)

    return _result(
        module,
        category,
        target,
        found=found,
        url=f"https://app.ens.domains/{quote(ens_name or target, safe='')}" if found else None,
        data={
            "address": resolved_addr,
            "name": ens_name,
            "displayName": payload.get("displayName"),
            "avatar": payload.get("avatar"),
        },
    )


def check_sol_rpc_balance(address: str) -> dict[str, Any]:
    """45. Query Solana mainnet JSON-RPC for SOL balance."""
    module, category = "sol_rpc_balance", "Crypto & Web3"
    addr = (address or "").strip()
    if not re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]{32,44}", addr):
        return _result(module, category, addr, found=False)

    endpoint = "https://api.mainnet-beta.solana.com"
    resp, err, meta = _request(
        "POST",
        endpoint,
        json_body={"jsonrpc": "2.0", "id": 1, "method": "getBalance", "params": [addr]},
    )
    if err or resp is None:
        return _result(module, category, addr, data=meta, error=err)
    if resp.status_code != 200:
        return _result(module, category, addr, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return _result(module, category, addr, error=j_err or "Unexpected response format")

    if payload.get("error"):
        return _result(module, category, addr, found=False)

    lamports = int(((payload.get("result") or {}).get("value")) or 0)
    found = lamports > 0

    return _result(
        module,
        category,
        addr,
        found=found,
        url=f"https://solscan.io/account/{addr}" if found else None,
        data={"address": addr, "lamports": lamports, "balance_sol": round(lamports / 1e9, 9)},
    )


def check_xrp_rpc_account(address: str) -> dict[str, Any]:
    """46. Query XRP Ledger JSON-RPC account_info."""
    module, category = "xrp_rpc_account", "Crypto & Web3"
    addr = (address or "").strip()
    if not addr.startswith("r") or len(addr) < 25:
        return _result(module, category, addr, found=False)

    endpoint = "https://xrplcluster.com"
    resp, err, meta = _request(
        "POST",
        endpoint,
        json_body={
            "method": "account_info",
            "params": [{"account": addr, "ledger_index": "validated"}],
        },
    )
    if err or resp is None:
        return _result(module, category, addr, data=meta, error=err)
    if resp.status_code != 200:
        return _result(module, category, addr, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return _result(module, category, addr, error=j_err or "Unexpected response format")

    result_obj = payload.get("result") or {}
    if result_obj.get("status") == "error" or not result_obj.get("account_data"):
        return _result(module, category, addr, found=False)

    acct = result_obj["account_data"]
    drops = int(acct.get("Balance") or 0)
    return _result(
        module,
        category,
        addr,
        found=True,
        url=f"https://xrpscan.com/account/{addr}",
        data={
            "account": acct.get("Account") or addr,
            "balance_drops": drops,
            "balance_xrp": round(drops / 1e6, 6),
            "sequence": acct.get("Sequence"),
            "owner_count": acct.get("OwnerCount"),
        },
    )


def check_ton_address(address: str) -> dict[str, Any]:
    """47. Query TON Center API for TON address balance and state."""
    module, category = "ton_address", "Crypto & Web3"
    addr = (address or "").strip()
    if not addr or len(addr) < 20:
        return _result(module, category, addr, found=False)

    endpoint = "https://toncenter.com/api/v2/getAddressInformation"
    resp, err, meta = _request("GET", endpoint, params={"address": addr})
    if err or resp is None:
        return _result(module, category, addr, data=meta, error=err)
    if resp.status_code in (400, 404, 422):
        return _result(module, category, addr, found=False)
    if resp.status_code != 200:
        return _result(module, category, addr, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, dict) or not payload.get("ok"):
        return _result(module, category, addr, found=False)

    res = payload.get("result") or {}
    nanotons = int(res.get("balance") or 0)
    state = res.get("state")
    found = state == "active" or nanotons > 0

    return _result(
        module,
        category,
        addr,
        found=found,
        url=f"https://tonviewer.com/{quote(addr, safe='')}" if found else None,
        data={
            "address": addr,
            "state": state,
            "balance_nanotons": nanotons,
            "balance_ton": round(nanotons / 1e9, 9),
        },
    )


# =============================================================================
# [Companies, Sanctions, Aviation & Vehicles — 6 Modules]
# =============================================================================

def check_gleif_lei(company_name: str) -> dict[str, Any]:
    """48. Search GLEIF Legal Entity Identifier (LEI) registry by company legal name."""
    module, category = "gleif_lei", "Corporate"
    name = (company_name or "").strip()
    if not name:
        return _result(module, category, name, error="Empty company name")

    endpoint = "https://api.gleif.org/api/v1/lei-records"
    resp, err, meta = _request("GET", endpoint, params={"filter[entity.legalName]": name, "page[size]": 5})
    if err or resp is None:
        return _result(module, category, name, data=meta, error=err)
    if resp.status_code != 200:
        return _result(module, category, name, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return _result(module, category, name, error=j_err or "Unexpected response format")

    records = []
    for item in (payload.get("data") or [])[:5]:
        if not isinstance(item, dict):
            continue
        attrs = item.get("attributes") or {}
        entity = attrs.get("entity") or {}
        hq = entity.get("headquartersAddress") or entity.get("legalAddress") or {}
        records.append({
            "lei": item.get("id"),
            "legal_name": (entity.get("legalName") or {}).get("name"),
            "status": entity.get("status"),
            "jurisdiction": entity.get("jurisdiction"),
            "hq_city": hq.get("city"),
            "hq_country": hq.get("country"),
            "hq_postal_code": hq.get("postalCode"),
        })

    first_lei = records[0]["lei"] if records else None
    return _result(
        module,
        category,
        name,
        found=bool(records),
        url=f"https://search.gleif.org/#/record/{first_lei}" if first_lei else None,
        data={"match_count": len(records), "records": records},
    )


def check_opensanctions_entity(query: str) -> dict[str, Any]:
    """49. Search OpenSanctions entity database (graceful fallback on rate limit)."""
    module, category = "opensanctions_entity", "Sanctions & Watchlists"
    q = (query or "").strip()
    if not q:
        return _result(module, category, q, error="Empty query")

    endpoint = "https://api.opensanctions.org/search/default"
    resp, err, meta = _request("GET", endpoint, params={"q": q, "limit": 5})
    if err or resp is None:
        return _result(module, category, q, data=meta, error=err)
    if resp.status_code in (401, 403):
        return _result(module, category, q, data={**meta, "rate_limited": True}, error=f"HTTP {resp.status_code}")
    if resp.status_code != 200:
        return _result(module, category, q, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return _result(module, category, q, error=j_err or "Unexpected response format")

    matches = []
    for item in (payload.get("results") or [])[:5]:
        if not isinstance(item, dict):
            continue
        matches.append({
            "id": item.get("id"),
            "caption": item.get("caption"),
            "schema": item.get("schema"),
            "datasets": item.get("datasets") or [],
            "score": item.get("score"),
        })

    first_id = matches[0]["id"] if matches else None
    return _result(
        module,
        category,
        q,
        found=bool(matches),
        url=f"https://www.opensanctions.org/entities/{first_id}/" if first_id else None,
        data={"total": (payload.get("total") or {}).get("value", len(matches)), "results": matches},
    )


def check_sec_edgar_tickers(company_name: str) -> dict[str, Any]:
    """50. Match company name or ticker against SEC EDGAR company_tickers.json (1-hour cache)."""
    module, category = "sec_edgar_tickers", "Corporate"
    query = (company_name or "").strip()
    if not query:
        return _result(module, category, query, error="Empty company name")

    now = time.monotonic()
    with _sec_lock:
        if now - _sec_cache["ts"] > _CACHE_TTL_SECONDS or not _sec_cache["rows"]:
            endpoint = "https://www.sec.gov/files/company_tickers.json"
            resp, err, meta = _request("GET", endpoint, headers={"User-Agent": SEC_USER_AGENT})
            if err or resp is None:
                return _result(module, category, query, data=meta, error=err)
            if resp.status_code != 200:
                return _result(module, category, query, data=meta, error=f"HTTP {resp.status_code}")
            payload, j_err = _safe_json(resp)
            if j_err or not isinstance(payload, dict):
                return _result(module, category, query, error=j_err or "Unexpected response format")
            _sec_cache["rows"] = [v for v in payload.values() if isinstance(v, dict)]
            _sec_cache["ts"] = now
        rows = _sec_cache["rows"]

    q_low = query.lower()
    exact: list[dict[str, Any]] = []
    partial: list[dict[str, Any]] = []
    for row in rows:
        ticker = str(row.get("ticker") or "")
        title = str(row.get("title") or "")
        if ticker.lower() == q_low or title.lower() == q_low:
            exact.append(row)
        elif q_low in title.lower() or ticker.lower().startswith(q_low):
            partial.append(row)

    matches = (exact + partial)[:10]
    first_cik = str(matches[0].get("cik_str", "")).zfill(10) if matches else None

    return _result(
        module,
        category,
        query,
        found=bool(matches),
        url=f"https://www.sec.gov/edgar/browse/?CIK={first_cik}" if first_cik else None,
        data={"match_count": len(matches), "matches": matches},
    )


def check_nhtsa_vin(vin: str) -> dict[str, Any]:
    """51. Decode a 17-character VIN using the NHTSA vPIC API."""
    module, category = "nhtsa_vin", "Vehicles"
    vin_clean = (vin or "").strip().upper()
    if not vin_clean:
        return _result(module, category, vin_clean, error="Empty VIN")

    endpoint = f"https://vpic.nhtsa.dot.gov/api/vehicles/DecodeVinValues/{quote(vin_clean, safe='')}"
    resp, err, meta = _request("GET", endpoint, params={"format": "json"})
    if err or resp is None:
        return _result(module, category, vin_clean, data=meta, error=err)
    if resp.status_code != 200:
        return _result(module, category, vin_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return _result(module, category, vin_clean, error=j_err or "Unexpected response format")

    results = payload.get("Results") or []
    rec = results[0] if isinstance(results, list) and results and isinstance(results[0], dict) else {}
    make = (rec.get("Make") or "").strip()
    model = (rec.get("Model") or "").strip()
    year = (rec.get("ModelYear") or "").strip()
    plant_country = (rec.get("PlantCountry") or "").strip()
    found = bool(make or model)

    return _result(
        module,
        category,
        vin_clean,
        found=found,
        url=f"https://vpic.nhtsa.dot.gov/decoder/Decoder?VIN={quote(vin_clean, safe='')}" if found else None,
        data={
            "VIN": vin_clean,
            "Make": make,
            "Model": model,
            "ModelYear": year,
            "PlantCountry": plant_country,
            "VehicleType": (rec.get("VehicleType") or "").strip(),
            "BodyClass": (rec.get("BodyClass") or "").strip(),
            "Manufacturer": (rec.get("Manufacturer") or "").strip(),
        },
    )


def check_opensky_icao24(icao24: str) -> dict[str, Any]:
    """52. Query OpenSky Network for live ADS-B aircraft state by ICAO24 hex."""
    module, category = "opensky_icao24", "Aviation"
    hex_id = (icao24 or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{6}", hex_id):
        return _result(module, category, hex_id, error="Invalid ICAO24 hex identifier")

    endpoint = "https://opensky-network.org/api/states/all"
    resp, err, meta = _request("GET", endpoint, params={"icao24": hex_id})
    if err or resp is None:
        return _result(module, category, hex_id, data=meta, error=err)
    if resp.status_code != 200:
        return _result(module, category, hex_id, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return _result(module, category, hex_id, error=j_err or "Unexpected response format")

    states = payload.get("states") or []
    if not states or not isinstance(states[0], list):
        return _result(module, category, hex_id, found=False)

    sv = states[0]
    return _result(
        module,
        category,
        hex_id,
        found=True,
        url=f"https://opensky-network.org/aircraft-profile?icao24={hex_id}",
        data={
            "icao24": sv[0] if len(sv) > 0 else hex_id,
            "callsign": (sv[1] or "").strip() if len(sv) > 1 else None,
            "origin_country": sv[2] if len(sv) > 2 else None,
            "longitude": sv[5] if len(sv) > 5 else None,
            "latitude": sv[6] if len(sv) > 6 else None,
            "baro_altitude": sv[7] if len(sv) > 7 else None,
            "on_ground": sv[8] if len(sv) > 8 else None,
            "velocity": sv[9] if len(sv) > 9 else None,
        },
    )


def check_wikidata_entity(query: str) -> dict[str, Any]:
    """53. Search Wikidata entities by name or organization."""
    module, category = "wikidata_entity", "Knowledge Graph"
    q = (query or "").strip()
    if not q:
        return _result(module, category, q, error="Empty query")

    endpoint = "https://www.wikidata.org/w/api.php"
    resp, err, meta = _request(
        "GET",
        endpoint,
        params={"action": "wbsearchentities", "search": q, "language": "en", "format": "json"},
    )
    if err or resp is None:
        return _result(module, category, q, data=meta, error=err)
    if resp.status_code != 200:
        return _result(module, category, q, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return _result(module, category, q, error=j_err or "Unexpected response format")

    entities = [
        {
            "id": e.get("id"),
            "label": e.get("label"),
            "description": e.get("description"),
            "url": f"https://www.wikidata.org/wiki/{e.get('id')}" if e.get("id") else e.get("concepturi"),
        }
        for e in (payload.get("search") or [])[:5] if isinstance(e, dict)
    ]

    return _result(
        module,
        category,
        q,
        found=bool(entities),
        url=entities[0]["url"] if entities else None,
        data={"match_count": len(entities), "entities": entities},
    )


# =============================================================================
# [Academic, Publishing & Open Social Feeds — 7 Modules]
# =============================================================================

def check_openalex_author(name: str) -> dict[str, Any]:
    """54. Search OpenAlex academic authors by name."""
    module, category = "openalex_author", "Academic"
    q = (name or "").strip()
    if not q:
        return _result(module, category, q, error="Empty author name")

    endpoint = "https://api.openalex.org/authors"
    resp, err, meta = _request("GET", endpoint, params={"search": q, "per-page": 5})
    if err or resp is None:
        return _result(module, category, q, data=meta, error=err)
    if resp.status_code != 200:
        return _result(module, category, q, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return _result(module, category, q, error=j_err or "Unexpected response format")

    authors = []
    for a in (payload.get("results") or [])[:5]:
        if not isinstance(a, dict):
            continue
        insts = a.get("last_known_institutions") or []
        last_inst = a.get("last_known_institution") or (insts[0] if insts else {})
        authors.append({
            "id": a.get("id"),
            "display_name": a.get("display_name"),
            "orcid": a.get("orcid"),
            "works_count": a.get("works_count"),
            "cited_by_count": a.get("cited_by_count"),
            "last_known_institution": last_inst.get("display_name") if isinstance(last_inst, dict) else None,
        })

    return _result(
        module,
        category,
        q,
        found=bool(authors),
        url=authors[0]["id"] if authors else None,
        data={"match_count": len(authors), "authors": authors},
    )


def check_orcid_search(name: str) -> dict[str, Any]:
    """55. Search ORCID public researcher registry by name."""
    module, category = "orcid_search", "Academic"
    q = (name or "").strip()
    if not q:
        return _result(module, category, q, error="Empty researcher name")

    endpoint = "https://pub.orcid.org/v3.0/search/"
    resp, err, meta = _request("GET", endpoint, params={"q": q}, headers={"Accept": "application/json"})
    if err or resp is None:
        return _result(module, category, q, data=meta, error=err)
    if resp.status_code != 200:
        return _result(module, category, q, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return _result(module, category, q, error=j_err or "Unexpected response format")

    items = []
    for entry in (payload.get("result") or [])[:5]:
        if not isinstance(entry, dict):
            continue
        oid = entry.get("orcid-identifier") or {}
        if oid.get("path"):
            items.append({"orcid": oid.get("path"), "uri": oid.get("uri")})

    return _result(
        module,
        category,
        q,
        found=bool(items),
        url=items[0]["uri"] if items else None,
        data={"num_found": payload.get("num-found", len(items)), "results": items},
    )


def check_arxiv_author(name: str) -> dict[str, Any]:
    """56. Search arXiv Atom API for preprints by author name."""
    module, category = "arxiv_author", "Academic"
    q = (name or "").strip()
    if not q:
        return _result(module, category, q, error="Empty author name")

    endpoint = "http://export.arxiv.org/api/query"
    resp, err, meta = _request(
        "GET",
        endpoint,
        params={"search_query": f"au:{q}", "max_results": 5},
        headers={"Accept": "application/atom+xml, application/xml, text/xml"},
    )
    if err or resp is None:
        return _result(module, category, q, data=meta, error=err)
    if resp.status_code != 200:
        return _result(module, category, q, data=meta, error=f"HTTP {resp.status_code}")

    try:
        root = ET.fromstring(resp.content)
    except ET.ParseError as exc:
        return _result(module, category, q, error=f"XML parse error: {exc}")

    ns = {"atom": "http://www.w3.org/2005/Atom"}
    papers = []
    for entry in root.findall("atom:entry", ns)[:5]:
        title = re.sub(r"\s+", " ", (entry.findtext("atom:title", "", ns) or "")).strip()
        papers.append({
            "id": (entry.findtext("atom:id", "", ns) or "").strip(),
            "title": title,
            "published": (entry.findtext("atom:published", "", ns) or "").strip(),
            "authors": [
                (a.findtext("atom:name", "", ns) or "").strip()
                for a in entry.findall("atom:author", ns)
            ],
        })

    return _result(
        module,
        category,
        q,
        found=bool(papers),
        url=papers[0]["id"] if papers else None,
        data={"paper_count": len(papers), "papers": papers},
    )


def check_openlibrary_author(name: str) -> dict[str, Any]:
    """57. Search Open Library authors by name."""
    module, category = "openlibrary_author", "Publishing"
    q = (name or "").strip()
    if not q:
        return _result(module, category, q, error="Empty author name")

    endpoint = "https://openlibrary.org/search/authors.json"
    resp, err, meta = _request("GET", endpoint, params={"q": q})
    if err or resp is None:
        return _result(module, category, q, data=meta, error=err)
    if resp.status_code != 200:
        return _result(module, category, q, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return _result(module, category, q, error=j_err or "Unexpected response format")

    authors = []
    for doc in (payload.get("docs") or [])[:5]:
        if not isinstance(doc, dict):
            continue
        key = doc.get("key")
        authors.append({
            "key": key,
            "name": doc.get("name"),
            "top_work": doc.get("top_work"),
            "work_count": doc.get("work_count"),
            "birth_date": doc.get("birth_date"),
            "url": f"https://openlibrary.org/authors/{key}" if key else None,
        })

    return _result(
        module,
        category,
        q,
        found=bool(authors),
        url=authors[0]["url"] if authors else None,
        data={"num_found": payload.get("numFound", len(authors)), "authors": authors},
    )


def check_mastodon_webfinger(handle_or_user: str) -> dict[str, Any]:
    """58. Look up a Mastodon/Fediverse account via mastodon.social lookup API."""
    module, category = "mastodon_webfinger", "Social"
    acct = (handle_or_user or "").strip().lstrip("@")
    if not acct:
        return _result(module, category, acct, error="Empty Mastodon handle")

    endpoint = "https://mastodon.social/api/v1/accounts/lookup"
    resp, err, meta = _request("GET", endpoint, params={"acct": acct})
    if err or resp is None:
        return _result(module, category, acct, data=meta, error=err)
    if resp.status_code == 404:
        return _result(module, category, acct, found=False)
    if resp.status_code != 200:
        return _result(module, category, acct, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return _result(module, category, acct, error=j_err or "Unexpected response format")

    return _result(
        module,
        category,
        acct,
        found=bool(payload.get("id")),
        url=payload.get("url"),
        data={
            "id": payload.get("id"),
            "username": payload.get("username"),
            "acct": payload.get("acct"),
            "display_name": payload.get("display_name"),
            "note": re.sub(r"<[^>]+>", " ", payload.get("note") or "").strip(),
            "avatar": payload.get("avatar"),
            "header": payload.get("header"),
            "followers_count": payload.get("followers_count"),
            "following_count": payload.get("following_count"),
            "statuses_count": payload.get("statuses_count"),
        },
    )


def check_medium_rss(username: str) -> dict[str, Any]:
    """59. Fetch a Medium user's RSS feed and extract feed title and latest 5 articles."""
    module, category = "medium_rss", "Publishing"
    user_clean = (username or "").strip().lstrip("@")
    if not user_clean:
        return _result(module, category, user_clean, error="Empty username")

    endpoint = f"https://medium.com/feed/@{quote(user_clean, safe='')}"
    resp, err, meta = _request("GET", endpoint, headers={"Accept": "application/rss+xml, application/xml, text/xml"})
    if err or resp is None:
        return _result(module, category, user_clean, data=meta, error=err)
    if resp.status_code == 404:
        return _result(module, category, user_clean, found=False)
    if resp.status_code != 200:
        return _result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    try:
        root = ET.fromstring(resp.content)
    except ET.ParseError:
        return _result(module, category, user_clean, found=False)

    channel = root.find("channel")
    if channel is None:
        return _result(module, category, user_clean, found=False)

    feed_title = (channel.findtext("title") or "").strip()
    articles = []
    for item in channel.findall("item")[:5]:
        articles.append({
            "title": (item.findtext("title") or "").strip(),
            "link": (item.findtext("link") or "").strip(),
            "pubDate": (item.findtext("pubDate") or "").strip(),
        })

    found = bool(articles or (feed_title and "stories by" in feed_title.lower() and "404" not in feed_title.lower()))
    return _result(
        module,
        category,
        user_clean,
        found=found,
        url=f"https://medium.com/@{quote(user_clean, safe='')}" if found else None,
        data={"feed_title": feed_title, "article_count": len(articles), "articles": articles},
    )


def check_osm_nominatim(place_query: str) -> dict[str, Any]:
    """60. Geocode a place query via OpenStreetMap Nominatim (respects 1 req/sec)."""
    module, category = "osm_nominatim", "Geolocation"
    q = (place_query or "").strip()
    if not q:
        return _result(module, category, q, error="Empty place query")

    global _nominatim_last_ts
    with _nominatim_lock:
        elapsed = time.monotonic() - _nominatim_last_ts
        if elapsed < 1.0:
            time.sleep(1.0 - elapsed)
        endpoint = "https://nominatim.openstreetmap.org/search"
        resp, err, meta = _request("GET", endpoint, params={"q": q, "format": "json", "limit": 5})
        _nominatim_last_ts = time.monotonic()

    if err or resp is None:
        return _result(module, category, q, data=meta, error=err)
    if resp.status_code != 200:
        return _result(module, category, q, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, list):
        return _result(module, category, q, error=j_err or "Unexpected response format")

    places = [
        {
            "display_name": p.get("display_name"),
            "lat": p.get("lat"),
            "lon": p.get("lon"),
            "type": p.get("type"),
            "class": p.get("class"),
            "osm_type": p.get("osm_type"),
            "osm_id": p.get("osm_id"),
        }
        for p in payload[:5] if isinstance(p, dict)
    ]

    return _result(
        module,
        category,
        q,
        found=bool(places),
        url=f"https://www.openstreetmap.org/search?query={quote(q, safe='')}" if places else None,
        data={"match_count": len(places), "places": places},
    )


# =============================================================================
# Orchestrator
# =============================================================================

_ROUTES: dict[str, tuple[Callable[[str], dict[str, Any]], ...]] = {
    "domain": (
        check_domain_rdap,
        check_dns_a_aaaa,
        check_dns_mx_ns_soa,
        check_dns_txt_spf_dmarc,
        check_crtsh_subdomains,
        check_urlscan_domain,
        check_wayback_cdx,
        check_robots_security_txt,
        check_http_headers_tech,
        check_ssl_cert_socket,
        check_urlhaus_host,
        check_threatfox_ioc,
    ),
    "ip": (
        check_shodan_internetdb,
        check_ip_rdap,
        check_ripestat_network_info,
        check_ip_geolocation,
        check_reverse_ptr,
        check_threatfox_ioc,
        check_urlhaus_host,
        check_feodo_ip_blocklist,
    ),
    "asn": (
        check_ripestat_as_overview,
        check_ripestat_announced_prefixes,
    ),
    "crypto": (
        check_btc_mempool,
        check_btc_recent_txs,
        check_eth_rpc_balance,
        check_ens_resolve,
        check_sol_rpc_balance,
        check_xrp_rpc_account,
        check_ton_address,
    ),
    "company": (
        check_gleif_lei,
        check_opensanctions_entity,
        check_sec_edgar_tickers,
        check_wikidata_entity,
    ),
    "person": (
        check_opensanctions_entity,
        check_wikidata_entity,
        check_openalex_author,
        check_orcid_search,
        check_arxiv_author,
        check_openlibrary_author,
    ),
    "username": (
        check_mastodon_webfinger,
        check_medium_rss,
    ),
    "vin": (
        check_nhtsa_vin,
    ),
    "location": (
        check_osm_nominatim,
    ),
    "icao24": (
        check_opensky_icao24,
    ),
}


def run_batch_21_60(target_type: str, target_value: str) -> list[dict[str, Any]]:
    """Run all Batch 21-60 checks matching target_type via ThreadPoolExecutor(max_workers=6)."""
    t_type = (target_type or "").strip().lower()
    t_val = (target_value or "").strip()
    checks = _ROUTES.get(t_type)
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
                results.append(_result(fn_name, "Error", t_val, error=str(exc)))
    return results
