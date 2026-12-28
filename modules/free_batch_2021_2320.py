"""Modules 2021-2320: Websites, Domains, DNS, Web Security Posture & Tech Fingerprinting
(300 zero-API-key, privacy-respecting, 100% free OSINT modules).

Includes:
- Websites & Domains (2021-2040): RDAP, WHOIS history, DNS A/AAAA/MX/TXT/SPF/DMARC/DKIM/CAA/NS/SOA,
  DNSSEC, NS ownership correlation, domain age/expiry/registrar, status code, HTTPS redirect, HSTS.
- Web Security Posture (2041-2060): TLS cert parser/expiry/SAN/issuer history, HTTP security headers,
  CSP, Permissions-Policy, Referrer-Policy, Cookie flags, CORS, robots.txt, sitemap, security.txt,
  disclosure policy, Server header, Framework/CMS/JS lib fingerprinting, source maps, tech timeline.
- Extended DNS, DoH, Email-Auth, .well-known, HTTP Headers, TLS/CT, Fingerprinting & Domain Posture (2061-2320).

All 300 modules follow MODULE_CONTRACT.md:
  {"module": str, "category": str, "found": bool, "identifier": str,
   "url": str | None, "data": dict, "error": str | None}
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import ipaddress
import re
import socket
import ssl
from typing import Any, Callable
from urllib.parse import quote, quote_plus, urlparse

try:
    from modules.free_batch_01 import (
        make_result,
        resolve_dns_records,
        safe_get,
        safe_head,
        safe_json,
        safe_post,
    )
except ImportError:  # pragma: no cover
    from free_batch_01 import (  # type: ignore
        make_result,
        resolve_dns_records,
        safe_get,
        safe_head,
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
            return [], ["_dork_ddg_bing unavailable"]


SUPPORTED_TARGET_TYPES = frozenset({"domain", "url", "email", "ip", "keyword"})

_DOMAIN_RE = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)

_DEFAULT_TIMEOUT = 7


# =============================================================================
# Target Normalization & Shared Parsers
# =============================================================================


def _clean_target(target_value: str) -> str:
    """Normalize whitespace from raw target input."""
    return re.sub(r"\s+", " ", (target_value or "").strip())


def _is_ip(value: str) -> bool:
    """Return True if value is a valid IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _extract_host_and_url(target_value: str) -> tuple[str, str, bool]:
    """Extract (host, https_url, is_ip) from domain, URL, email, or IP."""
    raw = _clean_target(target_value)
    if not raw:
        return "", "", False

    if "@" in raw and "://" not in raw and " " not in raw:
        domain = raw.split("@", 1)[1].strip().lower().rstrip(".")
        return domain, f"https://{domain}", _is_ip(domain)

    if "://" in raw:
        parsed = urlparse(raw)
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        scheme = parsed.scheme if parsed.scheme in ("http", "https") else "https"
        netloc = parsed.netloc or host
        base_url = f"{scheme}://{netloc}" if netloc else ""
        return host, base_url, _is_ip(host)

    candidate = raw.split("/", 1)[0].split("?", 1)[0].strip().lower().rstrip(".")
    if ":" in candidate and not _is_ip(candidate):
        host = candidate.split(":", 1)[0]
    else:
        host = candidate
    return host, (f"https://{candidate}" if candidate else ""), _is_ip(host)


def _apex_domain(host: str) -> str:
    """Best-effort apex domain extraction without external PSL dependency."""
    if not host or _is_ip(host):
        return host
    parts = host.lower().strip(".").split(".")
    if len(parts) <= 2:
        return ".".join(parts)
    second_level_tlds = {"co", "com", "org", "net", "gov", "edu", "ac", "in", "uk", "au", "jp"}
    if len(parts[-1]) == 2 and parts[-2] in second_level_tlds and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _parse_iso_dt(value: str | None) -> datetime | None:
    """Parse common ISO-8601 / RDAP / HTTP timestamps into UTC datetime."""
    if not value or not isinstance(value, str):
        return None
    cleaned = value.strip().replace("Z", "+00:00")
    for fmt in ("%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%d %H:%M:%S%z", "%Y-%m-%d"):
        try:
            dt = datetime.strptime(cleaned, fmt)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    try:
        dt = datetime.fromisoformat(cleaned)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _fetch_rdap_domain(domain: str) -> tuple[dict[str, Any] | None, str, str | None]:
    """Query rdap.org for a domain and return (json_data, url, error)."""
    apex = _apex_domain(domain)
    url = f"https://rdap.org/domain/{quote(apex, safe='')}"
    resp, err, _meta = safe_get(url, headers={"Accept": "application/rdap+json, application/json"}, timeout=_DEFAULT_TIMEOUT)
    if err or resp is None:
        return None, url, err or "RDAP request failed"
    if resp.status_code == 404:
        return None, url, None
    if resp.status_code >= 400:
        return None, url, f"RDAP HTTP {resp.status_code}"
    data, jerr = safe_json(resp)
    if jerr or not isinstance(data, dict):
        return None, url, jerr or "Invalid RDAP JSON"
    return data, url, None


def _extract_rdap_events(rdap: dict[str, Any]) -> dict[str, str]:
    """Extract eventAction -> eventDate mapping from RDAP payload."""
    events: dict[str, str] = {}
    for ev in rdap.get("events") or []:
        if isinstance(ev, dict) and ev.get("eventAction") and ev.get("eventDate"):
            events[str(ev["eventAction"]).lower()] = str(ev["eventDate"])
    return events


def _extract_rdap_registrar(rdap: dict[str, Any]) -> dict[str, Any]:
    """Extract registrar name, IANA ID, and abuse contact from RDAP entities."""
    info: dict[str, Any] = {}
    for ent in rdap.get("entities") or []:
        if not isinstance(ent, dict):
            continue
        roles = [str(r).lower() for r in (ent.get("roles") or [])]
        if "registrar" in roles:
            vcard = ent.get("vcardArray")
            if isinstance(vcard, list) and len(vcard) > 1 and isinstance(vcard[1], list):
                for item in vcard[1]:
                    if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                        info["registrar_name"] = item[3]
            for pid in ent.get("publicIds") or []:
                if isinstance(pid, dict) and pid.get("type") == "IANA Registrar ID":
                    info["iana_id"] = pid.get("identifier")
            for sub in ent.get("entities") or []:
                if isinstance(sub, dict) and "abuse" in [str(r).lower() for r in (sub.get("roles") or [])]:
                    sv = sub.get("vcardArray")
                    if isinstance(sv, list) and len(sv) > 1 and isinstance(sv[1], list):
                        for item in sv[1]:
                            if isinstance(item, list) and len(item) >= 4 and item[0] in ("email", "tel"):
                                info[f"abuse_{item[0]}"] = item[3]
    return info


def _dns_txt_strings(domain: str) -> tuple[list[str], str | None]:
    """Resolve TXT records as clean unquoted strings."""
    records, err = resolve_dns_records(domain, "TXT")
    out: list[str] = []
    for rec in records:
        if hasattr(rec, "strings"):
            joined = "".join(
                s.decode("utf-8", errors="replace") if isinstance(s, bytes) else str(s)
                for s in rec.strings
            )
            out.append(joined)
        else:
            out.append(str(rec).strip('"'))
    return out, err


def _doh_query(name: str, rdtype: str, endpoint: str = "https://cloudflare-dns.com/dns-query") -> tuple[dict[str, Any] | None, str, str | None]:
    """Query a public DNS-over-HTTPS JSON endpoint."""
    url = f"{endpoint}?name={quote(name, safe='')}&type={quote(rdtype, safe='')}"
    resp, err, _meta = safe_get(url, headers={"Accept": "application/dns-json"}, timeout=_DEFAULT_TIMEOUT)
    if err or resp is None:
        return None, url, err or "DoH request failed"
    if resp.status_code >= 400:
        return None, url, f"DoH HTTP {resp.status_code}"
    data, jerr = safe_json(resp)
    if jerr or not isinstance(data, dict):
        return None, url, jerr or "Invalid DoH JSON"
    return data, url, None


def _get_tls_cert_info(host: str, port: int = 443, tls_version: Any = None) -> tuple[dict[str, Any] | None, str | None]:
    """Connect over TLS using Python stdlib ssl and extract certificate & cipher metadata."""
    if not host:
        return None, "Empty host"
    ctx = ssl.create_default_context()
    if tls_version is not None and hasattr(ctx, "minimum_version") and hasattr(ctx, "maximum_version"):
        ctx.minimum_version = tls_version
        ctx.maximum_version = tls_version
    try:
        with socket.create_connection((host, port), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert() or {}
                cipher = ssock.cipher()
                version = ssock.version()
                alpn = ssock.selected_alpn_protocol()
                der = ssock.getpeercert(binary_form=True)
                subject = {k: v for part in cert.get("subject", ()) for k, v in part}
                issuer = {k: v for part in cert.get("issuer", ()) for k, v in part}
                sans = [val for typ, val in cert.get("subjectAltName", ()) if typ == "DNS"]
                ip_sans = [val for typ, val in cert.get("subjectAltName", ()) if typ == "IP Address"]
                return {
                    "subject": subject,
                    "issuer": issuer,
                    "sans": sans,
                    "ip_sans": ip_sans,
                    "not_before": cert.get("notBefore"),
                    "not_after": cert.get("notAfter"),
                    "serial_number": cert.get("serialNumber"),
                    "version": cert.get("version"),
                    "ocsp": list(cert.get("OCSP") or []),
                    "crl_distribution_points": list(cert.get("crlDistributionPoints") or []),
                    "ca_issuers": list(cert.get("caIssuers") or []),
                    "tls_protocol": version,
                    "cipher": {"name": cipher[0], "protocol": cipher[1], "bits": cipher[2]} if cipher else None,
                    "alpn": alpn,
                    "der_bytes": len(der) if der else 0,
                }, None
    except ssl.SSLError as exc:
        return None, f"TLS error: {exc}"
    except (socket.timeout, TimeoutError):
        return None, "TLS connection timed out"
    except OSError as exc:
        return None, f"Socket error: {exc}"


def _fetch_http_response(url: str, *, allow_redirects: bool = True, method: str = "GET") -> tuple[Any, str | None, dict[str, Any]]:
    """Fetch HTTP response with standard browser-like Accept header."""
    headers = {"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"}
    if method == "HEAD":
        return safe_head(url, headers=headers, timeout=_DEFAULT_TIMEOUT, allow_redirects=allow_redirects)
    return safe_get(url, headers=headers, timeout=_DEFAULT_TIMEOUT, allow_redirects=allow_redirects)


def _header_ci(headers: Any, key: str) -> str | None:
    """Case-insensitive header lookup."""
    if not headers:
        return None
    kl = key.lower()
    for k, v in headers.items():
        if str(k).lower() == kl:
            return str(v)
    return None


def _dig(payload: Any, path: str | tuple[str, ...]) -> Any:
    """Traverse a dotted JSON path safely."""
    if not path:
        return payload
    paths = (path,) if isinstance(path, str) else path
    for p in paths:
        cur = payload
        ok = True
        for part in p.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
                cur = cur[int(part)]
            else:
                ok = False
                break
        if ok and cur is not None:
            return cur
    return None


# =============================================================================
# Core 40 Handlers: Websites & Domains (2021-2040) + Web Security Posture (2041-2060)
# =============================================================================


def _handle_rdap_domain(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    host, _, is_ip = _extract_host_and_url(target_value)
    if not host or is_ip:
        return make_result(spec["module"], spec["category"], target_value, found=False, error="Requires domain target")
    rdap, url, err = _fetch_rdap_domain(host)
    if err or not rdap:
        return make_result(spec["module"], spec["category"], host, found=False, url=url, error=err)
    events = _extract_rdap_events(rdap)
    reg = _extract_rdap_registrar(rdap)
    nameservers = [ns.get("ldhName") for ns in (rdap.get("nameservers") or []) if isinstance(ns, dict) and ns.get("ldhName")]
    return make_result(
        spec["module"],
        spec["category"],
        host,
        found=True,
        url=url,
        data={
            "ldhName": rdap.get("ldhName"),
            "handle": rdap.get("handle"),
            "status": rdap.get("status") or [],
            "events": events,
            "registrar": reg,
            "nameservers": nameservers,
            "dnssec_signed": bool((rdap.get("secureDNS") or {}).get("delegationSigned")),
        },
    )


def _handle_whois_history(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    host, _, is_ip = _extract_host_and_url(target_value)
    if not host or is_ip:
        return make_result(spec["module"], spec["category"], target_value, found=False, error="Requires domain target")
    apex = _apex_domain(host)
    cdx_url = f"https://web.archive.org/cdx/search/cdx?url={quote(apex, safe='')}&output=json&limit=10&filter=statuscode:200&collapse=timestamp:6"
    resp, err, _ = safe_get(cdx_url, timeout=_DEFAULT_TIMEOUT)
    snapshots: list[dict[str, str]] = []
    if resp is not None and resp.status_code == 200:
        rows, jerr = safe_json(resp)
        if not jerr and isinstance(rows, list) and len(rows) > 1:
            hdr = rows[0]
            for row in rows[1:]:
                if isinstance(row, list) and len(row) == len(hdr):
                    rec = dict(zip(hdr, row))
                    snapshots.append({"timestamp": rec.get("timestamp", ""), "original": rec.get("original", "")})
    rdap, rdap_url, _ = _fetch_rdap_domain(apex)
    events = _extract_rdap_events(rdap) if rdap else {}
    found = bool(snapshots or events)
    return make_result(
        spec["module"],
        spec["category"],
        apex,
        found=found,
        url=rdap_url if events else cdx_url,
        data={"rdap_events": events, "wayback_snapshots": snapshots[:10], "snapshot_count": len(snapshots)},
        error=err if not found else None,
    )


def _handle_dns_record(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    host, _, is_ip = _extract_host_and_url(target_value)
    rdtype = spec["rdtype"]
    if not host:
        return make_result(spec["module"], spec["category"], target_value, found=False, error="Empty target")
    if rdtype == "PTR":
        if not is_ip:
            return make_result(spec["module"], spec["category"], host, found=False, error="PTR lookup requires IP address")
        try:
            rev_name = ipaddress.ip_address(host).reverse_pointer
        except ValueError:
            return make_result(spec["module"], spec["category"], host, found=False, error="Invalid IP")
        recs, err = resolve_dns_records(rev_name, "PTR")
        vals = [str(r).rstrip(".") for r in recs]
        return make_result(spec["module"], spec["category"], host, found=bool(vals), data={"ptr_name": rev_name, "records": vals}, error=err if not vals else None)

    if is_ip:
        return make_result(spec["module"], spec["category"], host, found=False, error=f"DNS {rdtype} requires domain target")

    prefix = spec.get("prefix", "")
    query_name = f"{prefix}.{host}".lstrip(".") if prefix else host
    if spec.get("use_apex"):
        query_name = f"{prefix}.{_apex_domain(host)}".lstrip(".") if prefix else _apex_domain(host)

    if rdtype == "TXT":
        vals, err = _dns_txt_strings(query_name)
    else:
        recs, err = resolve_dns_records(query_name, rdtype)
        vals = [str(r).rstrip(".") for r in recs]

    if not vals and err is None:
        doh, _, _ = _doh_query(query_name, rdtype)
        if doh and isinstance(doh.get("Answer"), list):
            vals = [str(a.get("data", "")).strip('"').rstrip(".") for a in doh["Answer"] if a.get("data")]

    return make_result(
        spec["module"],
        spec["category"],
        query_name,
        found=bool(vals),
        url=f"https://dns.google/resolve?name={quote(query_name)}&type={rdtype}",
        data={"rdtype": rdtype, "records": vals, "count": len(vals)},
        error=err if not vals else None,
    )


def _handle_spf_policy(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    host, _, is_ip = _extract_host_and_url(target_value)
    if not host or is_ip:
        return make_result(spec["module"], spec["category"], target_value, found=False, error="Requires domain target")
    apex = _apex_domain(host)
    txts, err = _dns_txt_strings(apex)
    spf_records = [t for t in txts if t.lower().startswith("v=spf1")]
    if not spf_records:
        return make_result(spec["module"], spec["category"], apex, found=False, data={"spf_records": []}, error=err)
    primary = spf_records[0]
    tokens = primary.split()
    includes = [t.split(":", 1)[1] for t in tokens if t.lower().startswith("include:")]
    all_mech = next((t for t in tokens if t.endswith("all") and len(t) <= 4), None)
    return make_result(
        spec["module"],
        spec["category"],
        apex,
        found=True,
        url=f"https://dns.google/resolve?name={quote(apex)}&type=TXT",
        data={
            "spf_records": spf_records,
            "includes": includes,
            "all_mechanism": all_mech,
            "strict_fail": all_mech == "-all",
            "soft_fail": all_mech == "~all",
        },
    )


def _handle_dmarc_policy(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    host, _, is_ip = _extract_host_and_url(target_value)
    if not host or is_ip:
        return make_result(spec["module"], spec["category"], target_value, found=False, error="Requires domain target")
    apex = _apex_domain(host)
    qname = f"_dmarc.{apex}"
    txts, err = _dns_txt_strings(qname)
    dmarc = [t for t in txts if "v=dmarc1" in t.lower()]
    if not dmarc:
        return make_result(spec["module"], spec["category"], qname, found=False, error=err)
    parsed: dict[str, str] = {}
    for part in dmarc[0].split(";"):
        if "=" in part:
            k, v = part.strip().split("=", 1)
            parsed[k.strip().lower()] = v.strip()
    return make_result(
        spec["module"],
        spec["category"],
        qname,
        found=True,
        url=f"https://dns.google/resolve?name={quote(qname)}&type=TXT",
        data={"raw": dmarc[0], "tags": parsed, "policy": parsed.get("p"), "subdomain_policy": parsed.get("sp")},
    )


def _handle_dkim_discovery(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    host, _, is_ip = _extract_host_and_url(target_value)
    if not host or is_ip:
        return make_result(spec["module"], spec["category"], target_value, found=False, error="Requires domain target")
    apex = _apex_domain(host)
    selectors = ("google", "selector1", "selector2", "default", "dkim", "k1", "s1", "s2", "mail", "mandrill", "sendgrid")
    discovered: list[dict[str, str]] = []
    for sel in selectors:
        qname = f"{sel}._domainkey.{apex}"
        txts, _ = _dns_txt_strings(qname)
        if txts:
            discovered.append({"selector": sel, "fqdn": qname, "record": txts[0][:220]})
        else:
            cnames, _ = resolve_dns_records(qname, "CNAME")
            if cnames:
                discovered.append({"selector": sel, "fqdn": qname, "cname": str(cnames[0]).rstrip(".")})
    return make_result(
        spec["module"],
        spec["category"],
        apex,
        found=bool(discovered),
        data={"selectors_checked": list(selectors), "discovered": discovered, "count": len(discovered)},
    )


def _handle_dnssec_check(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    host, _, is_ip = _extract_host_and_url(target_value)
    if not host or is_ip:
        return make_result(spec["module"], spec["category"], target_value, found=False, error="Requires domain target")
    apex = _apex_domain(host)
    doh, url, err = _doh_query(apex, "DS")
    if err or not doh:
        return make_result(spec["module"], spec["category"], apex, found=False, url=url, error=err)
    ad_flag = bool(doh.get("AD"))
    ds_answers = doh.get("Answer") or []
    dnskey_recs, _ = resolve_dns_records(apex, "DNSKEY")
    has_dnssec = bool(ds_answers or dnskey_recs or ad_flag)
    return make_result(
        spec["module"],
        spec["category"],
        apex,
        found=has_dnssec,
        url=url,
        data={"ad_flag": ad_flag, "ds_count": len(ds_answers), "dnskey_count": len(dnskey_recs)},
    )


def _handle_ns_ownership(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    host, _, is_ip = _extract_host_and_url(target_value)
    if not host or is_ip:
        return make_result(spec["module"], spec["category"], target_value, found=False, error="Requires domain target")
    apex = _apex_domain(host)
    ns_recs, err = resolve_dns_records(apex, "NS")
    ns_hosts = sorted({str(r).rstrip(".").lower() for r in ns_recs})
    if not ns_hosts:
        return make_result(spec["module"], spec["category"], apex, found=False, error=err)
    providers = []
    for ns in ns_hosts:
        if "cloudflare" in ns:
            providers.append("Cloudflare")
        elif "awsdns" in ns:
            providers.append("AWS Route 53")
        elif "azure-dns" in ns:
            providers.append("Azure DNS")
        elif "googledomains" in ns or "google" in ns:
            providers.append("Google Cloud DNS")
        elif "domaincontrol" in ns:
            providers.append("GoDaddy")
        elif "registrar-servers" in ns:
            providers.append("Namecheap")
        elif "nsone" in ns:
            providers.append("NS1")
        elif "akam" in ns:
            providers.append("Akamai")
        elif apex in ns:
            providers.append("Self-hosted / Vanity NS")
        else:
            providers.append(_apex_domain(ns))
    return make_result(
        spec["module"],
        spec["category"],
        apex,
        found=True,
        data={"nameservers": ns_hosts, "inferred_providers": sorted(set(providers))},
    )


def _handle_domain_age_or_expiry(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    host, _, is_ip = _extract_host_and_url(target_value)
    if not host or is_ip:
        return make_result(spec["module"], spec["category"], target_value, found=False, error="Requires domain target")
    rdap, url, err = _fetch_rdap_domain(host)
    if err or not rdap:
        return make_result(spec["module"], spec["category"], host, found=False, url=url, error=err)
    events = _extract_rdap_events(rdap)
    now = datetime.now(timezone.utc)
    mode = spec["mode"]
    if mode == "age":
        reg_str = events.get("registration")
        dt = _parse_iso_dt(reg_str)
        if not dt:
            return make_result(spec["module"], spec["category"], host, found=False, url=url, data={"events": events})
        age_days = max(0, (now - dt).days)
        return make_result(
            spec["module"],
            spec["category"],
            host,
            found=True,
            url=url,
            data={"registered_at": reg_str, "age_days": age_days, "age_years": round(age_days / 365.25, 2)},
        )
    exp_str = events.get("expiration")
    dt = _parse_iso_dt(exp_str)
    if not dt:
        return make_result(spec["module"], spec["category"], host, found=False, url=url, data={"events": events})
    days_left = (dt - now).days
    return make_result(
        spec["module"],
        spec["category"],
        host,
        found=True,
        url=url,
        data={"expires_at": exp_str, "days_remaining": days_left, "expired": days_left < 0},
    )


def _handle_domain_registrar(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    host, _, is_ip = _extract_host_and_url(target_value)
    if not host or is_ip:
        return make_result(spec["module"], spec["category"], target_value, found=False, error="Requires domain target")
    rdap, url, err = _fetch_rdap_domain(host)
    if err or not rdap:
        return make_result(spec["module"], spec["category"], host, found=False, url=url, error=err)
    reg = _extract_rdap_registrar(rdap)
    return make_result(spec["module"], spec["category"], host, found=bool(reg), url=url, data=reg)


def _handle_http_status_redirect_hsts(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    host, base_url, _ = _extract_host_and_url(target_value)
    if not host:
        return make_result(spec["module"], spec["category"], target_value, found=False, error="Empty target")
    mode = spec["mode"]
    if mode == "https_redirect":
        http_url = f"http://{host}"
        resp, err, _ = _fetch_http_response(http_url, allow_redirects=True)
        if err or resp is None:
            return make_result(spec["module"], spec["category"], host, found=False, url=http_url, error=err)
        final_url = str(resp.url)
        redirects_to_https = final_url.lower().startswith("https://")
        return make_result(
            spec["module"],
            spec["category"],
            host,
            found=True,
            url=final_url,
            data={
                "initial_url": http_url,
                "final_url": final_url,
                "status_code": resp.status_code,
                "redirect_chain_len": len(resp.history),
                "redirects_to_https": redirects_to_https,
            },
        )
    resp, err, _ = _fetch_http_response(base_url, allow_redirects=True)
    if err or resp is None:
        return make_result(spec["module"], spec["category"], host, found=False, url=base_url, error=err)
    if mode == "status_code":
        return make_result(
            spec["module"],
            spec["category"],
            host,
            found=True,
            url=str(resp.url),
            data={"status_code": resp.status_code, "final_url": str(resp.url), "redirects": len(resp.history)},
        )
    hsts = _header_ci(resp.headers, "Strict-Transport-Security")
    if not hsts:
        return make_result(spec["module"], spec["category"], host, found=False, url=str(resp.url), data={"hsts_present": False})
    max_age_m = re.search(r"max-age=(\d+)", hsts, re.I)
    return make_result(
        spec["module"],
        spec["category"],
        host,
        found=True,
        url=str(resp.url),
        data={
            "hsts_present": True,
            "raw": hsts,
            "max_age": int(max_age_m.group(1)) if max_age_m else None,
            "include_subdomains": "includesubdomains" in hsts.lower(),
            "preload": "preload" in hsts.lower(),
        },
    )


def _handle_tls_posture(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    host, _, _ = _extract_host_and_url(target_value)
    if not host:
        return make_result(spec["module"], spec["category"], target_value, found=False, error="Empty host")
    mode = spec["mode"]
    if mode == "issuer_history":
        apex = _apex_domain(host)
        url = f"https://crt.sh/?q={quote(apex, safe='')}&output=json"
        resp, err, _ = safe_get(url, timeout=9)
        if err or resp is None or resp.status_code >= 400:
            return make_result(spec["module"], spec["category"], apex, found=False, url=url, error=err or f"HTTP {getattr(resp, 'status_code', '?')}")
        rows, jerr = safe_json(resp)
        if jerr or not isinstance(rows, list) or not rows:
            return make_result(spec["module"], spec["category"], apex, found=False, url=url, error=jerr)
        issuers = sorted({str(r.get("issuer_name", "")) for r in rows if isinstance(r, dict) and r.get("issuer_name")})
        return make_result(
            spec["module"],
            spec["category"],
            apex,
            found=bool(issuers),
            url=url,
            data={"cert_records": len(rows), "unique_issuers": issuers[:15]},
        )

    info, err = _get_tls_cert_info(host)
    if err or not info:
        return make_result(spec["module"], spec["category"], host, found=False, url=f"https://{host}", error=err)
    if mode == "expiry":
        not_after = info.get("not_after")
        days_left = None
        if not_after:
            try:
                dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days_left = (dt - datetime.now(timezone.utc)).days
            except ValueError:
                pass
        return make_result(
            spec["module"],
            spec["category"],
            host,
            found=bool(not_after),
            url=f"https://{host}",
            data={"not_before": info.get("not_before"), "not_after": not_after, "days_remaining": days_left},
        )
    if mode == "san":
        sans = info.get("sans") or []
        return make_result(
            spec["module"],
            spec["category"],
            host,
            found=bool(sans),
            url=f"https://{host}",
            data={"san_count": len(sans), "sans": sans[:50], "ip_sans": info.get("ip_sans") or []},
        )
    return make_result(spec["module"], spec["category"], host, found=True, url=f"https://{host}", data=info)


def _handle_security_headers(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    host, base_url, _ = _extract_host_and_url(target_value)
    if not host:
        return make_result(spec["module"], spec["category"], target_value, found=False, error="Empty target")
    resp, err, _ = _fetch_http_response(base_url, allow_redirects=True)
    if err or resp is None:
        return make_result(spec["module"], spec["category"], host, found=False, url=base_url, error=err)
    mode = spec["mode"]
    if mode == "all_security":
        keys = (
            "Strict-Transport-Security",
            "Content-Security-Policy",
            "X-Frame-Options",
            "X-Content-Type-Options",
            "Referrer-Policy",
            "Permissions-Policy",
            "Cross-Origin-Opener-Policy",
            "Cross-Origin-Resource-Policy",
        )
        present = {k: _header_ci(resp.headers, k) for k in keys if _header_ci(resp.headers, k)}
        missing = [k for k in keys if k not in present]
        return make_result(
            spec["module"],
            spec["category"],
            host,
            found=bool(present),
            url=str(resp.url),
            data={"present": present, "missing": missing, "score": f"{len(present)}/{len(keys)}"},
        )
    if mode == "cookies":
        set_cookies = resp.headers.get("Set-Cookie")
        if not set_cookies:
            return make_result(spec["module"], spec["category"], host, found=False, url=str(resp.url), data={"cookies_observed": 0})
        lc = set_cookies.lower()
        return make_result(
            spec["module"],
            spec["category"],
            host,
            found=True,
            url=str(resp.url),
            data={
                "has_secure": "secure" in lc,
                "has_httponly": "httponly" in lc,
                "has_samesite": "samesite" in lc,
                "sample": set_cookies[:300],
            },
        )
    if mode == "cors":
        acao = _header_ci(resp.headers, "Access-Control-Allow-Origin")
        acac = _header_ci(resp.headers, "Access-Control-Allow-Credentials")
        acam = _header_ci(resp.headers, "Access-Control-Allow-Methods")
        found = any((acao, acac, acam))
        return make_result(
            spec["module"],
            spec["category"],
            host,
            found=found,
            url=str(resp.url),
            data={"allow_origin": acao, "allow_credentials": acac, "allow_methods": acam, "wildcard": acao == "*"},
        )
    hdr_name = spec["header"]
    val = _header_ci(resp.headers, hdr_name)
    return make_result(
        spec["module"],
        spec["category"],
        host,
        found=bool(val),
        url=str(resp.url),
        data={"header": hdr_name, "value": val},
    )


def _handle_well_known_or_text_file(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    host, base_url, _ = _extract_host_and_url(target_value)
    if not host:
        return make_result(spec["module"], spec["category"], target_value, found=False, error="Empty target")
    paths = spec.get("paths") or (spec["path"],)
    for path in paths:
        url = f"{base_url.rstrip('/')}{path}"
        resp, err, _ = safe_get(url, timeout=_DEFAULT_TIMEOUT, allow_redirects=True)
        if err or resp is None:
            continue
        if resp.status_code == 200 and resp.text and len(resp.text.strip()) > 0:
            body = resp.text.strip()
            ctype = (resp.headers.get("Content-Type") or "").lower()
            if spec.get("expect_non_html") and "<html" in body[:300].lower() and "html" in ctype:
                continue
            parsed_summary: dict[str, Any] = {"status_code": resp.status_code, "bytes": len(body), "preview": body[:400]}
            if "robots" in path:
                disallows = re.findall(r"(?im)^Disallow:\s*(.+)$", body)
                sitemaps = re.findall(r"(?im)^Sitemap:\s*(.+)$", body)
                parsed_summary.update({"disallow_count": len(disallows), "disallows": disallows[:20], "sitemaps": sitemaps[:10]})
            elif "sitemap" in path:
                locs = re.findall(r"<loc>([^<]+)</loc>", body, re.I)
                parsed_summary.update({"url_count": len(locs), "sample_urls": locs[:15]})
            elif "security.txt" in path:
                contacts = re.findall(r"(?im)^Contact:\s*(.+)$", body)
                expires = re.findall(r"(?im)^Expires:\s*(.+)$", body)
                parsed_summary.update({"contacts": contacts[:10], "expires": expires[:2]})
            return make_result(spec["module"], spec["category"], host, found=True, url=str(resp.url), data=parsed_summary)
    return make_result(spec["module"], spec["category"], host, found=False, url=f"{base_url.rstrip('/')}{paths[0]}")


def _handle_tech_fingerprint(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    host, base_url, _ = _extract_host_and_url(target_value)
    if not host:
        return make_result(spec["module"], spec["category"], target_value, found=False, error="Empty target")
    resp, err, _ = _fetch_http_response(base_url, allow_redirects=True)
    if err or resp is None:
        return make_result(spec["module"], spec["category"], host, found=False, url=base_url, error=err)
    html = resp.text or ""
    low_html = html.lower()
    headers_str = "\n".join(f"{k.lower()}: {v}" for k, v in resp.headers.items())
    mode = spec["mode"]

    if mode == "server":
        srv = _header_ci(resp.headers, "Server")
        xpb = _header_ci(resp.headers, "X-Powered-By")
        found = bool(srv or xpb)
        return make_result(spec["module"], spec["category"], host, found=found, url=str(resp.url), data={"server": srv, "x_powered_by": xpb})

    if mode == "sourcemap":
        maps = re.findall(r"sourceMappingURL=([^\s'\"<>]+)", html, re.I)
        js_urls = re.findall(r'<script[^>]+src=["\']([^"\']+\.js[^"\']*)["\']', html, re.I)[:4]
        return make_result(
            spec["module"],
            spec["category"],
            host,
            found=bool(maps),
            url=str(resp.url),
            data={"inline_sourcemaps": maps[:10], "script_samples": js_urls},
        )

    if mode == "timeline":
        apex = _apex_domain(host)
        cdx_url = f"https://web.archive.org/cdx/search/cdx?url={quote(apex, safe='')}&output=json&limit=8&filter=statuscode:200&collapse=timestamp:4"
        wresp, werr, _ = safe_get(cdx_url, timeout=_DEFAULT_TIMEOUT)
        years: list[str] = []
        if wresp is not None and wresp.status_code == 200:
            rows, jerr = safe_json(wresp)
            if not jerr and isinstance(rows, list) and len(rows) > 1:
                years = [str(r[1])[:4] for r in rows[1:] if isinstance(r, list) and len(r) > 1]
        gen = re.findall(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']', html, re.I)
        return make_result(
            spec["module"],
            spec["category"],
            apex,
            found=bool(years or gen),
            url=cdx_url,
            data={"archived_years": sorted(set(years)), "meta_generator": gen[:5]},
            error=werr if not (years or gen) else None,
        )

    signatures: dict[str, tuple[str, ...]] = spec["signatures"]
    matched: list[str] = []
    for label, needles in signatures.items():
        if any(n.lower() in low_html or n.lower() in headers_str.lower() for n in needles):
            matched.append(label)
    return make_result(
        spec["module"],
        spec["category"],
        host,
        found=bool(matched),
        url=str(resp.url),
        data={"detected": matched, "count": len(matched)},
    )


def _handle_disclosure_policy(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    host, base_url, _ = _extract_host_and_url(target_value)
    if not host:
        return make_result(spec["module"], spec["category"], target_value, found=False, error="Empty target")
    for p in ("/.well-known/security.txt", "/security.txt", "/security", "/vulnerability-disclosure-policy", "/bug-bounty"):
        url = f"{base_url.rstrip('/')}{p}"
        resp, err, _ = safe_get(url, timeout=5, allow_redirects=True)
        if not err and resp is not None and resp.status_code == 200 and len(resp.text.strip()) > 20:
            if "security" in resp.text.lower() or "vulnerability" in resp.text.lower() or "contact:" in resp.text.lower():
                return make_result(spec["module"], spec["category"], host, found=True, url=str(resp.url), data={"path": p, "bytes": len(resp.text)})
    return make_result(spec["module"], spec["category"], host, found=False, url=base_url)


def _handle_doh_resolver(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    host, _, is_ip = _extract_host_and_url(target_value)
    if not host or is_ip:
        return make_result(spec["module"], spec["category"], target_value, found=False, error="Requires domain target")
    rdtype = spec.get("rdtype", "A")
    doh, url, err = _doh_query(host, rdtype, endpoint=spec["endpoint"])
    if err or not doh:
        return make_result(spec["module"], spec["category"], host, found=False, url=url, error=err)
    answers = [a.get("data") for a in (doh.get("Answer") or []) if isinstance(a, dict) and a.get("data")]
    return make_result(
        spec["module"],
        spec["category"],
        host,
        found=bool(answers),
        url=url,
        data={"resolver": spec["resolver_name"], "rdtype": rdtype, "answers": answers, "status": doh.get("Status")},
    )


def _handle_txt_verification(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    host, _, is_ip = _extract_host_and_url(target_value)
    if not host or is_ip:
        return make_result(spec["module"], spec["category"], target_value, found=False, error="Requires domain target")
    apex = _apex_domain(host)
    txts, err = _dns_txt_strings(apex)
    needle = spec["needle"].lower()
    matches = [t for t in txts if needle in t.lower()]
    return make_result(
        spec["module"],
        spec["category"],
        apex,
        found=bool(matches),
        url=f"https://dns.google/resolve?name={quote(apex)}&type=TXT",
        data={"needle": spec["needle"], "matches": matches},
        error=err if not matches else None,
    )


def _handle_header_probe(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    host, base_url, _ = _extract_host_and_url(target_value)
    if not host:
        return make_result(spec["module"], spec["category"], target_value, found=False, error="Empty target")
    resp, err, _ = _fetch_http_response(base_url, allow_redirects=True)
    if err or resp is None:
        return make_result(spec["module"], spec["category"], host, found=False, url=base_url, error=err)
    hdrs = spec["headers"]
    found_hdrs = {h: _header_ci(resp.headers, h) for h in hdrs if _header_ci(resp.headers, h) is not None}
    return make_result(
        spec["module"],
        spec["category"],
        host,
        found=bool(found_hdrs),
        url=str(resp.url),
        data={"headers": found_hdrs},
    )


def _handle_tls_probe(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    host, _, _ = _extract_host_and_url(target_value)
    if not host:
        return make_result(spec["module"], spec["category"], target_value, found=False, error="Empty host")
    tls_ver = spec.get("tls_version")
    port = spec.get("port", 443)
    info, err = _get_tls_cert_info(host, port=port, tls_version=tls_ver)
    if err or not info:
        return make_result(spec["module"], spec["category"], host, found=False, url=f"https://{host}:{port}", error=err)
    field = spec.get("field")
    val = info.get(field) if field else info
    return make_result(
        spec["module"],
        spec["category"],
        host,
        found=bool(val),
        url=f"https://{host}:{port}",
        data={field: val} if field else info,
    )


def _handle_html_signature(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    host, base_url, _ = _extract_host_and_url(target_value)
    if not host:
        return make_result(spec["module"], spec["category"], target_value, found=False, error="Empty target")
    resp, err, _ = _fetch_http_response(base_url, allow_redirects=True)
    if err or resp is None:
        return make_result(spec["module"], spec["category"], host, found=False, url=base_url, error=err)
    haystack = ((resp.text or "") + "\n" + "\n".join(f"{k}: {v}" for k, v in resp.headers.items())).lower()
    patterns: tuple[str, ...] = spec["patterns"]
    hits = [p for p in patterns if p.lower() in haystack]
    return make_result(
        spec["module"],
        spec["category"],
        host,
        found=bool(hits),
        url=str(resp.url),
        data={"matched_signatures": hits},
    )


def _handle_json_api(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    host, _, is_ip = _extract_host_and_url(target_value)
    q = host or _clean_target(target_value)
    if not q:
        return make_result(spec["module"], spec["category"], target_value, found=False, error="Empty target")
    if spec.get("domain_only") and is_ip:
        return make_result(spec["module"], spec["category"], q, found=False, error="Requires domain target")
    q_enc = quote(q, safe="")
    q_plus = quote_plus(q)
    url = spec["url"].format(q=q_enc, q_plus=q_plus, q_raw=q, apex=_apex_domain(q))
    method = spec.get("method", "GET").upper()
    if method == "POST":
        form_data = {k: v.format(q=q, apex=_apex_domain(q)) for k, v in (spec.get("form_data") or {}).items()}
        resp, err, meta = safe_post(url, form_data=form_data, timeout=_DEFAULT_TIMEOUT)
    else:
        resp, err, meta = safe_get(url, timeout=_DEFAULT_TIMEOUT)
    if err or resp is None:
        return make_result(spec["module"], spec["category"], q, found=False, url=url, data=meta, error=err)
    if resp.status_code >= 400:
        return make_result(spec["module"], spec["category"], q, found=False, url=url, data=meta, error=f"HTTP {resp.status_code}")
    payload, jerr = safe_json(resp)
    if jerr or payload is None:
        return make_result(spec["module"], spec["category"], q, found=False, url=url, error=jerr)
    path = spec.get("result_path", "")
    extracted = _dig(payload, path) if path else payload
    found = bool(extracted) if not isinstance(extracted, (list, dict)) else len(extracted) > 0
    if isinstance(payload, dict) and str(payload.get("query_status", "")).lower() in ("no_results", "invalid_host"):
        found = False
    summary = extracted[:5] if isinstance(extracted, list) else extracted
    return make_result(spec["module"], spec["category"], q, found=found, url=url, data={"result": summary})


def _handle_dork(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    host, _, _ = _extract_host_and_url(target_value)
    q = host or _clean_target(target_value)
    if not q:
        return make_result(spec["module"], spec["category"], target_value, found=False, error="Empty target")
    query = spec["query"].format(q=q, apex=_apex_domain(q))
    hits, errs = _dork_ddg_bing(query, limit=6)
    return make_result(
        spec["module"],
        spec["category"],
        q,
        found=bool(hits),
        url=spec.get("portal_url"),
        data={"query": query, "hits": hits[:6], "count": len(hits)},
        error="; ".join(errs) if not hits and errs else None,
    )


_DISPATCHERS: dict[str, Callable[[dict[str, Any], str], dict[str, Any]]] = {
    "rdap_domain": _handle_rdap_domain,
    "whois_history": _handle_whois_history,
    "dns_record": _handle_dns_record,
    "spf_policy": _handle_spf_policy,
    "dmarc_policy": _handle_dmarc_policy,
    "dkim_discovery": _handle_dkim_discovery,
    "dnssec_check": _handle_dnssec_check,
    "ns_ownership": _handle_ns_ownership,
    "domain_age_expiry": _handle_domain_age_or_expiry,
    "domain_registrar": _handle_domain_registrar,
    "http_posture": _handle_http_status_redirect_hsts,
    "tls_posture": _handle_tls_posture,
    "security_headers": _handle_security_headers,
    "well_known": _handle_well_known_or_text_file,
    "tech_fingerprint": _handle_tech_fingerprint,
    "disclosure_policy": _handle_disclosure_policy,
    "doh_resolver": _handle_doh_resolver,
    "txt_verification": _handle_txt_verification,
    "header_probe": _handle_header_probe,
    "tls_probe": _handle_tls_probe,
    "html_signature": _handle_html_signature,
    "json_api": _handle_json_api,
    "dork": _handle_dork,
}


def _dispatch_spec(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    """Execute a declarative module specification safely."""
    try:
        handler = _DISPATCHERS[spec["kind"]]
        return handler(spec, target_value)
    except Exception as exc:  # pragma: no cover
        return make_result(spec["module"], spec["category"], _clean_target(target_value), found=False, error=f"Unhandled error: {exc}")


# =============================================================================
# Spec Builders
# =============================================================================


def _spec(
    mod_id: int,
    name: str,
    category: str,
    label: str,
    kind: str,
    target_types: tuple[str, ...] = ("domain", "url", "email"),
    **kwargs: Any,
) -> dict[str, Any]:
    return {
        "id": mod_id,
        "name": name,
        "module": name.removeprefix("check_"),
        "category": category,
        "label": label,
        "kind": kind,
        "target_types": target_types,
        **kwargs,
    }


def _dns_spec(
    mod_id: int,
    name: str,
    label: str,
    rdtype: str,
    prefix: str = "",
    use_apex: bool = False,
    target_types: tuple[str, ...] = ("domain", "url", "email"),
) -> dict[str, Any]:
    return _spec(mod_id, name, "DNS", label, "dns_record", target_types=target_types, rdtype=rdtype, prefix=prefix, use_apex=use_apex)


def _doh_spec(mod_id: int, name: str, resolver_name: str, endpoint: str, rdtype: str = "A") -> dict[str, Any]:
    return _spec(mod_id, name, "DNS-over-HTTPS", f"{resolver_name} DoH ({rdtype})", "doh_resolver", resolver_name=resolver_name, endpoint=endpoint, rdtype=rdtype)


def _txt_ver_spec(mod_id: int, name: str, label: str, needle: str) -> dict[str, Any]:
    return _spec(mod_id, name, "DNS-Verification", label, "txt_verification", needle=needle)


def _wk_spec(mod_id: int, name: str, label: str, path: str, expect_non_html: bool = True) -> dict[str, Any]:
    return _spec(mod_id, name, "Well-Known", label, "well_known", path=path, expect_non_html=expect_non_html)


def _hdr_spec(mod_id: int, name: str, label: str, *headers: str) -> dict[str, Any]:
    return _spec(mod_id, name, "HTTP-Headers", label, "header_probe", target_types=("domain", "url", "ip"), headers=headers)


def _tls_spec(mod_id: int, name: str, label: str, field: str | None = None, tls_version: Any = None, port: int = 443) -> dict[str, Any]:
    return _spec(mod_id, name, "TLS-Security", label, "tls_probe", target_types=("domain", "url", "ip"), field=field, tls_version=tls_version, port=port)


def _sig_spec(mod_id: int, name: str, category: str, label: str, *patterns: str) -> dict[str, Any]:
    return _spec(mod_id, name, category, label, "html_signature", target_types=("domain", "url"), patterns=patterns)


def _dork_spec(mod_id: int, name: str, category: str, label: str, query: str, portal_url: str) -> dict[str, Any]:
    return _spec(mod_id, name, category, label, "dork", target_types=("domain", "url", "keyword", "ip"), query=query, portal_url=portal_url)


# =============================================================================
# 300 Declarative OSINT Module Specifications (2021-2320)
# =============================================================================

MODULE_SPECS: tuple[dict[str, Any], ...] = (
    # --- Websites & Domains (2021-2040) ---
    _spec(2021, "check_rdap_domain_lookup_2021", "Domain-RDAP", "RDAP Domain Lookup", "rdap_domain"),
    _spec(2022, "check_whois_history_importer_2022", "Domain-History", "WHOIS History Importer", "whois_history"),
    _dns_spec(2023, "check_dns_a_record_2023", "DNS A-Record", "A"),
    _dns_spec(2024, "check_dns_aaaa_record_2024", "DNS AAAA-Record", "AAAA"),
    _dns_spec(2025, "check_mx_record_analyzer_2025", "MX-Record Analyzer", "MX", use_apex=True),
    _dns_spec(2026, "check_txt_record_analyzer_2026", "TXT-Record Analyzer", "TXT"),
    _spec(2027, "check_spf_policy_parser_2027", "Email-Auth", "SPF Policy Parser", "spf_policy"),
    _spec(2028, "check_dmarc_policy_parser_2028", "Email-Auth", "DMARC Policy Parser", "dmarc_policy"),
    _spec(2029, "check_dkim_selector_discovery_2029", "Email-Auth", "DKIM Selector Discovery", "dkim_discovery"),
    _dns_spec(2030, "check_caa_record_analyzer_2030", "CAA-Record Analyzer", "CAA", use_apex=True),
    _dns_spec(2031, "check_ns_record_analyzer_2031", "NS-Record Analyzer", "NS", use_apex=True),
    _dns_spec(2032, "check_soa_record_analyzer_2032", "SOA-Record Analyzer", "SOA", use_apex=True),
    _spec(2033, "check_dnssec_validation_checker_2033", "DNS-Security", "DNSSEC Validation Checker", "dnssec_check"),
    _spec(2034, "check_nameserver_ownership_correlation_2034", "DNS-Infra", "Nameserver Ownership Correlation", "ns_ownership"),
    _spec(2035, "check_domain_age_estimator_2035", "Domain-RDAP", "Domain Age Estimator", "domain_age_expiry", mode="age"),
    _spec(2036, "check_domain_expiration_monitor_2036", "Domain-RDAP", "Domain Expiration Monitor", "domain_age_expiry", mode="expiry"),
    _spec(2037, "check_domain_registrar_classifier_2037", "Domain-RDAP", "Domain Registrar Classifier", "domain_registrar"),
    _spec(2038, "check_domain_status_code_checker_2038", "Web-Posture", "Domain Status-Code Checker", "http_posture", target_types=("domain", "url", "ip"), mode="status_code"),
    _spec(2039, "check_https_redirect_checker_2039", "Web-Posture", "HTTPS Redirect Checker", "http_posture", target_types=("domain", "url"), mode="https_redirect"),
    _spec(2040, "check_hsts_policy_checker_2040", "Web-Posture", "HSTS Policy Checker", "http_posture", target_types=("domain", "url"), mode="hsts"),

    # --- Web Security Posture (2041-2060) ---
    _spec(2041, "check_tls_certificate_parser_2041", "TLS-Security", "TLS Certificate Parser", "tls_posture", target_types=("domain", "url", "ip"), mode="cert"),
    _spec(2042, "check_tls_expiry_monitor_2042", "TLS-Security", "TLS Expiry Monitor", "tls_posture", target_types=("domain", "url", "ip"), mode="expiry"),
    _spec(2043, "check_certificate_san_extractor_2043", "TLS-Security", "Certificate SAN Extractor", "tls_posture", target_types=("domain", "url", "ip"), mode="san"),
    _spec(2044, "check_certificate_issuer_history_2044", "TLS-Security", "Certificate Issuer History", "tls_posture", target_types=("domain", "url"), mode="issuer_history"),
    _spec(2045, "check_http_security_header_analyzer_2045", "Web-Security", "HTTP Security-Header Analyzer", "security_headers", target_types=("domain", "url", "ip"), mode="all_security"),
    _spec(2046, "check_content_security_policy_analyzer_2046", "Web-Security", "Content-Security-Policy Analyzer", "security_headers", target_types=("domain", "url"), mode="single", header="Content-Security-Policy"),
    _spec(2047, "check_permissions_policy_analyzer_2047", "Web-Security", "Permissions-Policy Analyzer", "security_headers", target_types=("domain", "url"), mode="single", header="Permissions-Policy"),
    _spec(2048, "check_referrer_policy_analyzer_2048", "Web-Security", "Referrer-Policy Analyzer", "security_headers", target_types=("domain", "url"), mode="single", header="Referrer-Policy"),
    _spec(2049, "check_cookie_flag_analyzer_2049", "Web-Security", "Cookie-Flag Analyzer", "security_headers", target_types=("domain", "url"), mode="cookies"),
    _spec(2050, "check_cors_configuration_checker_2050", "Web-Security", "CORS Configuration Checker", "security_headers", target_types=("domain", "url"), mode="cors"),
    _spec(2051, "check_robots_txt_parser_2051", "Web-Discovery", "Robots.txt Parser", "well_known", target_types=("domain", "url"), paths=("/robots.txt",), expect_non_html=True),
    _spec(2052, "check_sitemap_parser_2052", "Web-Discovery", "Sitemap Parser", "well_known", target_types=("domain", "url"), paths=("/sitemap.xml", "/sitemap_index.xml"), expect_non_html=True),
    _spec(2053, "check_security_txt_parser_2053", "Web-Security", "Security.txt Parser", "well_known", target_types=("domain", "url"), paths=("/.well-known/security.txt", "/security.txt"), expect_non_html=True),
    _spec(2054, "check_public_disclosure_policy_detector_2054", "Web-Security", "Public Disclosure-Policy Detector", "disclosure_policy", target_types=("domain", "url")),
    _spec(2055, "check_server_header_classifier_2055", "Tech-Fingerprint", "Server-Header Classifier", "tech_fingerprint", target_types=("domain", "url", "ip"), mode="server"),
    _spec(2056, "check_framework_fingerprinting_2056", "Tech-Fingerprint", "Framework Fingerprinting", "tech_fingerprint", target_types=("domain", "url"), mode="signatures", signatures={
        "Next.js": ("_next/static", "__NEXT_DATA__"),
        "Nuxt.js": ("_nuxt/", "__NUXT__"),
        "Angular": ("ng-version", "ng-app"),
        "Django": ("csrfmiddlewaretoken", "django"),
        "Laravel": ("laravel_session", "XSRF-TOKEN"),
        "Ruby on Rails": ("csrf-param", "X-Runtime"),
        "ASP.NET": ("__VIEWSTATE", "X-AspNet-Version"),
        "Express": ("X-Powered-By: Express",),
    }),
    _spec(2057, "check_cms_fingerprinting_2057", "Tech-Fingerprint", "CMS Fingerprinting", "tech_fingerprint", target_types=("domain", "url"), mode="signatures", signatures={
        "WordPress": ("/wp-content/", "/wp-includes/", "wp-json"),
        "Shopify": ("cdn.shopify.com", "X-ShopId"),
        "Drupal": ("Drupal.settings", "sites/default/files"),
        "Joomla": ("/media/jui/", "Joomla!"),
        "Ghost": ("ghost-sdk", "content=\"Ghost"),
        "Webflow": ("data-wf-site", "webflow.com"),
        "Squarespace": ("static1.squarespace.com", "Squarespace"),
        "Wix": ("wixstatic.com", "X-Wix-Request-Id"),
    }),
    _spec(2058, "check_js_library_fingerprinting_2058", "Tech-Fingerprint", "JavaScript Library Fingerprinting", "tech_fingerprint", target_types=("domain", "url"), mode="signatures", signatures={
        "React": ("react.production.min.js", "data-reactroot", "__REACT_DEVTOOLS"),
        "Vue.js": ("vue.min.js", "data-v-", "__vue__"),
        "jQuery": ("jquery.min.js", "jquery-"),
        "Alpine.js": ("alpinejs", "x-data="),
        "htmx": ("htmx.org", "hx-get="),
        "Bootstrap": ("bootstrap.min.css", "bootstrap.bundle"),
        "Tailwind CSS": ("tailwindcss",),
    }),
    _spec(2059, "check_public_source_map_detector_2059", "Web-Security", "Public Source-Map Detector", "tech_fingerprint", target_types=("domain", "url"), mode="sourcemap"),
    _spec(2060, "check_technology_version_timeline_2060", "Tech-Fingerprint", "Technology Version Timeline", "tech_fingerprint", target_types=("domain", "url"), mode="timeline"),

    # --- Extended DNS Records & Email-Auth (2061-2110) ---
    _dns_spec(2061, "check_dns_cname_record_2061", "DNS CNAME Record", "CNAME"),
    _dns_spec(2062, "check_dns_ptr_reverse_2062", "DNS PTR Reverse Lookup", "PTR", target_types=("ip",)),
    _dns_spec(2063, "check_dns_naptr_record_2063", "DNS NAPTR Record", "NAPTR", use_apex=True),
    _dns_spec(2064, "check_dns_sshfp_record_2064", "DNS SSHFP Record", "SSHFP"),
    _dns_spec(2065, "check_dns_tlsa_443_2065", "DNS TLSA (_443._tcp) DANE", "TLSA", prefix="_443._tcp"),
    _dns_spec(2066, "check_dns_https_svcb_2066", "DNS HTTPS Record (Type 65)", "HTTPS"),
    _dns_spec(2067, "check_dns_svcb_record_2067", "DNS SVCB Record (Type 64)", "SVCB"),
    _dns_spec(2068, "check_dns_loc_record_2068", "DNS LOC Geographic Record", "LOC", use_apex=True),
    _dns_spec(2069, "check_dns_rp_record_2069", "DNS RP Responsible Person", "RP", use_apex=True),
    _dns_spec(2070, "check_dns_hinfo_record_2070", "DNS HINFO Host Info", "HINFO", use_apex=True),
    _dns_spec(2071, "check_dns_dnskey_record_2071", "DNS DNSKEY Record", "DNSKEY", use_apex=True),
    _dns_spec(2072, "check_dns_ds_record_2072", "DNS DS Delegation Signer", "DS", use_apex=True),
    _dns_spec(2073, "check_dns_nsec3param_2073", "DNS NSEC3PARAM Record", "NSEC3PARAM", use_apex=True),
    _dns_spec(2074, "check_dns_dname_record_2074", "DNS DNAME Record", "DNAME"),
    _dns_spec(2075, "check_dns_uri_record_2075", "DNS URI Record", "URI", use_apex=True),
    _dns_spec(2076, "check_dns_srv_sip_tcp_2076", "DNS SRV _sip._tcp", "SRV", prefix="_sip._tcp", use_apex=True),
    _dns_spec(2077, "check_dns_srv_sip_tls_2077", "DNS SRV _sips._tcp", "SRV", prefix="_sips._tcp", use_apex=True),
    _dns_spec(2078, "check_dns_srv_xmpp_2078", "DNS SRV _xmpp-server._tcp", "SRV", prefix="_xmpp-server._tcp", use_apex=True),
    _dns_spec(2079, "check_dns_srv_ldap_2079", "DNS SRV _ldap._tcp", "SRV", prefix="_ldap._tcp", use_apex=True),
    _dns_spec(2080, "check_dns_srv_kerberos_2080", "DNS SRV _kerberos._tcp", "SRV", prefix="_kerberos._tcp", use_apex=True),
    _dns_spec(2081, "check_dns_srv_autodiscover_2081", "DNS SRV _autodiscover._tcp", "SRV", prefix="_autodiscover._tcp", use_apex=True),
    _dns_spec(2082, "check_dns_srv_caldav_2082", "DNS SRV _caldavs._tcp", "SRV", prefix="_caldavs._tcp", use_apex=True),
    _dns_spec(2083, "check_dns_srv_carddav_2083", "DNS SRV _carddavs._tcp", "SRV", prefix="_carddavs._tcp", use_apex=True),
    _dns_spec(2084, "check_dns_srv_imaps_2084", "DNS SRV _imaps._tcp", "SRV", prefix="_imaps._tcp", use_apex=True),
    _dns_spec(2085, "check_dns_srv_submission_2085", "DNS SRV _submission._tcp", "SRV", prefix="_submission._tcp", use_apex=True),
    _dns_spec(2086, "check_dns_srv_matrix_2086", "DNS SRV _matrix._tcp", "SRV", prefix="_matrix._tcp", use_apex=True),
    _dns_spec(2087, "check_dns_srv_minecraft_2087", "DNS SRV _minecraft._tcp", "SRV", prefix="_minecraft._tcp", use_apex=True),
    _dns_spec(2088, "check_dns_bimi_record_2088", "DNS BIMI (default._bimi)", "TXT", prefix="default._bimi", use_apex=True),
    _dns_spec(2089, "check_dns_mta_sts_txt_2089", "DNS MTA-STS (_mta-sts)", "TXT", prefix="_mta-sts", use_apex=True),
    _dns_spec(2090, "check_dns_tls_rpt_2090", "DNS SMTP TLS-RPT (_smtp._tls)", "TXT", prefix="_smtp._tls", use_apex=True),
    _dns_spec(2091, "check_dns_acme_challenge_2091", "DNS _acme-challenge TXT", "TXT", prefix="_acme-challenge"),
    _dns_spec(2092, "check_dns_www_a_2092", "DNS www A Record", "A", prefix="www", use_apex=True),
    _dns_spec(2093, "check_dns_www_cname_2093", "DNS www CNAME Record", "CNAME", prefix="www", use_apex=True),
    _dns_spec(2094, "check_dns_mail_a_2094", "DNS mail A Record", "A", prefix="mail", use_apex=True),
    _dns_spec(2095, "check_dns_autodiscover_cname_2095", "DNS autodiscover CNAME", "CNAME", prefix="autodiscover", use_apex=True),
    _dns_spec(2096, "check_dns_dkim_google_2096", "DKIM google._domainkey", "TXT", prefix="google._domainkey", use_apex=True),
    _dns_spec(2097, "check_dns_dkim_ms_sel1_2097", "DKIM selector1._domainkey", "CNAME", prefix="selector1._domainkey", use_apex=True),
    _dns_spec(2098, "check_dns_dkim_ms_sel2_2098", "DKIM selector2._domainkey", "CNAME", prefix="selector2._domainkey", use_apex=True),
    _dns_spec(2099, "check_dns_dkim_mailchimp_2099", "DKIM k1._domainkey (Mailchimp)", "CNAME", prefix="k1._domainkey", use_apex=True),
    _dns_spec(2100, "check_dns_dkim_sendgrid_s1_2100", "DKIM s1._domainkey (SendGrid)", "CNAME", prefix="s1._domainkey", use_apex=True),
    _dns_spec(2101, "check_dns_dkim_sendgrid_s2_2101", "DKIM s2._domainkey (SendGrid)", "CNAME", prefix="s2._domainkey", use_apex=True),
    _dns_spec(2102, "check_dns_dkim_mandrill_2102", "DKIM mandrill._domainkey", "TXT", prefix="mandrill._domainkey", use_apex=True),
    _dns_spec(2103, "check_dns_dkim_zoho_2103", "DKIM zmail._domainkey (Zoho)", "TXT", prefix="zmail._domainkey", use_apex=True),
    _dns_spec(2104, "check_dns_dkim_proton_2104", "DKIM protonmail._domainkey", "CNAME", prefix="protonmail._domainkey", use_apex=True),
    _dns_spec(2105, "check_dns_dkim_postmark_2105", "DKIM pm._domainkey (Postmark)", "TXT", prefix="pm._domainkey", use_apex=True),
    _dns_spec(2106, "check_dns_dkim_mailgun_2106", "DKIM pic._domainkey (Mailgun)", "TXT", prefix="pic._domainkey", use_apex=True),
    _dns_spec(2107, "check_dns_dkim_hubspot_2107", "DKIM hs1._domainkey (HubSpot)", "CNAME", prefix="hs1._domainkey", use_apex=True),
    _dns_spec(2108, "check_dns_dkim_zendesk_2108", "DKIM zendesk1._domainkey", "CNAME", prefix="zendesk1._domainkey", use_apex=True),
    _dns_spec(2109, "check_dns_dkim_salesforce_2109", "DKIM sf1._domainkey", "TXT", prefix="sf1._domainkey", use_apex=True),
    _dns_spec(2110, "check_dns_dkim_klaviyo_2110", "DKIM kl._domainkey (Klaviyo)", "CNAME", prefix="kl._domainkey", use_apex=True),

    # --- DNS-over-HTTPS (DoH) & TXT Domain Verification (2111-2135) ---
    _doh_spec(2111, "check_doh_cloudflare_a_2111", "Cloudflare DoH", "https://cloudflare-dns.com/dns-query", "A"),
    _doh_spec(2112, "check_doh_cloudflare_aaaa_2112", "Cloudflare DoH", "https://cloudflare-dns.com/dns-query", "AAAA"),
    _doh_spec(2113, "check_doh_google_a_2113", "Google DoH", "https://dns.google/resolve", "A"),
    _doh_spec(2114, "check_doh_google_mx_2114", "Google DoH", "https://dns.google/resolve", "MX"),
    _doh_spec(2115, "check_doh_quad9_a_2115", "Quad9 DoH", "https://dns.quad9.net:5053/dns-query", "A"),
    _doh_spec(2116, "check_doh_adguard_a_2116", "AdGuard DoH", "https://dns.adguard-dns.com/resolve", "A"),
    _txt_ver_spec(2117, "check_txt_ver_google_2117", "Google Site Verification TXT", "google-site-verification="),
    _txt_ver_spec(2118, "check_txt_ver_microsoft_2118", "Microsoft 365 Domain TXT", "MS="),
    _txt_ver_spec(2119, "check_txt_ver_apple_2119", "Apple Domain Verification TXT", "apple-domain-verification="),
    _txt_ver_spec(2120, "check_txt_ver_facebook_2120", "Meta/Facebook Domain Verification", "facebook-domain-verification="),
    _txt_ver_spec(2121, "check_txt_ver_atlassian_2121", "Atlassian Domain Verification", "atlassian-domain-verification="),
    _txt_ver_spec(2122, "check_txt_ver_docusign_2122", "DocuSign Domain Verification", "docusign="),
    _txt_ver_spec(2123, "check_txt_ver_adobe_2123", "Adobe Domain Verification", "adobe-idp-site-verification="),
    _txt_ver_spec(2124, "check_txt_ver_stripe_2124", "Stripe Domain Verification", "stripe-verification="),
    _txt_ver_spec(2125, "check_txt_ver_zoom_2125", "Zoom Domain Verification", "ZOOM_verify_"),
    _txt_ver_spec(2126, "check_txt_ver_slack_2126", "Slack Domain Verification", "slack-domain-verification="),
    _txt_ver_spec(2127, "check_txt_ver_notion_2127", "Notion Domain Verification", "notion-domain-verification="),
    _txt_ver_spec(2128, "check_txt_ver_hubspot_2128", "HubSpot Domain Verification", "hubspot-developer-verification="),
    _txt_ver_spec(2129, "check_txt_ver_hibp_2129", "HIBP Domain Verification", "have-i-been-pwned-verification="),
    _txt_ver_spec(2130, "check_txt_ver_keybase_2130", "Keybase Site Verification", "keybase-site-verification="),
    _txt_ver_spec(2131, "check_txt_ver_openai_2131", "OpenAI Domain Verification", "openai-domain-verification="),
    _txt_ver_spec(2132, "check_txt_ver_anthropic_2132", "Anthropic Domain Verification", "anthropic-domain-verification="),
    _txt_ver_spec(2133, "check_txt_ver_cloudflare_2133", "Cloudflare Domain Verification", "cloudflare-verify."),
    _txt_ver_spec(2134, "check_txt_ver_miro_2134", "Miro Domain Verification", "miro-verification="),
    _txt_ver_spec(2135, "check_txt_ver_figma_2135", "Figma Domain Verification", "figma-domain-verification="),

    # --- .well-known & Standard Public Files (2136-2180) ---
    _wk_spec(2136, "check_wk_mta_sts_2136", ".well-known/mta-sts.txt", "/.well-known/mta-sts.txt"),
    _wk_spec(2137, "check_wk_apple_app_site_2137", ".well-known/apple-app-site-association", "/.well-known/apple-app-site-association"),
    _wk_spec(2138, "check_wk_assetlinks_2138", ".well-known/assetlinks.json", "/.well-known/assetlinks.json"),
    _wk_spec(2139, "check_wk_openid_config_2139", ".well-known/openid-configuration", "/.well-known/openid-configuration"),
    _wk_spec(2140, "check_wk_oauth_server_2140", ".well-known/oauth-authorization-server", "/.well-known/oauth-authorization-server"),
    _wk_spec(2141, "check_wk_jwks_json_2141", ".well-known/jwks.json", "/.well-known/jwks.json"),
    _wk_spec(2142, "check_wk_webfinger_2142", ".well-known/webfinger", "/.well-known/webfinger"),
    _wk_spec(2143, "check_wk_host_meta_2143", ".well-known/host-meta", "/.well-known/host-meta"),
    _wk_spec(2144, "check_wk_nodeinfo_2144", ".well-known/nodeinfo", "/.well-known/nodeinfo"),
    _wk_spec(2145, "check_wk_matrix_server_2145", ".well-known/matrix/server", "/.well-known/matrix/server"),
    _wk_spec(2146, "check_wk_matrix_client_2146", ".well-known/matrix/client", "/.well-known/matrix/client"),
    _wk_spec(2147, "check_wk_nostr_json_2147", ".well-known/nostr.json", "/.well-known/nostr.json"),
    _wk_spec(2148, "check_wk_atproto_did_2148", ".well-known/atproto-did", "/.well-known/atproto-did"),
    _wk_spec(2149, "check_wk_did_json_2149", ".well-known/did.json", "/.well-known/did.json"),
    _wk_spec(2150, "check_wk_gpc_json_2150", ".well-known/gpc.json", "/.well-known/gpc.json"),
    _wk_spec(2151, "check_wk_privacy_sandbox_2151", ".well-known/privacy-sandbox-attestations.json", "/.well-known/privacy-sandbox-attestations.json"),
    _wk_spec(2152, "check_wk_traffic_advice_2152", ".well-known/traffic-advice", "/.well-known/traffic-advice"),
    _wk_spec(2153, "check_wk_trust_txt_2153", ".well-known/trust.txt", "/.well-known/trust.txt"),
    _wk_spec(2154, "check_wk_ai_plugin_2154", ".well-known/ai-plugin.json", "/.well-known/ai-plugin.json"),
    _wk_spec(2155, "check_wk_change_password_2155", ".well-known/change-password", "/.well-known/change-password", expect_non_html=False),
    _wk_spec(2156, "check_wk_dnt_policy_2156", ".well-known/dnt-policy.txt", "/.well-known/dnt-policy.txt"),
    _wk_spec(2157, "check_wk_llms_txt_2157", "/llms.txt", "/llms.txt"),
    _wk_spec(2158, "check_wk_llms_full_txt_2158", "/llms-full.txt", "/llms-full.txt"),
    _wk_spec(2159, "check_wk_ads_txt_2159", "/ads.txt", "/ads.txt"),
    _wk_spec(2160, "check_wk_app_ads_txt_2160", "/app-ads.txt", "/app-ads.txt"),
    _wk_spec(2161, "check_wk_sellers_json_2161", "/sellers.json", "/sellers.json"),
    _wk_spec(2162, "check_wk_humans_txt_2162", "/humans.txt", "/humans.txt"),
    _wk_spec(2163, "check_wk_crossdomain_xml_2163", "/crossdomain.xml", "/crossdomain.xml"),
    _wk_spec(2164, "check_wk_clientaccesspolicy_2164", "/clientaccesspolicy.xml", "/clientaccesspolicy.xml"),
    _wk_spec(2165, "check_wk_browserconfig_xml_2165", "/browserconfig.xml", "/browserconfig.xml"),
    _wk_spec(2166, "check_wk_manifest_webmanifest_2166", "/manifest.webmanifest", "/manifest.webmanifest"),
    _wk_spec(2167, "check_wk_site_webmanifest_2167", "/site.webmanifest", "/site.webmanifest"),
    _wk_spec(2168, "check_wk_manifest_json_2168", "/manifest.json", "/manifest.json"),
    _wk_spec(2169, "check_wk_opensearch_xml_2169", "/opensearch.xml", "/opensearch.xml"),
    _wk_spec(2170, "check_wk_feed_xml_2170", "/feed.xml", "/feed.xml"),
    _wk_spec(2171, "check_wk_rss_xml_2171", "/rss.xml", "/rss.xml"),
    _wk_spec(2172, "check_wk_atom_xml_2172", "/atom.xml", "/atom.xml"),
    _wk_spec(2173, "check_wk_news_sitemap_2173", "/news-sitemap.xml", "/news-sitemap.xml"),
    _wk_spec(2174, "check_wk_service_worker_2174", "/service-worker.js", "/service-worker.js"),
    _wk_spec(2175, "check_wk_sw_js_2175", "/sw.js", "/sw.js"),
    _wk_spec(2176, "check_wk_favicon_ico_2176", "/favicon.ico", "/favicon.ico", expect_non_html=False),
    _wk_spec(2177, "check_wk_apple_touch_icon_2177", "/apple-touch-icon.png", "/apple-touch-icon.png", expect_non_html=False),
    _wk_spec(2178, "check_wk_graphql_schema_2178", "/graphql", "/graphql", expect_non_html=True),
    _wk_spec(2179, "check_wk_openapi_json_2179", "/openapi.json", "/openapi.json"),
    _wk_spec(2180, "check_wk_swagger_json_2180", "/swagger.json", "/swagger.json"),

    # --- HTTP Headers, CDN, Cache & Protocol Posture (2181-2220) ---
    _hdr_spec(2181, "check_hdr_csp_report_only_2181", "CSP-Report-Only Header", "Content-Security-Policy-Report-Only"),
    _hdr_spec(2182, "check_hdr_x_frame_options_2182", "X-Frame-Options Header", "X-Frame-Options"),
    _hdr_spec(2183, "check_hdr_x_content_type_2183", "X-Content-Type-Options Header", "X-Content-Type-Options"),
    _hdr_spec(2184, "check_hdr_coop_2184", "Cross-Origin-Opener-Policy", "Cross-Origin-Opener-Policy"),
    _hdr_spec(2185, "check_hdr_coep_2185", "Cross-Origin-Embedder-Policy", "Cross-Origin-Embedder-Policy"),
    _hdr_spec(2186, "check_hdr_corp_2186", "Cross-Origin-Resource-Policy", "Cross-Origin-Resource-Policy"),
    _hdr_spec(2187, "check_hdr_origin_agent_cluster_2187", "Origin-Agent-Cluster Header", "Origin-Agent-Cluster"),
    _hdr_spec(2188, "check_hdr_x_xss_protection_2188", "X-XSS-Protection Header", "X-XSS-Protection"),
    _hdr_spec(2189, "check_hdr_x_permitted_cross_domain_2189", "X-Permitted-Cross-Domain-Policies", "X-Permitted-Cross-Domain-Policies"),
    _hdr_spec(2190, "check_hdr_x_dns_prefetch_2190", "X-DNS-Prefetch-Control", "X-DNS-Prefetch-Control"),
    _hdr_spec(2191, "check_hdr_nel_2191", "Network Error Logging (NEL)", "NEL"),
    _hdr_spec(2192, "check_hdr_report_to_2192", "Report-To / Reporting-Endpoints", "Report-To", "Reporting-Endpoints"),
    _hdr_spec(2193, "check_hdr_expect_ct_2193", "Expect-CT Header", "Expect-CT"),
    _hdr_spec(2194, "check_hdr_cache_control_2194", "Cache-Control Header", "Cache-Control"),
    _hdr_spec(2195, "check_hdr_etag_2195", "ETag Header", "ETag"),
    _hdr_spec(2196, "check_hdr_last_modified_2196", "Last-Modified Header", "Last-Modified"),
    _hdr_spec(2197, "check_hdr_vary_2197", "Vary Header", "Vary"),
    _hdr_spec(2198, "check_hdr_timing_allow_origin_2198", "Timing-Allow-Origin Header", "Timing-Allow-Origin"),
    _hdr_spec(2199, "check_hdr_alt_svc_http3_2199", "Alt-Svc (HTTP/3 QUIC)", "Alt-Svc"),
    _hdr_spec(2200, "check_hdr_link_header_2200", "Link Header", "Link"),
    _hdr_spec(2201, "check_hdr_via_proxy_2201", "Via Proxy Header", "Via"),
    _hdr_spec(2202, "check_hdr_cloudflare_cdn_2202", "Cloudflare CDN Headers", "CF-Ray", "CF-Cache-Status", "cf-mitigated"),
    _hdr_spec(2203, "check_hdr_cloudfront_cdn_2203", "AWS CloudFront Headers", "X-Amz-Cf-Id", "X-Amz-Cf-Pop"),
    _hdr_spec(2204, "check_hdr_fastly_cdn_2204", "Fastly CDN Headers", "X-Served-By", "X-Fastly-Request-ID", "Fastly-Debug-Digest"),
    _hdr_spec(2205, "check_hdr_akamai_cdn_2205", "Akamai CDN Headers", "X-Akamai-Transformed", "Akamai-GRN"),
    _hdr_spec(2206, "check_hdr_vercel_edge_2206", "Vercel Edge Headers", "X-Vercel-Id", "X-Vercel-Cache"),
    _hdr_spec(2207, "check_hdr_netlify_edge_2207", "Netlify Edge Headers", "X-NF-Request-ID"),
    _hdr_spec(2208, "check_hdr_fly_io_2208", "Fly.io Edge Headers", "Fly-Request-Id"),
    _hdr_spec(2209, "check_hdr_render_edge_2209", "Render.com Headers", "X-Render-Origin-Server"),
    _hdr_spec(2210, "check_hdr_heroku_router_2210", "Heroku Router Headers", "X-Heroku-Dynos-In-Use", "X-Request-Id"),
    _hdr_spec(2211, "check_hdr_azure_frontdoor_2211", "Azure Front Door Headers", "X-Azure-Ref"),
    _hdr_spec(2212, "check_hdr_gcp_lb_2212", "Google Cloud LB Headers", "X-Cloud-Trace-Context"),
    _hdr_spec(2213, "check_hdr_sucuri_waf_2213", "Sucuri WAF Headers", "X-Sucuri-ID", "X-Sucuri-Cache"),
    _hdr_spec(2214, "check_hdr_imperva_waf_2214", "Imperva/Incapsula WAF Headers", "X-Iinfo", "X-CDN"),
    _hdr_spec(2215, "check_hdr_varnish_cache_2215", "Varnish Cache Headers", "X-Varnish"),
    _hdr_spec(2216, "check_hdr_nginx_cache_2216", "Nginx/FastCGI Cache Status", "X-Cache-Status", "X-FastCGI-Cache"),
    _hdr_spec(2217, "check_hdr_aspnet_version_2217", "ASP.NET Version Disclosure", "X-AspNet-Version", "X-AspNetMvc-Version"),
    _hdr_spec(2218, "check_hdr_x_generator_2218", "X-Generator Header", "X-Generator"),
    _hdr_spec(2219, "check_hdr_x_robots_tag_2219", "X-Robots-Tag Header", "X-Robots-Tag"),
    _hdr_spec(2220, "check_hdr_server_timing_2220", "Server-Timing Header", "Server-Timing"),

    # --- TLS / SSL / Certificate Transparency Posture (2221-2245) ---
    _tls_spec(2221, "check_tls_13_support_2221", "TLS 1.3 Protocol Support", field="tls_protocol", tls_version=getattr(ssl.TLSVersion, "TLSv1_3", None)),
    _tls_spec(2222, "check_tls_12_support_2222", "TLS 1.2 Protocol Support", field="tls_protocol", tls_version=getattr(ssl.TLSVersion, "TLSv1_2", None)),
    _tls_spec(2223, "check_tls_cipher_suite_2223", "TLS Negotiated Cipher Suite", field="cipher"),
    _tls_spec(2224, "check_tls_alpn_protocol_2224", "TLS ALPN Protocol (h2/http1.1)", field="alpn"),
    _tls_spec(2225, "check_tls_cert_subject_2225", "TLS Certificate Subject", field="subject"),
    _tls_spec(2226, "check_tls_cert_issuer_2226", "TLS Certificate Issuer", field="issuer"),
    _tls_spec(2227, "check_tls_cert_serial_2227", "TLS Certificate Serial Number", field="serial_number"),
    _tls_spec(2228, "check_tls_ocsp_responder_2228", "TLS OCSP Responder URL", field="ocsp"),
    _tls_spec(2229, "check_tls_crl_endpoints_2229", "TLS CRL Distribution Points", field="crl_distribution_points"),
    _tls_spec(2230, "check_tls_ca_issuers_2230", "TLS CA Issuers AIA URL", field="ca_issuers"),
    _tls_spec(2231, "check_tls_smtps_465_2231", "SMTPS Port 465 TLS Cert", field="subject", port=465),
    _tls_spec(2232, "check_tls_imaps_993_2232", "IMAPS Port 993 TLS Cert", field="subject", port=993),
    _tls_spec(2233, "check_tls_pop3s_995_2233", "POP3S Port 995 TLS Cert", field="subject", port=995),
    _tls_spec(2234, "check_tls_alt_8443_2234", "HTTPS Alt Port 8443 TLS Cert", field="subject", port=8443),
    _spec(2235, "check_ct_crtsh_subdomains_2235", "CT-Logs", "crt.sh Subdomain & Cert Log", "json_api", target_types=("domain", "url"), domain_only=True, url="https://crt.sh/?q=%.{apex}&output=json"),
    _spec(2236, "check_ct_certspotter_issuances_2236", "CT-Logs", "CertSpotter CT Issuances", "json_api", target_types=("domain", "url"), domain_only=True, url="https://api.certspotter.com/v1/issuances?domain={apex}&include_subdomains=true&expand=dns_names"),
    _dork_spec(2237, "check_ssl_labs_dork_2237", "TLS-Posture", "Qualys SSL Labs Report", 'site:ssllabs.com/ssltest "{q}"', "https://www.ssllabs.com/ssltest/"),
    _dork_spec(2238, "check_securityheaders_dork_2238", "Web-Security", "SecurityHeaders.com Report", 'site:securityheaders.com "{q}"', "https://securityheaders.com/"),
    _dork_spec(2239, "check_crtsh_dork_2239", "CT-Logs", "crt.sh Web Search", 'site:crt.sh "{q}"', "https://crt.sh/"),
    _dork_spec(2240, "check_dnsviz_dork_2240", "DNS-Security", "DNSViz DNSSEC Report", 'site:dnsviz.net "{q}"', "https://dnsviz.net/"),
    _dork_spec(2241, "check_hardenize_dork_2241", "Web-Security", "Hardenize Posture Report", 'site:hardenize.com "{q}"', "https://www.hardenize.com/"),
    _dork_spec(2242, "check_observatory_mozilla_dork_2242", "Web-Security", "Mozilla Observatory Report", 'site:observatory.mozilla.org "{q}"', "https://observatory.mozilla.org/"),
    _dork_spec(2243, "check_immuniweb_ssl_dork_2243", "TLS-Posture", "ImmuniWeb SSL Test", 'site:immuniweb.com/ssl "{q}"', "https://www.immuniweb.com/ssl/"),
    _dork_spec(2244, "check_mxtoolbox_dork_2244", "Email-Auth", "MXToolbox Domain Diagnostics", 'site:mxtoolbox.com "{q}"', "https://mxtoolbox.com/"),
    _dork_spec(2245, "check_intodns_dork_2245", "DNS-Infra", "IntoDNS Diagnostics", 'site:intodns.com "{q}"', "https://intodns.com/"),

    # --- CMS, Frameworks, JS Libraries & Analytics Fingerprinting (2246-2290) ---
    _sig_spec(2246, "check_fp_wordpress_2246", "Tech-Fingerprint", "WordPress CMS", "/wp-content/", "/wp-includes/", "wp-json"),
    _sig_spec(2247, "check_fp_drupal_2247", "Tech-Fingerprint", "Drupal CMS", "drupal.settings", "sites/default/files", "x-generator: drupal"),
    _sig_spec(2248, "check_fp_joomla_2248", "Tech-Fingerprint", "Joomla CMS", "/media/jui/", "joomla!", "/administrator/"),
    _sig_spec(2249, "check_fp_shopify_2249", "Tech-Fingerprint", "Shopify Ecommerce", "cdn.shopify.com", "x-shopid", "shopify.theme"),
    _sig_spec(2250, "check_fp_magento_2250", "Tech-Fingerprint", "Magento / Adobe Commerce", "mage/cookies", "static/version", "x-magento-vary"),
    _sig_spec(2251, "check_fp_wix_2251", "Tech-Fingerprint", "Wix Platform", "wixstatic.com", "x-wix-request-id"),
    _sig_spec(2252, "check_fp_squarespace_2252", "Tech-Fingerprint", "Squarespace Platform", "static1.squarespace.com", "squarespace-cdn"),
    _sig_spec(2253, "check_fp_webflow_2253", "Tech-Fingerprint", "Webflow Platform", "data-wf-site", "assets.website-files.com"),
    _sig_spec(2254, "check_fp_ghost_2254", "Tech-Fingerprint", "Ghost Publishing", 'content="ghost', "ghost-sdk"),
    _sig_spec(2255, "check_fp_hugo_2255", "Tech-Fingerprint", "Hugo Static Generator", 'content="hugo '),
    _sig_spec(2256, "check_fp_jekyll_2256", "Tech-Fingerprint", "Jekyll Static Generator", 'content="jekyll'),
    _sig_spec(2257, "check_fp_nextjs_2257", "Tech-Fingerprint", "Next.js Framework", "_next/static", "__next_data__", "x-powered-by: next.js"),
    _sig_spec(2258, "check_fp_nuxtjs_2258", "Tech-Fingerprint", "Nuxt.js Framework", "/_nuxt/", "__nuxt__"),
    _sig_spec(2259, "check_fp_gatsby_2259", "Tech-Fingerprint", "Gatsby Framework", "___gatsby", "gatsby-"),
    _sig_spec(2260, "check_fp_astro_2260", "Tech-Fingerprint", "Astro Framework", "astro-island", 'content="astro'),
    _sig_spec(2261, "check_fp_sveltekit_2261", "Tech-Fingerprint", "SvelteKit Framework", "_app/immutable", "__sveltekit"),
    _sig_spec(2262, "check_fp_remix_2262", "Tech-Fingerprint", "Remix Framework", "__remixcontext"),
    _sig_spec(2263, "check_fp_react_2263", "Tech-Fingerprint", "React Library", "data-reactroot", "react-dom"),
    _sig_spec(2264, "check_fp_vuejs_2264", "Tech-Fingerprint", "Vue.js Library", "data-v-", "__vue__", "vue.min.js"),
    _sig_spec(2265, "check_fp_angular_2265", "Tech-Fingerprint", "Angular Framework", "ng-version=", "<app-root"),
    _sig_spec(2266, "check_fp_htmx_2266", "Tech-Fingerprint", "htmx Library", "htmx.org", "hx-get=", "hx-post="),
    _sig_spec(2267, "check_fp_alpinejs_2267", "Tech-Fingerprint", "Alpine.js Library", "alpinejs", "x-data="),
    _sig_spec(2268, "check_fp_tailwind_2268", "Tech-Fingerprint", "Tailwind CSS", "tailwindcss"),
    _sig_spec(2269, "check_fp_bootstrap_2269", "Tech-Fingerprint", "Bootstrap CSS", "bootstrap.min.css", "bootstrap.bundle"),
    _sig_spec(2270, "check_fp_jquery_2270", "Tech-Fingerprint", "jQuery Library", "jquery.min.js", "jquery-"),
    _sig_spec(2271, "check_fp_gtm_2271", "Tech-Analytics", "Google Tag Manager", "googletagmanager.com/gtm.js"),
    _sig_spec(2272, "check_fp_ga4_2272", "Tech-Analytics", "Google Analytics / gtag", "google-analytics.com", "googletagmanager.com/gtag/js"),
    _sig_spec(2273, "check_fp_meta_pixel_2273", "Tech-Analytics", "Meta / Facebook Pixel", "connect.facebook.net", "fbq("),
    _sig_spec(2274, "check_fp_plausible_2274", "Tech-Analytics", "Plausible Analytics", "plausible.io/js/"),
    _sig_spec(2275, "check_fp_matomo_2275", "Tech-Analytics", "Matomo / Piwik Analytics", "matomo.js", "piwik.js"),
    _sig_spec(2276, "check_fp_posthog_2276", "Tech-Analytics", "PostHog Analytics", "app.posthog.com", "posthog.init"),
    _sig_spec(2277, "check_fp_sentry_2277", "Tech-Observability", "Sentry Error Tracking", "browser.sentry-cdn.com", "sentry.init"),
    _sig_spec(2278, "check_fp_datadog_rum_2278", "Tech-Observability", "Datadog RUM", "datadoghq-browser-agent.com", "dd_rum"),
    _sig_spec(2279, "check_fp_hotjar_2279", "Tech-Analytics", "Hotjar Heatmaps", "static.hotjar.com"),
    _sig_spec(2280, "check_fp_segment_2280", "Tech-Analytics", "Segment CDP", "cdn.segment.com/analytics.js"),
    _sig_spec(2281, "check_fp_intercom_2281", "Tech-SaaS", "Intercom Support Widget", "widget.intercom.io"),
    _sig_spec(2282, "check_fp_zendesk_2282", "Tech-SaaS", "Zendesk Support Widget", "static.zdassets.com"),
    _sig_spec(2283, "check_fp_crisp_chat_2283", "Tech-SaaS", "Crisp Chat Widget", "client.crisp.chat"),
    _sig_spec(2284, "check_fp_stripe_js_2284", "Tech-Payments", "Stripe.js Integration", "js.stripe.com/v3"),
    _sig_spec(2285, "check_fp_paypal_sdk_2285", "Tech-Payments", "PayPal JS SDK", "paypal.com/sdk/js"),
    _sig_spec(2286, "check_fp_recaptcha_2286", "Tech-Security", "Google reCAPTCHA", "google.com/recaptcha/api.js"),
    _sig_spec(2287, "check_fp_hcaptcha_2287", "Tech-Security", "hCaptcha Widget", "js.hcaptcha.com/1/api.js"),
    _sig_spec(2288, "check_fp_turnstile_2288", "Tech-Security", "Cloudflare Turnstile", "challenges.cloudflare.com/turnstile"),
    _sig_spec(2289, "check_fp_onetrust_2289", "Tech-Privacy", "OneTrust Cookie Consent", "cdn.cookielaw.org", "onetrust"),
    _sig_spec(2290, "check_fp_cookiebot_2290", "Tech-Privacy", "Cookiebot Consent", "consent.cookiebot.com"),

    # --- Domain Posture, Archives, Reputation & Public Recon (2291-2320) ---
    _spec(2291, "check_wayback_available_2291", "Web-Archives", "Wayback Machine Availability", "json_api", target_types=("domain", "url"), url="https://archive.org/wayback/available?url={q}", result_path="archived_snapshots.closest"),
    _spec(2292, "check_wayback_cdx_index_2292", "Web-Archives", "Wayback CDX Capture Index", "json_api", target_types=("domain", "url"), url="https://web.archive.org/cdx/search/cdx?url={q}&output=json&limit=10&collapse=timestamp:6"),
    _spec(2293, "check_commoncrawl_index_2293", "Web-Archives", "Common Crawl Index API", "json_api", target_types=("domain", "url"), domain_only=True, url="https://index.commoncrawl.org/CC-MAIN-2024-51-index?url=*.{apex}&output=json&limit=5"),
    _spec(2294, "check_urlhaus_host_2294", "Threat-Intel", "URLhaus Host Reputation", "json_api", target_types=("domain", "ip", "url"), method="POST", url="https://urlhaus-api.abuse.ch/v1/host/", form_data={"host": "{q}"}),
    _spec(2295, "check_threatfox_ioc_2295", "Threat-Intel", "ThreatFox IOC Search", "json_api", target_types=("domain", "ip", "url"), method="POST", url="https://threatfox-api.abuse.ch/api/v1/", form_data={"query": "search_ioc", "search_term": "{q}"}),
    _spec(2296, "check_hn_algolia_domain_2296", "Web-Mentions", "Hacker News Domain Mentions", "json_api", target_types=("domain", "url", "keyword"), url="https://hn.algolia.com/api/v1/search?query={q_plus}&tags=story&hitsPerPage=5", result_path="hits"),
    _spec(2297, "check_reddit_domain_mentions_2297", "Web-Mentions", "Reddit Domain Mentions", "json_api", target_types=("domain", "url", "keyword"), url="https://www.reddit.com/search.json?q={q_plus}&limit=5", result_path="data.children"),
    _spec(2298, "check_wikipedia_exturlusage_2298", "Web-Mentions", "Wikipedia External Link Citations", "json_api", target_types=("domain", "url"), domain_only=True, url="https://en.wikipedia.org/w/api.php?action=query&list=exturlusage&euquery={apex}&eulimit=10&format=json", result_path="query.exturlusage"),
    _spec(2299, "check_ip_api_host_geo_2299", "Network-Geo", "IP-API Host Geolocation & ASN", "json_api", target_types=("domain", "ip"), url="http://ip-api.com/json/{q}?fields=status,country,regionName,city,isp,org,as,reverse,query"),
    _spec(2300, "check_bgpview_ip_asn_2300", "Network-ASN", "BGPView IP/ASN Lookup", "json_api", target_types=("ip",), url="https://api.bgpview.io/ip/{q}", result_path="data"),
    _dork_spec(2301, "check_builtwith_dork_2301", "Tech-Fingerprint", "BuiltWith Technology Profile", 'site:builtwith.com "{q}"', "https://builtwith.com/"),
    _dork_spec(2302, "check_wappalyzer_dork_2302", "Tech-Fingerprint", "Wappalyzer Technology Profile", 'site:wappalyzer.com "{q}"', "https://www.wappalyzer.com/"),
    _dork_spec(2303, "check_netcraft_dork_2303", "Domain-Posture", "Netcraft Site Report", 'site:sitereport.netcraft.com "{q}"', "https://sitereport.netcraft.com/"),
    _dork_spec(2304, "check_robtex_dork_2304", "DNS-Infra", "Robtex DNS & IP Graph", 'site:robtex.com "{q}"', "https://www.robtex.com/"),
    _dork_spec(2305, "check_viewdns_dork_2305", "DNS-Infra", "ViewDNS Domain Intelligence", 'site:viewdns.info "{q}"', "https://viewdns.info/"),
    _dork_spec(2306, "check_shodan_domain_dork_2306", "Attack-Surface", "Shodan Indexed Host Mentions", 'site:shodan.io "{q}"', "https://www.shodan.io/"),
    _dork_spec(2307, "check_censys_domain_dork_2307", "Attack-Surface", "Censys Indexed Host Mentions", 'site:search.censys.io "{q}"', "https://search.censys.io/"),
    _dork_spec(2308, "check_urlscan_dork_2308", "Web-Posture", "URLscan.io Public Scans", 'site:urlscan.io "{q}"', "https://urlscan.io/"),
    _dork_spec(2309, "check_virustotal_domain_dork_2309", "Threat-Intel", "VirusTotal Domain Reports", 'site:virustotal.com/gui/domain "{q}"', "https://www.virustotal.com/"),
    _dork_spec(2310, "check_github_domain_code_dork_2310", "Code-Exposure", "GitHub Public Code Mentions", 'site:github.com "{q}"', "https://github.com/"),
    _dork_spec(2311, "check_gist_domain_dork_2311", "Code-Exposure", "GitHub Gist Mentions", 'site:gist.github.com "{q}"', "https://gist.github.com/"),
    _dork_spec(2312, "check_pastebin_domain_dork_2312", "Code-Exposure", "Pastebin Domain Mentions", 'site:pastebin.com "{q}"', "https://pastebin.com/"),
    _dork_spec(2313, "check_archive_ph_dork_2313", "Web-Archives", "Archive.today Snapshots", 'site:archive.ph OR site:archive.today "{q}"', "https://archive.ph/"),
    _dork_spec(2314, "check_open_directory_dork_2314", "Attack-Surface", "Public Index-Of Directory Exposure", 'site:{q} intitle:"index of /"', "https://duckduckgo.com/"),
    _dork_spec(2315, "check_subdomain_index_dork_2315", "Web-Discovery", "Search-Indexed Subdomains", 'site:*.{apex} -www', "https://duckduckgo.com/"),
    _dork_spec(2316, "check_pdf_document_dork_2316", "Web-Discovery", "Public PDF Documents on Domain", 'site:{q} filetype:pdf', "https://duckduckgo.com/"),
    _dork_spec(2317, "check_swagger_docs_dork_2317", "Attack-Surface", "Public API / Swagger Docs", 'site:{q} (inurl:swagger OR inurl:openapi OR inurl:api-docs)', "https://duckduckgo.com/"),
    _dork_spec(2318, "check_login_portal_dork_2318", "Attack-Surface", "Public Login / Admin Portals", 'site:{q} (inurl:login OR inurl:admin OR inurl:portal)', "https://duckduckgo.com/"),
    _dork_spec(2319, "check_cloud_bucket_ref_dork_2319", "Cloud-Posture", "Cloud Storage Bucket References", '"{apex}" (site:s3.amazonaws.com OR site:storage.googleapis.com OR site:blob.core.windows.net)', "https://duckduckgo.com/"),
    _dork_spec(2320, "check_bug_bounty_program_dork_2320", "Web-Security", "HackerOne / Bugcrowd Program", '(site:hackerone.com OR site:bugcrowd.com) "{apex}"', "https://hackerone.com/"),
)


# =============================================================================
# Dynamic Binding of All 300 check_* Callables
# =============================================================================

BATCH_2021_2320_MODULES: dict[str, Callable[[str], dict[str, Any]]] = {}


def _bind_modules() -> None:
    """Create and bind all 300 distinct check_* functions into globals() and registries."""
    seen_names: set[str] = set()
    for spec in MODULE_SPECS:
        fn_name = spec["name"]
        if fn_name in seen_names:
            raise ValueError(f"Duplicate module function name: {fn_name}")
        seen_names.add(fn_name)

        def _make_fn(bound_spec: dict[str, Any]) -> Callable[[str], dict[str, Any]]:
            def _check(target_value: str) -> dict[str, Any]:
                return _dispatch_spec(bound_spec, target_value)

            _check.__name__ = bound_spec["name"]
            _check.__doc__ = f"Module {bound_spec['id']}: {bound_spec['label']} ({bound_spec['category']})."
            return _check

        fn = _make_fn(spec)
        globals()[fn_name] = fn
        BATCH_2021_2320_MODULES[fn_name] = fn


_bind_modules()
BATCH_FUNCTIONS = BATCH_2021_2320_MODULES


def run_batch_2021_2320(
    target_type: str,
    target_value: str,
    limit: int = 12,
) -> list[dict[str, Any]]:
    """Run eligible checks within the original batch limit, excluding search and link probes."""
    tt = (target_type or "").strip().lower()
    tv = _clean_target(target_value)
    if tt not in SUPPORTED_TARGET_TYPES or not tv or limit <= 0:
        return []

    kind_priority = {
        "rdap_domain": 0,
        "dns_record": 0,
        "spf_policy": 0,
        "dmarc_policy": 0,
        "dkim_discovery": 0,
        "dnssec_check": 0,
        "http_posture": 1,
        "tls_posture": 1,
        "security_headers": 1,
        "well_known": 2,
        "tech_fingerprint": 2,
        "disclosure_policy": 2,
        "doh_resolver": 3,
        "txt_verification": 3,
        "header_probe": 3,
        "tls_probe": 3,
        "html_signature": 4,
        "json_api": 4,
        "whois_history": 4,
        "ns_ownership": 4,
        "domain_age_expiry": 4,
        "domain_registrar": 4,
        "dork": 8,
    }
    applicable = [
        spec for spec in MODULE_SPECS
        if tt in spec.get("target_types", ())
    ]
    applicable.sort(key=lambda s: (0 if s["id"] <= 2060 else 1, kind_priority.get(s["kind"], 6), s["id"]))
    selected = applicable[:limit]

    results: list[dict[str, Any]] = []
    from core.finding_quality import eligible_spec

    selected = [spec for spec in selected if eligible_spec(spec)]
    if not selected:
        return []
    with ThreadPoolExecutor(max_workers=6) as pool:
        futures = {
            pool.submit(BATCH_2021_2320_MODULES[spec["name"]], tv): spec
            for spec in selected
        }
        for fut in as_completed(futures):
            spec = futures[fut]
            try:
                results.append(fut.result())
            except Exception as exc:  # pragma: no cover
                results.append(
                    make_result(
                        spec["module"],
                        spec["category"],
                        tv,
                        found=False,
                        error=f"Execution error: {exc}",
                    )
                )
    return results
