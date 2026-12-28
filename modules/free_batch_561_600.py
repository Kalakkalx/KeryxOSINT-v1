"""Modules 561-600: Domain, DNS, TLS, Email Auth, Cloud & Web Infrastructure OSINT.

All 40 modules are 100% free, zero-API-key checks returning the MODULE_CONTRACT.md schema:
  {"module": str, "category": str, "found": bool, "identifier": str,
   "url": str | None, "data": dict, "error": str | None}
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import ipaddress
import re
from typing import Any, Callable
from urllib.parse import quote, urlparse

try:
    from modules.free_batch_01 import (
        make_result,
        resolve_dns_records,
        safe_get,
        safe_head,
        safe_json,
        safe_xml,
    )
except ImportError:  # pragma: no cover
    from free_batch_01 import (  # type: ignore
        make_result,
        resolve_dns_records,
        safe_get,
        safe_head,
        safe_json,
        safe_xml,
    )


_DOH_URL = "https://cloudflare-dns.com/dns-query"
_DNS_TYPE_CODES: dict[str, int] = {
    "A": 1,
    "NS": 2,
    "CNAME": 5,
    "SOA": 6,
    "PTR": 12,
    "MX": 15,
    "TXT": 16,
    "AAAA": 28,
    "SRV": 33,
    "DS": 43,
    "RRSIG": 46,
    "DNSKEY": 48,
    "TLSA": 52,
    "CAA": 257,
}


def _clean_domain(value: str) -> str:
    """Normalize a domain or URL input into a lowercase bare hostname."""
    raw = (value or "").strip().lower()
    if "://" in raw:
        raw = urlparse(raw).hostname or ""
    else:
        raw = raw.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if ":" in raw and not raw.startswith("["):
            raw = raw.split(":", 1)[0]
    return raw.strip(".")


def _cloud_slug(value: str) -> str:
    """Derive a cloud-bucket-safe name from a domain, company, or keyword."""
    raw = (value or "").strip().lower()
    if "://" in raw:
        raw = urlparse(raw).hostname or raw
    if "." in raw:
        raw = raw.split(".", 1)[0]
    slug = re.sub(r"[^a-z0-9-]", "-", raw).strip("-")
    return re.sub(r"-{2,}", "-", slug)


def _strip_txt_quotes(txt: str) -> str:
    """Normalize TXT record string by joining quoted chunks and stripping outer quotes."""
    val = txt.strip()
    if '"' in val:
        parts = re.findall(r'"([^"]*)"', val)
        if parts:
            return "".join(parts)
    return val.strip('"')


def _doh_query(name: str, rtype: str, *, dnssec: bool = False) -> tuple[list[str], dict[str, Any], str | None]:
    """Query Cloudflare DoH JSON API with dnspython fallback."""
    params: dict[str, Any] = {"name": name, "type": rtype}
    if dnssec:
        params["do"] = "1"
    resp, err, _ = safe_get(
        _DOH_URL,
        params=params,
        headers={"Accept": "application/dns-json"},
        timeout=6,
    )
    if not err and resp is not None and resp.status_code == 200:
        payload, j_err = safe_json(resp)
        if not j_err and isinstance(payload, dict):
            want_code = _DNS_TYPE_CODES.get(rtype.upper())
            answers = payload.get("Answer") or []
            records: list[str] = []
            for ans in answers:
                if not isinstance(ans, dict):
                    continue
                if want_code is not None and ans.get("type") not in (want_code, None):
                    continue
                data = str(ans.get("data") or "").strip()
                if rtype.upper() == "TXT":
                    data = _strip_txt_quotes(data)
                if data and data not in records:
                    records.append(data)
            meta = {
                "status": payload.get("Status"),
                "ad": bool(payload.get("AD")),
                "tc": bool(payload.get("TC")),
            }
            return records, meta, None

    # Fallback to local dnspython resolver if DoH fails
    recs, dns_err = resolve_dns_records(name, rtype)
    if dns_err:
        return [], {}, err or dns_err
    out: list[str] = []
    for r in recs:
        txt = _strip_txt_quotes(str(r)) if rtype.upper() == "TXT" else str(r).strip()
        if txt and txt not in out:
            out.append(txt)
    return out, {}, None


def _parse_kv_tags(record: str) -> dict[str, str]:
    """Parse semicolon-delimited tag=value pairs (DMARC, BIMI, MTA-STS, TLS-RPT)."""
    tags: dict[str, str] = {}
    for part in record.split(";"):
        part = part.strip()
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    return tags


def _looks_like_html(text: str, content_type: str = "") -> bool:
    """Return True when an HTTP body appears to be an HTML page rather than a data file."""
    ct = (content_type or "").lower()
    if "text/html" in ct:
        return True
    head = (text or "").lstrip()[:256].lower()
    return head.startswith("<!doctype html") or head.startswith("<html")


# =============================================================================
# [561-570] DNS, TLS & Email Authentication
# =============================================================================

def check_bimi_dns_record(domain: str) -> dict[str, Any]:
    """Check default._bimi.<domain> TXT record for BIMI brand logo & VMC certificate."""
    module, category = "bimi_dns_record", "Email Auth"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(module, category, domain, error="Invalid domain")

    qname = f"default._bimi.{dom}"
    records, _, err = _doh_query(qname, "TXT")
    if err and not records:
        return make_result(module, category, dom, error=err)

    bimi_recs = [r for r in records if "bimi1" in r.lower() or "l=" in r.lower()]
    if not bimi_recs:
        return make_result(module, category, dom, found=False)

    tags = _parse_kv_tags(bimi_recs[0])
    return make_result(
        module,
        category,
        dom,
        found=True,
        url=f"https://cloudflare-dns.com/dns-query?name={quote(qname)}&type=TXT",
        data={
            "record_name": qname,
            "raw": bimi_recs[0],
            "version": tags.get("v"),
            "logo_url": tags.get("l"),
            "authority_vmc_url": tags.get("a"),
        },
    )


def check_mta_sts_policy(domain: str) -> dict[str, Any]:
    """Check _mta-sts.<domain> TXT record and https://mta-sts.<domain>/.well-known/mta-sts.txt."""
    module, category = "mta_sts_policy", "Email Auth"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(module, category, domain, error="Invalid domain")

    qname = f"_mta-sts.{dom}"
    txt_recs, _, dns_err = _doh_query(qname, "TXT")
    sts_txt = [r for r in txt_recs if "stsv1" in r.lower() or "id=" in r.lower()]

    policy_url = f"https://mta-sts.{dom}/.well-known/mta-sts.txt"
    resp, http_err, _ = safe_get(policy_url, timeout=6)
    policy_data: dict[str, Any] = {}
    if not http_err and resp is not None and resp.status_code == 200:
        body = resp.text or ""
        if not _looks_like_html(body, resp.headers.get("Content-Type", "")) and "version:" in body.lower():
            mx_hosts: list[str] = []
            for line in body.splitlines():
                line = line.strip()
                if ":" in line:
                    k, v = line.split(":", 1)
                    k_l = k.strip().lower()
                    v_s = v.strip()
                    if k_l == "mx":
                        mx_hosts.append(v_s)
                    elif k_l in ("version", "mode", "max_age"):
                        policy_data[k_l] = v_s
            if mx_hosts:
                policy_data["mx"] = mx_hosts

    if not sts_txt and not policy_data:
        return make_result(module, category, dom, found=False, error=dns_err if not txt_recs and dns_err else None)

    tags = _parse_kv_tags(sts_txt[0]) if sts_txt else {}
    return make_result(
        module,
        category,
        dom,
        found=True,
        url=policy_url if policy_data else f"https://cloudflare-dns.com/dns-query?name={quote(qname)}&type=TXT",
        data={
            "dns_txt": sts_txt[0] if sts_txt else None,
            "policy_id": tags.get("id"),
            "policy": policy_data,
        },
    )


def check_tls_rpt_record(domain: str) -> dict[str, Any]:
    """Check _smtp._tls.<domain> TXT record for SMTP TLS Reporting (RFC 8460)."""
    module, category = "tls_rpt_record", "Email Auth"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(module, category, domain, error="Invalid domain")

    qname = f"_smtp._tls.{dom}"
    records, _, err = _doh_query(qname, "TXT")
    if err and not records:
        return make_result(module, category, dom, error=err)

    rpt_recs = [r for r in records if "tlsrptv1" in r.lower() or "rua=" in r.lower()]
    if not rpt_recs:
        return make_result(module, category, dom, found=False)

    tags = _parse_kv_tags(rpt_recs[0])
    rua_list = [x.strip() for x in tags.get("rua", "").split(",") if x.strip()]
    return make_result(
        module,
        category,
        dom,
        found=True,
        url=f"https://cloudflare-dns.com/dns-query?name={quote(qname)}&type=TXT",
        data={
            "record_name": qname,
            "raw": rpt_recs[0],
            "version": tags.get("v"),
            "rua": rua_list,
        },
    )


def check_caa_dns_records(domain: str) -> dict[str, Any]:
    """Check CAA DNS records via DoH to identify authorized Certificate Authorities."""
    module, category = "caa_dns_records", "DNS & TLS"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(module, category, domain, error="Invalid domain")

    records, _, err = _doh_query(dom, "CAA")
    if err and not records:
        return make_result(module, category, dom, error=err)
    if not records:
        return make_result(module, category, dom, found=False)

    parsed: list[dict[str, str]] = []
    for rec in records:
        parts = rec.split(None, 2)
        if len(parts) == 3:
            parsed.append({
                "flags": parts[0],
                "tag": parts[1].lower(),
                "value": parts[2].strip('"'),
            })
        else:
            parsed.append({"raw": rec})

    return make_result(
        module,
        category,
        dom,
        found=True,
        url=f"https://cloudflare-dns.com/dns-query?name={quote(dom)}&type=CAA",
        data={"count": len(records), "records": parsed, "raw": records},
    )


def check_dane_tlsa_record(domain: str) -> dict[str, Any]:
    """Check _443._tcp.<domain> TLSA record via DoH for DANE certificate pinning."""
    module, category = "dane_tlsa_record", "DNS & TLS"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(module, category, domain, error="Invalid domain")

    qname = f"_443._tcp.{dom}"
    records, _, err = _doh_query(qname, "TLSA")
    if err and not records:
        return make_result(module, category, dom, error=err)
    if not records:
        return make_result(module, category, dom, found=False)

    parsed: list[dict[str, str]] = []
    for rec in records:
        parts = rec.split(None, 3)
        if len(parts) == 4:
            parsed.append({
                "usage": parts[0],
                "selector": parts[1],
                "matching_type": parts[2],
                "cert_data": parts[3],
            })
        else:
            parsed.append({"raw": rec})

    return make_result(
        module,
        category,
        dom,
        found=True,
        url=f"https://cloudflare-dns.com/dns-query?name={quote(qname)}&type=TLSA",
        data={"record_name": qname, "count": len(records), "records": parsed},
    )


def check_dnssec_ds_dnskey(domain: str) -> dict[str, Any]:
    """Check DS and DNSKEY records via DoH to verify DNSSEC deployment."""
    module, category = "dnssec_ds_dnskey", "DNS & TLS"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(module, category, domain, error="Invalid domain")

    ds_recs, ds_meta, ds_err = _doh_query(dom, "DS", dnssec=True)
    key_recs, key_meta, key_err = _doh_query(dom, "DNSKEY", dnssec=True)

    if ds_err and key_err and not ds_recs and not key_recs:
        return make_result(module, category, dom, error=ds_err)

    ad_validated = bool(ds_meta.get("ad") or key_meta.get("ad"))
    if not ds_recs and not key_recs and not ad_validated:
        return make_result(module, category, dom, found=False)

    return make_result(
        module,
        category,
        dom,
        found=True,
        url=f"https://cloudflare-dns.com/dns-query?name={quote(dom)}&type=DS",
        data={
            "dnssec_enabled": True,
            "ad_authenticated": ad_validated,
            "ds_count": len(ds_recs),
            "ds_records": ds_recs[:10],
            "dnskey_count": len(key_recs),
            "dnskey_records": key_recs[:10],
        },
    )


def check_ptr_reverse_dns(ip: str) -> dict[str, Any]:
    """Perform PTR reverse DNS lookup for an IPv4/IPv6 address via DoH."""
    module, category = "ptr_reverse_dns", "DNS & TLS"
    raw_ip = (ip or "").strip()
    try:
        ip_obj = ipaddress.ip_address(raw_ip)
    except ValueError:
        return make_result(module, category, raw_ip, error="Invalid IP address")

    rev_name = ip_obj.reverse_pointer
    records, _, err = _doh_query(rev_name, "PTR")
    if err and not records:
        return make_result(module, category, raw_ip, error=err)
    if not records:
        return make_result(module, category, raw_ip, found=False)

    hostnames = [r.rstrip(".") for r in records]
    return make_result(
        module,
        category,
        raw_ip,
        found=True,
        url=f"https://cloudflare-dns.com/dns-query?name={quote(rev_name)}&type=PTR",
        data={"reverse_pointer": rev_name, "ptr_hostnames": hostnames},
    )


def check_spf_lookup_complexity(domain: str) -> dict[str, Any]:
    """Analyze SPF TXT record for include/redirect mechanisms and RFC 7208 10-lookup limit."""
    module, category = "spf_lookup_complexity", "Email Auth"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(module, category, domain, error="Invalid domain")

    records, _, err = _doh_query(dom, "TXT")
    if err and not records:
        return make_result(module, category, dom, error=err)

    spf_recs = [r for r in records if r.lower().startswith("v=spf1")]
    if not spf_recs:
        return make_result(module, category, dom, found=False)

    spf = spf_recs[0]
    tokens = spf.split()
    includes: list[str] = []
    redirects: list[str] = []
    lookup_mechanisms: list[str] = []
    all_qualifier = None

    for tok in tokens[1:]:
        low = tok.lower().lstrip("+-~?")
        if low.startswith("include:"):
            includes.append(tok.split(":", 1)[1])
            lookup_mechanisms.append(tok)
        elif low.startswith("redirect="):
            redirects.append(tok.split("=", 1)[1])
            lookup_mechanisms.append(tok)
        elif low == "a" or low.startswith(("a:", "a/")):
            lookup_mechanisms.append(tok)
        elif low == "mx" or low.startswith(("mx:", "mx/")):
            lookup_mechanisms.append(tok)
        elif low == "ptr" or low.startswith("ptr:"):
            lookup_mechanisms.append(tok)
        elif low.startswith("exists:"):
            lookup_mechanisms.append(tok)
        elif low == "all":
            all_qualifier = tok

    return make_result(
        module,
        category,
        dom,
        found=True,
        url=f"https://cloudflare-dns.com/dns-query?name={quote(dom)}&type=TXT",
        data={
            "raw": spf,
            "direct_dns_lookups": len(lookup_mechanisms),
            "exceeds_rfc7208_limit": len(lookup_mechanisms) > 10,
            "includes": includes,
            "redirects": redirects,
            "all_policy": all_qualifier,
            "lookup_mechanisms": lookup_mechanisms,
        },
    )


def check_dmarc_policy_audit(domain: str) -> dict[str, Any]:
    """Audit _dmarc.<domain> TXT policy (p=, sp=, pct=, rua=, ruf=, adkim=, aspf=)."""
    module, category = "dmarc_policy_audit", "Email Auth"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(module, category, domain, error="Invalid domain")

    qname = f"_dmarc.{dom}"
    records, _, err = _doh_query(qname, "TXT")
    if err and not records:
        return make_result(module, category, dom, error=err)

    dmarc_recs = [r for r in records if "dmarc1" in r.lower()]
    if not dmarc_recs:
        return make_result(module, category, dom, found=False)

    tags = _parse_kv_tags(dmarc_recs[0])
    policy = tags.get("p", "").lower()
    enforced = policy in ("quarantine", "reject")
    return make_result(
        module,
        category,
        dom,
        found=True,
        url=f"https://cloudflare-dns.com/dns-query?name={quote(qname)}&type=TXT",
        data={
            "record_name": qname,
            "raw": dmarc_recs[0],
            "p": policy or None,
            "sp": tags.get("sp"),
            "pct": tags.get("pct", "100"),
            "rua": [x.strip() for x in tags.get("rua", "").split(",") if x.strip()],
            "ruf": [x.strip() for x in tags.get("ruf", "").split(",") if x.strip()],
            "adkim": tags.get("adkim", "r"),
            "aspf": tags.get("aspf", "r"),
            "enforced": enforced,
        },
    )


def check_dkim_common_selectors(domain: str) -> dict[str, Any]:
    """Probe common DKIM selectors (google, selector1, selector2, default, k1, s1, mail)."""
    module, category = "dkim_common_selectors", "Email Auth"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(module, category, domain, error="Invalid domain")

    selectors = ("google", "selector1", "selector2", "default", "k1", "s1", "mail")
    found_selectors: list[dict[str, str]] = []

    def _probe(sel: str) -> dict[str, str] | None:
        qname = f"{sel}._domainkey.{dom}"
        recs, _, _ = _doh_query(qname, "TXT")
        for r in recs:
            low = r.lower()
            if "dkim1" in low or "p=" in low or "k=" in low:
                return {"selector": sel, "record_name": qname, "txt_preview": r[:200]}
        return None

    with ThreadPoolExecutor(max_workers=4) as pool:
        for res in pool.map(_probe, selectors):
            if res is not None:
                found_selectors.append(res)

    if not found_selectors:
        return make_result(module, category, dom, found=False)

    return make_result(
        module,
        category,
        dom,
        found=True,
        url=f"https://cloudflare-dns.com/dns-query?name={quote(found_selectors[0]['record_name'])}&type=TXT",
        data={
            "probed_selectors": list(selectors),
            "found_count": len(found_selectors),
            "selectors": found_selectors,
        },
    )


# =============================================================================
# [571-579] Web Reconnaissance & .well-known Discovery
# =============================================================================

def check_robots_txt_intel(domain: str) -> dict[str, Any]:
    """Fetch https://<domain>/robots.txt and extract Disallow, Allow, and Sitemap paths."""
    module, category = "robots_txt_intel", "Web Recon"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(module, category, domain, error="Invalid domain")

    url = f"https://{dom}/robots.txt"
    resp, err, _ = safe_get(url, timeout=8)
    if err or resp is None:
        return make_result(module, category, dom, error=err or "Request failed")
    if resp.status_code != 200:
        return make_result(module, category, dom, found=False)

    body = resp.text or ""
    if _looks_like_html(body, resp.headers.get("Content-Type", "")):
        return make_result(module, category, dom, found=False)

    disallows: list[str] = []
    allows: list[str] = []
    sitemaps: list[str] = []
    user_agents: list[str] = []

    for raw_line in body.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        k = key.strip().lower()
        v = val.strip()
        if k == "disallow" and v and v not in disallows:
            disallows.append(v)
        elif k == "allow" and v and v not in allows:
            allows.append(v)
        elif k == "sitemap" and v and v not in sitemaps:
            sitemaps.append(v)
        elif k == "user-agent" and v and v not in user_agents:
            user_agents.append(v)

    if not (disallows or allows or sitemaps or user_agents):
        return make_result(module, category, dom, found=False)

    return make_result(
        module,
        category,
        dom,
        found=True,
        url=url,
        data={
            "user_agents": user_agents[:15],
            "disallow_count": len(disallows),
            "disallow_sample": disallows[:30],
            "allow_count": len(allows),
            "sitemaps": sitemaps[:15],
        },
    )


def check_sitemap_xml_intel(domain: str) -> dict[str, Any]:
    """Fetch https://<domain>/sitemap.xml and count/sample indexed URLs."""
    module, category = "sitemap_xml_intel", "Web Recon"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(module, category, domain, error="Invalid domain")

    url = f"https://{dom}/sitemap.xml"
    resp, err, _ = safe_get(url, timeout=8)
    if err or resp is None:
        return make_result(module, category, dom, error=err or "Request failed")
    if resp.status_code != 200:
        return make_result(module, category, dom, found=False)

    body = resp.text or ""
    if _looks_like_html(body, resp.headers.get("Content-Type", "")):
        return make_result(module, category, dom, found=False)

    locs: list[str] = []
    is_index = False
    root, xml_err = safe_xml(body.encode("utf-8", errors="ignore"))
    if not xml_err and root is not None:
        is_index = root.tag.lower().endswith("sitemapindex")
        for elem in root.iter():
            if elem.tag.lower().endswith("loc") and elem.text:
                locs.append(elem.text.strip())
    else:
        locs = [m.strip() for m in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", body, re.IGNORECASE)]
        is_index = "<sitemapindex" in body.lower()

    if not locs:
        return make_result(module, category, dom, found=False)

    return make_result(
        module,
        category,
        dom,
        found=True,
        url=url,
        data={
            "is_sitemap_index": is_index,
            "url_count": len(locs),
            "sample_urls": locs[:15],
        },
    )


def check_security_txt_rfc9116(domain: str) -> dict[str, Any]:
    """Check RFC 9116 security.txt at /.well-known/security.txt and /security.txt."""
    module, category = "security_txt_rfc9116", "Web Recon"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(module, category, domain, error="Invalid domain")

    rfc_keys = ("contact", "expires", "encryption", "acknowledgments", "preferred-languages", "canonical", "policy", "hiring")
    last_err: str | None = None

    for path in ("/.well-known/security.txt", "/security.txt"):
        url = f"https://{dom}{path}"
        resp, err, _ = safe_get(url, timeout=8)
        if err or resp is None:
            last_err = err
            continue
        if resp.status_code != 200:
            continue
        body = resp.text or ""
        if _looks_like_html(body, resp.headers.get("Content-Type", "")):
            continue

        fields: dict[str, list[str]] = {}
        for line in body.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or ":" not in line:
                continue
            k, v = line.split(":", 1)
            k_l = k.strip().lower()
            if k_l in rfc_keys:
                fields.setdefault(k_l, []).append(v.strip())

        if fields:
            return make_result(
                module,
                category,
                dom,
                found=True,
                url=url,
                data={
                    "path": path,
                    "signed_pgp": "-----BEGIN PGP SIGNED MESSAGE-----" in body,
                    "fields": fields,
                },
            )

    return make_result(module, category, dom, found=False, error=last_err if last_err else None)


def check_humans_txt_file(domain: str) -> dict[str, Any]:
    """Check https://<domain>/humans.txt for team, technology, and attribution intel."""
    module, category = "humans_txt_file", "Web Recon"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(module, category, domain, error="Invalid domain")

    url = f"https://{dom}/humans.txt"
    resp, err, _ = safe_get(url, timeout=8)
    if err or resp is None:
        return make_result(module, category, dom, error=err or "Request failed")
    if resp.status_code != 200:
        return make_result(module, category, dom, found=False)

    body = (resp.text or "").strip()
    if not body or _looks_like_html(body, resp.headers.get("Content-Type", "")):
        return make_result(module, category, dom, found=False)

    lines = [ln.strip() for ln in body.splitlines() if ln.strip()]
    return make_result(
        module,
        category,
        dom,
        found=True,
        url=url,
        data={
            "line_count": len(lines),
            "preview": "\n".join(lines[:25])[:1200],
        },
    )


def check_ads_txt_publishers(domain: str) -> dict[str, Any]:
    """Check /ads.txt and /app-ads.txt for programmatic ad-exchange publisher IDs."""
    module, category = "ads_txt_publishers", "Web Recon"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(module, category, domain, error="Invalid domain")

    found_files: list[dict[str, Any]] = []
    exchanges: set[str] = set()
    last_err: str | None = None

    for path in ("/ads.txt", "/app-ads.txt"):
        url = f"https://{dom}{path}"
        resp, err, _ = safe_get(url, timeout=8)
        if err or resp is None:
            last_err = err
            continue
        if resp.status_code != 200:
            continue
        body = resp.text or ""
        if _looks_like_html(body, resp.headers.get("Content-Type", "")):
            continue

        entries: list[str] = []
        for raw_line in body.splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if not line or "," not in line:
                continue
            parts = [p.strip() for p in line.split(",")]
            if len(parts) >= 3 and "." in parts[0]:
                exchanges.add(parts[0].lower())
                entries.append(line)

        if entries:
            found_files.append({
                "path": path,
                "url": url,
                "entry_count": len(entries),
                "sample": entries[:15],
            })

    if not found_files:
        return make_result(module, category, dom, found=False, error=last_err if last_err else None)

    return make_result(
        module,
        category,
        dom,
        found=True,
        url=found_files[0]["url"],
        data={
            "files": found_files,
            "unique_exchanges": sorted(exchanges)[:30],
            "exchange_count": len(exchanges),
        },
    )


def check_wellknown_openid_config(domain: str) -> dict[str, Any]:
    """Check https://<domain>/.well-known/openid-configuration for OIDC/SSO metadata."""
    module, category = "wellknown_openid_config", "Web Recon"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(module, category, domain, error="Invalid domain")

    url = f"https://{dom}/.well-known/openid-configuration"
    resp, err, _ = safe_get(url, timeout=8)
    if err or resp is None:
        return make_result(module, category, dom, error=err or "Request failed")
    if resp.status_code != 200:
        return make_result(module, category, dom, found=False)

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, dom, found=False)

    if not (payload.get("issuer") or payload.get("authorization_endpoint") or payload.get("jwks_uri")):
        return make_result(module, category, dom, found=False)

    return make_result(
        module,
        category,
        dom,
        found=True,
        url=url,
        data={
            "issuer": payload.get("issuer"),
            "authorization_endpoint": payload.get("authorization_endpoint"),
            "token_endpoint": payload.get("token_endpoint"),
            "jwks_uri": payload.get("jwks_uri"),
            "scopes_supported": (payload.get("scopes_supported") or [])[:20],
            "response_types_supported": (payload.get("response_types_supported") or [])[:15],
        },
    )


def check_wellknown_assetlinks(domain: str) -> dict[str, Any]:
    """Check https://<domain>/.well-known/assetlinks.json for linked Android apps."""
    module, category = "wellknown_assetlinks", "Web Recon"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(module, category, domain, error="Invalid domain")

    url = f"https://{dom}/.well-known/assetlinks.json"
    resp, err, _ = safe_get(url, timeout=8)
    if err or resp is None:
        return make_result(module, category, dom, error=err or "Request failed")
    if resp.status_code != 200:
        return make_result(module, category, dom, found=False)

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, list) or not payload:
        return make_result(module, category, dom, found=False)

    apps: list[dict[str, Any]] = []
    for item in payload:
        if not isinstance(item, dict):
            continue
        target = item.get("target") or {}
        if isinstance(target, dict) and (target.get("package_name") or target.get("namespace")):
            apps.append({
                "namespace": target.get("namespace"),
                "package_name": target.get("package_name"),
                "sha256_cert_fingerprints": target.get("sha256_cert_fingerprints"),
                "relation": item.get("relation"),
            })

    if not apps:
        return make_result(module, category, dom, found=False)

    return make_result(
        module,
        category,
        dom,
        found=True,
        url=url,
        data={"app_count": len(apps), "android_apps": apps[:20]},
    )


def check_wellknown_apple_app_site(domain: str) -> dict[str, Any]:
    """Check https://<domain>/.well-known/apple-app-site-association for linked iOS apps."""
    module, category = "wellknown_apple_app_site", "Web Recon"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(module, category, domain, error="Invalid domain")

    last_err: str | None = None
    for path in ("/.well-known/apple-app-site-association", "/apple-app-site-association"):
        url = f"https://{dom}{path}"
        resp, err, _ = safe_get(url, timeout=8)
        if err or resp is None:
            last_err = err
            continue
        if resp.status_code != 200:
            continue
        payload, j_err = safe_json(resp)
        if j_err or not isinstance(payload, dict):
            continue

        keys = [k for k in ("applinks", "webcredentials", "activitycontinuation", "appclips") if k in payload]
        if not keys:
            continue

        app_ids: list[str] = []
        applinks = payload.get("applinks")
        if isinstance(applinks, dict):
            for detail in applinks.get("details") or []:
                if not isinstance(detail, dict):
                    continue
                if detail.get("appID"):
                    app_ids.append(str(detail["appID"]))
                for aid in detail.get("appIDs") or []:
                    if str(aid) not in app_ids:
                        app_ids.append(str(aid))

        return make_result(
            module,
            category,
            dom,
            found=True,
            url=url,
            data={"sections": keys, "app_ids": app_ids[:25]},
        )

    return make_result(module, category, dom, found=False, error=last_err if last_err else None)


def check_wellknown_webfinger(domain: str) -> dict[str, Any]:
    """Check https://<domain>/.well-known/webfinger for RFC 7033 WebFinger discovery."""
    module, category = "wellknown_webfinger", "Web Recon"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(module, category, domain, error="Invalid domain")

    last_err: str | None = None
    for res_uri in (f"acct:admin@{dom}", f"https://{dom}"):
        url = f"https://{dom}/.well-known/webfinger?resource={quote(res_uri)}"
        resp, err, _ = safe_get(url, timeout=8)
        if err or resp is None:
            last_err = err
            continue
        if resp.status_code != 200:
            continue
        payload, j_err = safe_json(resp)
        if j_err or not isinstance(payload, dict):
            continue
        if payload.get("subject") or payload.get("links"):
            return make_result(
                module,
                category,
                dom,
                found=True,
                url=url,
                data={
                    "subject": payload.get("subject"),
                    "aliases": (payload.get("aliases") or [])[:10],
                    "links": (payload.get("links") or [])[:10],
                },
            )

    return make_result(module, category, dom, found=False, error=last_err if last_err else None)


# =============================================================================
# [580-584] HTTP Security & Infrastructure Headers
# =============================================================================

def check_hsts_preload_headers(domain: str) -> dict[str, Any]:
    """Inspect Strict-Transport-Security header for max-age, includeSubDomains, and preload."""
    module, category = "hsts_preload_headers", "HTTP Headers"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(module, category, domain, error="Invalid domain")

    url = f"https://{dom}"
    resp, err, _ = safe_get(url, timeout=8)
    if err or resp is None:
        return make_result(module, category, dom, error=err or "Request failed")

    hsts = resp.headers.get("Strict-Transport-Security")
    if not hsts:
        return make_result(module, category, dom, found=False)

    low = hsts.lower()
    m_age = re.search(r"max-age\s*=\s*(\d+)", low)
    max_age = int(m_age.group(1)) if m_age else 0
    include_sub = "includesubdomains" in low
    preload = "preload" in low

    return make_result(
        module,
        category,
        dom,
        found=True,
        url=resp.url or url,
        data={
            "raw": hsts,
            "max_age": max_age,
            "include_subdomains": include_sub,
            "preload": preload,
            "preload_eligible": max_age >= 31536000 and include_sub and preload,
        },
    )


def check_csp_header_audit(domain: str) -> dict[str, Any]:
    """Audit Content-Security-Policy header and extract external allowed origins."""
    module, category = "csp_header_audit", "HTTP Headers"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(module, category, domain, error="Invalid domain")

    url = f"https://{dom}"
    resp, err, _ = safe_get(url, timeout=8)
    if err or resp is None:
        return make_result(module, category, dom, error=err or "Request failed")

    csp = resp.headers.get("Content-Security-Policy")
    csp_ro = resp.headers.get("Content-Security-Policy-Report-Only")
    active_csp = csp or csp_ro
    if not active_csp:
        return make_result(module, category, dom, found=False)

    directives: dict[str, list[str]] = {}
    external_origins: list[str] = []
    for part in active_csp.split(";"):
        tokens = part.strip().split()
        if not tokens:
            continue
        d_name = tokens[0].lower()
        d_vals = tokens[1:]
        directives[d_name] = d_vals
        for val in d_vals:
            if "://" in val or ("." in val and not val.startswith("'")):
                if val not in external_origins:
                    external_origins.append(val)

    low_csp = active_csp.lower()
    return make_result(
        module,
        category,
        dom,
        found=True,
        url=resp.url or url,
        data={
            "report_only": bool(not csp and csp_ro),
            "directive_count": len(directives),
            "external_origins": external_origins[:40],
            "has_unsafe_inline": "'unsafe-inline'" in low_csp,
            "has_unsafe_eval": "'unsafe-eval'" in low_csp,
            "raw_preview": active_csp[:600],
        },
    )


def check_cors_header_check(domain: str) -> dict[str, Any]:
    """Check Access-Control-Allow-Origin / Credentials using a probe Origin header."""
    module, category = "cors_header_check", "HTTP Headers"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(module, category, domain, error="Invalid domain")

    probe_origin = "https://evil.example.com"
    url = f"https://{dom}"
    resp, err, _ = safe_get(url, headers={"Origin": probe_origin}, timeout=8)
    if err or resp is None:
        return make_result(module, category, dom, error=err or "Request failed")

    acao = resp.headers.get("Access-Control-Allow-Origin")
    acac = resp.headers.get("Access-Control-Allow-Credentials")
    acam = resp.headers.get("Access-Control-Allow-Methods")
    if not (acao or acac or acam):
        return make_result(module, category, dom, found=False)

    return make_result(
        module,
        category,
        dom,
        found=True,
        url=resp.url or url,
        data={
            "access_control_allow_origin": acao,
            "access_control_allow_credentials": acac,
            "access_control_allow_methods": acam,
            "wildcard_origin": acao == "*",
            "reflects_arbitrary_origin": acao == probe_origin,
            "vary": resp.headers.get("Vary"),
        },
    )


def check_server_tech_headers(domain: str) -> dict[str, Any]:
    """Extract Server, X-Powered-By, X-Generator, Via, CF-Ray, X-Vercel-Id, X-Served-By."""
    module, category = "server_tech_headers", "HTTP Headers"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(module, category, domain, error="Invalid domain")

    url = f"https://{dom}"
    resp, err, _ = safe_get(url, timeout=8)
    if err or resp is None:
        return make_result(module, category, dom, error=err or "Request failed")

    target_headers = (
        "Server",
        "X-Powered-By",
        "X-Generator",
        "Via",
        "CF-Ray",
        "X-Vercel-Id",
        "X-Served-By",
        "X-Cache",
        "X-Amz-Cf-Id",
        "X-AspNet-Version",
    )
    extracted = {h: resp.headers[h] for h in target_headers if resp.headers.get(h)}
    if not extracted:
        return make_result(module, category, dom, found=False)

    return make_result(
        module,
        category,
        dom,
        found=True,
        url=resp.url or url,
        data={"http_status": resp.status_code, "headers": extracted},
    )


def check_http_alt_svc_h3(domain: str) -> dict[str, Any]:
    """Check Alt-Svc HTTP response header for HTTP/3 (h3) and QUIC support."""
    module, category = "http_alt_svc_h3", "HTTP Headers"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(module, category, domain, error="Invalid domain")

    url = f"https://{dom}"
    resp, err, _ = safe_get(url, timeout=8)
    if err or resp is None:
        return make_result(module, category, dom, error=err or "Request failed")

    alt_svc = resp.headers.get("Alt-Svc")
    if not alt_svc:
        return make_result(module, category, dom, found=False)

    low = alt_svc.lower()
    supports_h3 = any(tok in low for tok in ("h3=", "h3-", "quic"))
    return make_result(
        module,
        category,
        dom,
        found=True,
        url=resp.url or url,
        data={"alt_svc": alt_svc, "http3_quic_advertised": supports_h3},
    )


# =============================================================================
# [585-588] Cloud Storage, Firebase & Hosting Fingerprinting
# =============================================================================

def check_cloud_s3_bucket_probe(target: str) -> dict[str, Any]:
    """Probe AWS S3 bucket URLs derived from domain/name for public listing or existence."""
    module, category = "cloud_s3_bucket_probe", "Cloud Infrastructure"
    dom = _clean_domain(target)
    slug = _cloud_slug(target)
    candidates: list[str] = []
    for c in (dom, slug):
        if c and c not in candidates:
            candidates.append(c)
    if not candidates:
        return make_result(module, category, target, error="Invalid target")

    last_err: str | None = None
    for name in candidates:
        url = f"https://{name}.s3.amazonaws.com"
        resp, err, _ = safe_get(url, timeout=8)
        if err or resp is None:
            last_err = err
            continue
        body = resp.text or ""
        if resp.status_code == 200 and "<ListBucketResult" in body:
            keys = re.findall(r"<Key>([^<]+)</Key>", body)[:20]
            return make_result(
                module,
                category,
                target,
                found=True,
                url=url,
                data={"bucket": name, "access": "public_listable", "sample_keys": keys},
            )
        if resp.status_code == 403 and "AccessDenied" in body:
            return make_result(
                module,
                category,
                target,
                found=True,
                url=url,
                data={"bucket": name, "access": "exists_private_403"},
            )

    return make_result(module, category, target, found=False, error=last_err if last_err else None)


def check_cloud_gcs_bucket_probe(target: str) -> dict[str, Any]:
    """Probe Google Cloud Storage bucket URLs for public listing or existence."""
    module, category = "cloud_gcs_bucket_probe", "Cloud Infrastructure"
    dom = _clean_domain(target)
    slug = _cloud_slug(target)
    candidates: list[str] = []
    for c in (dom, slug):
        if c and c not in candidates:
            candidates.append(c)
    if not candidates:
        return make_result(module, category, target, error="Invalid target")

    last_err: str | None = None
    for name in candidates:
        url = f"https://storage.googleapis.com/{quote(name)}/"
        resp, err, _ = safe_get(url, timeout=8)
        if err or resp is None:
            last_err = err
            continue
        body = resp.text or ""
        if resp.status_code == 200 and "<ListBucketResult" in body:
            keys = re.findall(r"<Key>([^<]+)</Key>", body)[:20]
            return make_result(
                module,
                category,
                target,
                found=True,
                url=url,
                data={"bucket": name, "access": "public_listable", "sample_keys": keys},
            )
        if resp.status_code == 403:
            return make_result(
                module,
                category,
                target,
                found=True,
                url=url,
                data={"bucket": name, "access": "exists_private_403"},
            )

    return make_result(module, category, target, found=False, error=last_err if last_err else None)


def check_firebase_rtdb_open(target: str) -> dict[str, Any]:
    """Probe Firebase Realtime Database endpoints for open/locked RTDB instances."""
    module, category = "firebase_rtdb_open", "Cloud Infrastructure"
    slug = _cloud_slug(target)
    if not slug:
        return make_result(module, category, target, error="Invalid target")

    urls = (
        f"https://{slug}-default-rtdb.firebaseio.com/.json?shallow=true",
        f"https://{slug}.firebaseio.com/.json?shallow=true",
    )
    last_err: str | None = None
    for url in urls:
        resp, err, _ = safe_get(url, timeout=8)
        if err or resp is None:
            last_err = err
            continue
        if resp.status_code == 200:
            payload, j_err = safe_json(resp)
            if not j_err and payload is not None:
                keys = list(payload.keys())[:25] if isinstance(payload, dict) else []
                return make_result(
                    module,
                    category,
                    target,
                    found=True,
                    url=url,
                    data={"open_access": True, "top_level_keys": keys},
                )
        elif resp.status_code == 401:
            return make_result(
                module,
                category,
                target,
                found=True,
                url=url,
                data={"open_access": False, "status": "exists_permission_denied"},
            )

    return make_result(module, category, target, found=False, error=last_err if last_err else None)


def check_hosting_cname_fingerprint(domain: str) -> dict[str, Any]:
    """Check CNAME records on apex & www for Vercel, Netlify, GitHub Pages, Heroku, Shopify, Fastly, CloudFront."""
    module, category = "hosting_cname_fingerprint", "Cloud Infrastructure"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(module, category, domain, error="Invalid domain")

    provider_suffixes: tuple[tuple[str, str], ...] = (
        ("vercel-dns.com", "Vercel"),
        ("vercel.app", "Vercel"),
        ("netlify.app", "Netlify"),
        ("netlifyglobalcdn.com", "Netlify"),
        ("github.io", "GitHub Pages"),
        ("herokuapp.com", "Heroku"),
        ("herokudns.com", "Heroku"),
        ("myshopify.com", "Shopify"),
        ("fastly.net", "Fastly"),
        ("cloudfront.net", "AWS CloudFront"),
        ("azurewebsites.net", "Azure App Service"),
        ("azureedge.net", "Azure CDN"),
        ("pages.dev", "Cloudflare Pages"),
        ("onrender.com", "Render"),
        ("fly.dev", "Fly.io"),
        ("wpengine.com", "WP Engine"),
        ("pantheonsite.io", "Pantheon"),
    )

    matches: list[dict[str, str]] = []
    for host in (dom, f"www.{dom}"):
        recs, _, _ = _doh_query(host, "CNAME")
        for cname in recs:
            clean_c = cname.rstrip(".").lower()
            provider = "Unknown"
            for suffix, label in provider_suffixes:
                if clean_c == suffix or clean_c.endswith(f".{suffix}"):
                    provider = label
                    break
            matches.append({"host": host, "cname": clean_c, "provider": provider})

    if not matches:
        return make_result(module, category, dom, found=False)

    return make_result(
        module,
        category,
        dom,
        found=True,
        url=f"https://cloudflare-dns.com/dns-query?name={quote(matches[0]['host'])}&type=CNAME",
        data={"cnames": matches},
    )


# =============================================================================
# [589-594] CMS, Ecommerce & Exposed Manifests
# =============================================================================

def check_wordpress_wpjson_users(domain: str) -> dict[str, Any]:
    """Check https://<domain>/wp-json/wp/v2/users for exposed WordPress author accounts."""
    module, category = "wordpress_wpjson_users", "CMS & Tech"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(module, category, domain, error="Invalid domain")

    url = f"https://{dom}/wp-json/wp/v2/users"
    resp, err, _ = safe_get(url, timeout=8)
    if err or resp is None:
        return make_result(module, category, dom, error=err or "Request failed")
    if resp.status_code != 200:
        return make_result(module, category, dom, found=False)

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, list) or not payload:
        return make_result(module, category, dom, found=False)

    users = [
        {"id": u.get("id"), "name": u.get("name"), "slug": u.get("slug")}
        for u in payload[:25]
        if isinstance(u, dict) and (u.get("slug") or u.get("name"))
    ]
    if not users:
        return make_result(module, category, dom, found=False)

    return make_result(
        module,
        category,
        dom,
        found=True,
        url=url,
        data={"user_count": len(users), "users": users},
    )


def check_wordpress_readme_version(domain: str) -> dict[str, Any]:
    """Probe WordPress /readme.html and /wp-login.php for WordPress presence and version."""
    module, category = "wordpress_readme_version", "CMS & Tech"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(module, category, domain, error="Invalid domain")

    readme_url = f"https://{dom}/readme.html"
    resp, err, _ = safe_get(readme_url, timeout=8)
    if not err and resp is not None and resp.status_code == 200:
        body = resp.text or ""
        if "wordpress" in body.lower():
            m_ver = re.search(r"Version\s+([0-9]+(?:\.[0-9]+)+)", body, re.IGNORECASE)
            return make_result(
                module,
                category,
                dom,
                found=True,
                url=readme_url,
                data={"endpoint": "/readme.html", "version": m_ver.group(1) if m_ver else None},
            )

    login_url = f"https://{dom}/wp-login.php"
    resp2, err2, _ = safe_get(login_url, timeout=8)
    if not err2 and resp2 is not None and resp2.status_code == 200:
        body2 = resp2.text or ""
        if "wp-submit" in body2 or "user_login" in body2:
            return make_result(
                module,
                category,
                dom,
                found=True,
                url=login_url,
                data={"endpoint": "/wp-login.php", "wp_login_exposed": True},
            )

    if err and err2:
        return make_result(module, category, dom, error=err)
    return make_result(module, category, dom, found=False)


def check_ghost_public_api(domain: str) -> dict[str, Any]:
    """Detect Ghost CMS via /ghost/api/content/ endpoint or meta generator tag."""
    module, category = "ghost_public_api", "CMS & Tech"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(module, category, domain, error="Invalid domain")

    api_url = f"https://{dom}/ghost/api/content/posts/"
    resp, err, _ = safe_get(api_url, timeout=8)
    if not err and resp is not None:
        payload, j_err = safe_json(resp)
        if not j_err and isinstance(payload, dict):
            if "posts" in payload or any(
                "contentapikey" in str(e).lower() or "ghost" in str(e).lower()
                for e in (payload.get("errors") or [])
            ):
                return make_result(
                    module,
                    category,
                    dom,
                    found=True,
                    url=api_url,
                    data={"ghost_api_detected": True, "http_status": resp.status_code},
                )

    home_url = f"https://{dom}"
    resp_h, err_h, _ = safe_get(home_url, timeout=8)
    if not err_h and resp_h is not None and resp_h.status_code == 200:
        m_gen = re.search(
            r'<meta[^>]+name=["\']generator["\'][^>]+content=["\'](Ghost[^"\']*)["\']',
            resp_h.text or "",
            re.IGNORECASE,
        )
        if m_gen:
            return make_result(
                module,
                category,
                dom,
                found=True,
                url=home_url,
                data={"ghost_api_detected": False, "generator": m_gen.group(1)},
            )

    if err and err_h:
        return make_result(module, category, dom, error=err)
    return make_result(module, category, dom, found=False)


def check_drupal_changelog(domain: str) -> dict[str, Any]:
    """Check /CHANGELOG.txt and /core/CHANGELOG.txt for exposed Drupal version."""
    module, category = "drupal_changelog", "CMS & Tech"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(module, category, domain, error="Invalid domain")

    last_err: str | None = None
    for path in ("/CHANGELOG.txt", "/core/CHANGELOG.txt"):
        url = f"https://{dom}{path}"
        resp, err, _ = safe_get(url, timeout=8)
        if err or resp is None:
            last_err = err
            continue
        if resp.status_code != 200:
            continue
        body = resp.text or ""
        m_ver = re.search(r"Drupal\s+([0-9]+(?:\.[0-9]+)+)", body)
        if m_ver:
            return make_result(
                module,
                category,
                dom,
                found=True,
                url=url,
                data={"path": path, "drupal_version": m_ver.group(1)},
            )

    return make_result(module, category, dom, found=False, error=last_err if last_err else None)


def check_shopify_products_json(domain: str) -> dict[str, Any]:
    """Check https://<domain>/products.json?limit=5 for Shopify storefront catalog."""
    module, category = "shopify_products_json", "CMS & Tech"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(module, category, domain, error="Invalid domain")

    url = f"https://{dom}/products.json?limit=5"
    resp, err, _ = safe_get(url, timeout=8)
    if err or resp is None:
        return make_result(module, category, dom, error=err or "Request failed")
    if resp.status_code != 200:
        return make_result(module, category, dom, found=False)

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, dom, found=False)

    products = payload.get("products")
    if not isinstance(products, list) or not products:
        return make_result(module, category, dom, found=False)

    sample = [
        {
            "title": p.get("title"),
            "handle": p.get("handle"),
            "vendor": p.get("vendor"),
            "product_type": p.get("product_type"),
        }
        for p in products[:5]
        if isinstance(p, dict)
    ]
    if not sample:
        return make_result(module, category, dom, found=False)

    return make_result(
        module,
        category,
        dom,
        found=True,
        url=url,
        data={"shopify_storefront": True, "sample_products": sample},
    )


def check_exposed_pkg_manifests(domain: str) -> dict[str, Any]:
    """Probe /package.json, /composer.json, and /requirements.txt on <domain>."""
    module, category = "exposed_pkg_manifests", "Web Recon"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(module, category, domain, error="Invalid domain")

    exposed: list[dict[str, Any]] = []
    last_err: str | None = None

    for path in ("/package.json", "/composer.json"):
        url = f"https://{dom}{path}"
        resp, err, _ = safe_get(url, timeout=8)
        if err or resp is None:
            last_err = err
            continue
        if resp.status_code == 200:
            payload, j_err = safe_json(resp)
            if not j_err and isinstance(payload, dict) and any(
                k in payload for k in ("name", "dependencies", "devDependencies", "require", "version")
            ):
                exposed.append({
                    "path": path,
                    "url": url,
                    "name": payload.get("name"),
                    "version": payload.get("version"),
                })

    req_url = f"https://{dom}/requirements.txt"
    resp_r, err_r, _ = safe_get(req_url, timeout=8)
    if err_r:
        last_err = err_r
    elif resp_r is not None and resp_r.status_code == 200:
        body = resp_r.text or ""
        if not _looks_like_html(body, resp_r.headers.get("Content-Type", "")):
            pkgs = [
                ln.strip()
                for ln in body.splitlines()
                if ln.strip() and not ln.strip().startswith("#") and re.match(r"^[A-Za-z0-9_.-]+(?:==|>=|<=|~=)", ln.strip())
            ]
            if pkgs:
                exposed.append({
                    "path": "/requirements.txt",
                    "url": req_url,
                    "package_count": len(pkgs),
                    "sample": pkgs[:15],
                })

    if not exposed:
        return make_result(module, category, dom, found=False, error=last_err if last_err else None)

    return make_result(
        module,
        category,
        dom,
        found=True,
        url=exposed[0]["url"],
        data={"exposed_count": len(exposed), "manifests": exposed},
    )


# =============================================================================
# [595-600] Subdomains, IPv6, MX & Historical DNS/Web Intel
# =============================================================================

def check_tls_cert_crtsh_sans(domain: str) -> dict[str, Any]:
    """Enumerate TLS certificate SANs/subdomains from crt.sh Certificate Transparency logs."""
    module, category = "tls_cert_crtsh_sans", "Subdomains & CT"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(module, category, domain, error="Invalid domain")

    url = f"https://crt.sh/?q=%25.{quote(dom)}&output=json"
    resp, err, _ = safe_get(url, timeout=10)
    if err or resp is None:
        return make_result(module, category, dom, error=err or "Request failed")
    if resp.status_code != 200:
        return make_result(module, category, dom, found=False)

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, list) or not payload:
        return make_result(module, category, dom, found=False)

    sans: set[str] = set()
    issuers: set[str] = set()
    for entry in payload[:200]:
        if not isinstance(entry, dict):
            continue
        for name in str(entry.get("name_value") or "").splitlines():
            clean = name.strip().lower().lstrip("*.")
            if clean and clean.endswith(dom):
                sans.add(clean)
        issuer = str(entry.get("issuer_name") or "").strip()
        if issuer:
            issuers.add(issuer)

    if not sans:
        return make_result(module, category, dom, found=False)

    sorted_sans = sorted(sans)
    return make_result(
        module,
        category,
        dom,
        found=True,
        url=f"https://crt.sh/?q=%25.{quote(dom)}",
        data={
            "cert_entries_sampled": min(len(payload), 200),
            "unique_san_count": len(sorted_sans),
            "subdomains": sorted_sans[:50],
            "issuers": sorted(issuers)[:10],
        },
    )


def check_ipv6_aaaa_dualstack(domain: str) -> dict[str, Any]:
    """Check AAAA DNS records via DoH for IPv6 dual-stack support."""
    module, category = "ipv6_aaaa_dualstack", "DNS & TLS"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(module, category, domain, error="Invalid domain")

    aaaa_recs, _, err = _doh_query(dom, "AAAA")
    if err and not aaaa_recs:
        return make_result(module, category, dom, error=err)
    if not aaaa_recs:
        return make_result(module, category, dom, found=False)

    a_recs, _, _ = _doh_query(dom, "A")
    return make_result(
        module,
        category,
        dom,
        found=True,
        url=f"https://cloudflare-dns.com/dns-query?name={quote(dom)}&type=AAAA",
        data={
            "ipv6_addresses": aaaa_recs,
            "ipv4_addresses": a_recs,
            "dual_stack": bool(aaaa_recs and a_recs),
        },
    )


def check_mx_mail_provider(domain: str) -> dict[str, Any]:
    """Resolve MX records and classify mail provider (Google Workspace, M365, Proton, Zoho, etc.)."""
    module, category = "mx_mail_provider", "Email Auth"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(module, category, domain, error="Invalid domain")

    records, _, err = _doh_query(dom, "MX")
    if err and not records:
        return make_result(module, category, dom, error=err)
    if not records:
        return make_result(module, category, dom, found=False)

    provider_patterns: tuple[tuple[str, str], ...] = (
        ("google.com", "Google Workspace"),
        ("googlemail.com", "Google Workspace"),
        ("protection.outlook.com", "Microsoft 365"),
        ("mail.protection.outlook.com", "Microsoft 365"),
        ("protonmail.ch", "Proton Mail"),
        ("proton.ch", "Proton Mail"),
        ("zoho.com", "Zoho Mail"),
        ("zoho.eu", "Zoho Mail"),
        ("zoho.in", "Zoho Mail"),
        ("messagingengine.com", "Fastmail"),
        ("mx.cloudflare.net", "Cloudflare Email Routing"),
        ("mimecast.com", "Mimecast"),
        ("pphosted.com", "Proofpoint"),
        ("yahoodns.net", "Yahoo Mail"),
        ("secureserver.net", "GoDaddy"),
        ("amazonses.com", "Amazon SES"),
        ("mailgun.org", "Mailgun"),
        ("sendgrid.net", "SendGrid"),
    )

    mx_list: list[dict[str, str]] = []
    detected_providers: list[str] = []
    for rec in records:
        parts = rec.split(None, 1)
        pref = parts[0] if len(parts) == 2 else ""
        host = (parts[1] if len(parts) == 2 else parts[0]).rstrip(".").lower()
        provider = "Custom / Other"
        for pat, label in provider_patterns:
            if host == pat or host.endswith(f".{pat}"):
                provider = label
                break
        if provider != "Custom / Other" and provider not in detected_providers:
            detected_providers.append(provider)
        mx_list.append({"preference": pref, "exchange": host, "provider": provider})

    return make_result(
        module,
        category,
        dom,
        found=True,
        url=f"https://cloudflare-dns.com/dns-query?name={quote(dom)}&type=MX",
        data={
            "providers": detected_providers or ["Custom / Other"],
            "mx_records": mx_list,
        },
    )


def check_hackertarget_hostsearch(domain: str) -> dict[str, Any]:
    """Query HackerTarget hostsearch API for subdomains and mapped IPv4 addresses."""
    module, category = "hackertarget_hostsearch", "Subdomains & CT"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(module, category, domain, error="Invalid domain")

    url = f"https://api.hackertarget.com/hostsearch/?q={quote(dom)}"
    resp, err, _ = safe_get(url, timeout=8)
    if err or resp is None:
        return make_result(module, category, dom, error=err or "Request failed")
    if resp.status_code != 200:
        return make_result(module, category, dom, found=False)

    body = (resp.text or "").strip()
    low = body.lower()
    if not body or "error check your search" in low or "api count exceeded" in low or "no records found" in low:
        return make_result(
            module,
            category,
            dom,
            found=False,
            error="HackerTarget rate limit exceeded" if "api count exceeded" in low else None,
        )

    hosts: list[dict[str, str]] = []
    for line in body.splitlines():
        if "," not in line:
            continue
        host, ip_addr = line.split(",", 1)
        host = host.strip().lower()
        ip_addr = ip_addr.strip()
        if host and ip_addr:
            hosts.append({"host": host, "ip": ip_addr})

    if not hosts:
        return make_result(module, category, dom, found=False)

    return make_result(
        module,
        category,
        dom,
        found=True,
        url=url,
        data={"count": len(hosts), "hosts": hosts[:50]},
    )


def check_anubis_subdomains(domain: str) -> dict[str, Any]:
    """Query AnubisDB passive subdomain index for <domain>."""
    module, category = "anubis_subdomains", "Subdomains & CT"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(module, category, domain, error="Invalid domain")

    url = f"https://anubisdb.com/anubis/subdomains/{quote(dom)}"
    resp, err, _ = safe_get(url, timeout=8)
    if err or resp is None:
        return make_result(module, category, dom, error=err or "Request failed")
    if resp.status_code != 200:
        return make_result(module, category, dom, found=False)

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, list) or not payload:
        return make_result(module, category, dom, found=False)

    subs = sorted({str(s).strip().lower() for s in payload if str(s).strip()})
    if not subs:
        return make_result(module, category, dom, found=False)

    return make_result(
        module,
        category,
        dom,
        found=True,
        url=url,
        data={"count": len(subs), "subdomains": subs[:60]},
    )


def check_urlscan_domain_history(domain: str) -> dict[str, Any]:
    """Query urlscan.io public search API for recent scan history of <domain>."""
    module, category = "urlscan_domain_history", "Web Recon"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(module, category, domain, error="Invalid domain")

    url = f"https://urlscan.io/api/v1/search/?q=domain:{quote(dom)}&size=10"
    resp, err, _ = safe_get(url, timeout=8)
    if err or resp is None:
        return make_result(module, category, dom, error=err or "Request failed")
    if resp.status_code != 200:
        return make_result(module, category, dom, found=False)

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, dom, found=False)

    raw_results = payload.get("results")
    if not isinstance(raw_results, list) or not raw_results:
        return make_result(module, category, dom, found=False)

    scans: list[dict[str, Any]] = []
    for item in raw_results[:10]:
        if not isinstance(item, dict):
            continue
        task = item.get("task") or {}
        page = item.get("page") or {}
        scans.append({
            "time": task.get("time"),
            "url": page.get("url"),
            "ip": page.get("ip"),
            "asn": page.get("asn"),
            "server": page.get("server"),
            "status": page.get("status"),
            "report_url": item.get("result"),
        })

    if not scans:
        return make_result(module, category, dom, found=False)

    return make_result(
        module,
        category,
        dom,
        found=True,
        url=f"https://urlscan.io/search/#domain%3A{quote(dom)}",
        data={"total": payload.get("total", len(scans)), "scans": scans},
    )


# =============================================================================
# Registry & Orchestrator (40 Modules: 561-600)
# =============================================================================

BATCH_561_600_MODULES: dict[str, Callable[[str], dict[str, Any]]] = {
    "check_bimi_dns_record": check_bimi_dns_record,
    "check_mta_sts_policy": check_mta_sts_policy,
    "check_tls_rpt_record": check_tls_rpt_record,
    "check_caa_dns_records": check_caa_dns_records,
    "check_dane_tlsa_record": check_dane_tlsa_record,
    "check_dnssec_ds_dnskey": check_dnssec_ds_dnskey,
    "check_ptr_reverse_dns": check_ptr_reverse_dns,
    "check_spf_lookup_complexity": check_spf_lookup_complexity,
    "check_dmarc_policy_audit": check_dmarc_policy_audit,
    "check_dkim_common_selectors": check_dkim_common_selectors,
    "check_robots_txt_intel": check_robots_txt_intel,
    "check_sitemap_xml_intel": check_sitemap_xml_intel,
    "check_security_txt_rfc9116": check_security_txt_rfc9116,
    "check_humans_txt_file": check_humans_txt_file,
    "check_ads_txt_publishers": check_ads_txt_publishers,
    "check_wellknown_openid_config": check_wellknown_openid_config,
    "check_wellknown_assetlinks": check_wellknown_assetlinks,
    "check_wellknown_apple_app_site": check_wellknown_apple_app_site,
    "check_wellknown_webfinger": check_wellknown_webfinger,
    "check_hsts_preload_headers": check_hsts_preload_headers,
    "check_csp_header_audit": check_csp_header_audit,
    "check_cors_header_check": check_cors_header_check,
    "check_server_tech_headers": check_server_tech_headers,
    "check_http_alt_svc_h3": check_http_alt_svc_h3,
    "check_cloud_s3_bucket_probe": check_cloud_s3_bucket_probe,
    "check_cloud_gcs_bucket_probe": check_cloud_gcs_bucket_probe,
    "check_firebase_rtdb_open": check_firebase_rtdb_open,
    "check_hosting_cname_fingerprint": check_hosting_cname_fingerprint,
    "check_wordpress_wpjson_users": check_wordpress_wpjson_users,
    "check_wordpress_readme_version": check_wordpress_readme_version,
    "check_ghost_public_api": check_ghost_public_api,
    "check_drupal_changelog": check_drupal_changelog,
    "check_shopify_products_json": check_shopify_products_json,
    "check_exposed_pkg_manifests": check_exposed_pkg_manifests,
    "check_tls_cert_crtsh_sans": check_tls_cert_crtsh_sans,
    "check_ipv6_aaaa_dualstack": check_ipv6_aaaa_dualstack,
    "check_mx_mail_provider": check_mx_mail_provider,
    "check_hackertarget_hostsearch": check_hackertarget_hostsearch,
    "check_anubis_subdomains": check_anubis_subdomains,
    "check_urlscan_domain_history": check_urlscan_domain_history,
}

BATCH_FUNCTIONS = BATCH_561_600_MODULES

_DOMAIN_CHECKS: tuple[Callable[[str], dict[str, Any]], ...] = tuple(
    fn for name, fn in BATCH_561_600_MODULES.items() if name != "check_ptr_reverse_dns"
)

_EMAIL_DOMAIN_CHECKS: tuple[Callable[[str], dict[str, Any]], ...] = (
    check_bimi_dns_record,
    check_mta_sts_policy,
    check_tls_rpt_record,
    check_spf_lookup_complexity,
    check_dmarc_policy_audit,
    check_dkim_common_selectors,
    check_mx_mail_provider,
    check_dnssec_ds_dnskey,
)

_CLOUD_PROBES: tuple[Callable[[str], dict[str, Any]], ...] = (
    check_cloud_s3_bucket_probe,
    check_cloud_gcs_bucket_probe,
    check_firebase_rtdb_open,
)


def run_batch_561_600(target_type: str, target_value: str) -> list[dict[str, Any]]:
    """Dispatch applicable Modules 561-600 for the given target_type and target_value."""
    t_type = (target_type or "").strip().lower()
    t_val = (target_value or "").strip()
    if not t_val:
        return []

    tasks: list[tuple[Callable[[str], dict[str, Any]], str]] = []
    if t_type in ("domain", "url"):
        dom = _clean_domain(t_val)
        if dom:
            tasks = [(fn, dom) for fn in _DOMAIN_CHECKS]
    elif t_type == "email":
        dom = _clean_domain(t_val.split("@", 1)[1]) if "@" in t_val else ""
        if dom:
            tasks = [(fn, dom) for fn in _EMAIL_DOMAIN_CHECKS]
    elif t_type == "ip":
        tasks = [(check_ptr_reverse_dns, t_val)]
    elif t_type in ("company", "keyword"):
        tasks = [(fn, t_val) for fn in _CLOUD_PROBES]

    if not tasks:
        return []

    results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=6) as executor:
        fut_map = {executor.submit(fn, arg): fn.__name__ for fn, arg in tasks}
        for fut in as_completed(fut_map):
            fn_name = fut_map[fut]
            try:
                res = fut.result()
                if isinstance(res, dict):
                    results.append(res)
            except Exception as exc:
                results.append(make_result(fn_name, "Error", t_val, error=str(exc)))
    return results
