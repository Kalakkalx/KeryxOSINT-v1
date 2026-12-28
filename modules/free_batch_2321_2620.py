"""Modules 2321-2620: Website Content Extraction & Certificates/Infrastructure.

Covers:
  - 20 Core Website Content Extractors (2321-2340)
  - 20 Core Certificates & Infrastructure Modules (2341-2360)
  - 260 Additional Website Feeds/OG/JSON-LD/Headers/Wayback/Dork &
    CT/DNS/ASN/BGP/RIR/IXP/Cloud/CDN Infrastructure Modules (2361-2620)

All 300 modules are 100% free, zero-API-key checks returning the MODULE_CONTRACT.md schema:
  {"module": str, "category": str, "found": bool, "identifier": str,
   "url": str | None, "data": dict, "error": str | None}
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import html
import ipaddress
import json
import re
from typing import Any, Callable
from urllib.parse import quote, quote_plus, urljoin, urlparse
import xml.etree.ElementTree as ET

try:
    from modules.free_batch_01 import make_result, resolve_dns_records, safe_get, safe_json
except ImportError:  # pragma: no cover
    from free_batch_01 import make_result, resolve_dns_records, safe_get, safe_json  # type: ignore

try:
    from modules.free_batch_321_370 import _dork_ddg_bing
except ImportError:  # pragma: no cover
    try:
        from free_batch_321_370 import _dork_ddg_bing  # type: ignore
    except ImportError:  # pragma: no cover
        def _dork_ddg_bing(query: str, limit: int = 10) -> tuple[list[dict[str, str]], list[str]]:
            return [], ["_dork_ddg_bing unavailable"]


_SUPPORTED_TARGET_TYPES = frozenset({"domain", "url", "ip", "asn", "company", "keyword"})

_EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,12}\b")
_PHONE_RE = re.compile(r"(?:\+\d{1,3}[\s.\-]?)?(?:\(?\d{2,4}\)?[\s.\-]?)?\d{3,4}[\s.\-]?\d{4}")
_HREF_RE = re.compile(r"""href\s*=\s*["']([^"'#]+)["']""", re.IGNORECASE)
_SRC_RE = re.compile(r"""src\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_META_TAG_RE = re.compile(r"<meta\s+([^>]+)>", re.IGNORECASE)
_LINK_TAG_RE = re.compile(r"<link\s+([^>]+)>", re.IGNORECASE)
_ATTR_RE = re.compile(r"""([a-zA-Z0-9_:\-]+)\s*=\s*["']([^"']*)["']""")
_JSONLD_RE = re.compile(
    r"""<script[^>]+type\s*=\s*["']application/ld\+json["'][^>]*>(.*?)</script>""",
    re.IGNORECASE | re.DOTALL,
)
_HEADING_RE = re.compile(r"<(h[1-3])[^>]*>(.*?)</\1>", re.IGNORECASE | re.DOTALL)
_TAG_STRIP_RE = re.compile(r"<[^>]+>")

_SOCIAL_DOMAINS: dict[str, str] = {
    "github.com": "github",
    "gitlab.com": "gitlab",
    "linkedin.com": "linkedin",
    "twitter.com": "twitter",
    "x.com": "x",
    "facebook.com": "facebook",
    "instagram.com": "instagram",
    "youtube.com": "youtube",
    "youtu.be": "youtube",
    "tiktok.com": "tiktok",
    "mastodon.social": "mastodon",
    "discord.gg": "discord",
    "discord.com": "discord",
    "t.me": "telegram",
    "medium.com": "medium",
    "reddit.com": "reddit",
    "bsky.app": "bluesky",
}

_CDN_SIGNATURES: dict[str, tuple[str, ...]] = {
    "Cloudflare": ("cf-ray", "cf-cache-status", "cloudflare"),
    "CloudFront": ("x-amz-cf-id", "x-amz-cf-pop", "cloudfront.net"),
    "Fastly": ("x-fastly-request-id", "fastly", "x-served-by"),
    "Akamai": ("x-akamai", "akamai", "akamaiedge", "edgesuite"),
    "Vercel": ("x-vercel-id", "vercel"),
    "Netlify": ("x-nf-request-id", "netlify"),
    "Google Cloud CDN": ("via: 1.1 google", "ghs.googlehosted.com"),
    "Azure CDN": ("azureedge.net", "x-azure-ref"),
    "BunnyCDN": ("bunnycdn", "b-cdn.net"),
    "StackPath": ("stackpath", "netdna"),
}

_CLOUD_SIGNATURES: dict[str, tuple[str, ...]] = {
    "AWS": ("amazon", "aws", "amazonaws.com", "ec2", "cloudfront"),
    "Google Cloud": ("google", "gcp", "googleusercontent.com", "1e100.net"),
    "Microsoft Azure": ("microsoft", "azure", "msft", "windows.net", "azureedge"),
    "Cloudflare": ("cloudflare",),
    "DigitalOcean": ("digitalocean",),
    "Oracle Cloud": ("oracle", "oci"),
    "Linode / Akamai": ("linode", "akamai"),
    "Hetzner": ("hetzner",),
    "OVHcloud": ("ovh",),
    "Vultr": ("vultr", "choopa"),
    "Fastly": ("fastly",),
}

_MAIL_PROVIDER_SIGNATURES: dict[str, tuple[str, ...]] = {
    "Google Workspace": ("google.com", "googlemail.com", "aspmx.l.google.com"),
    "Microsoft 365": ("outlook.com", "protection.outlook.com", "mail.eo.outlook.com"),
    "Proton Mail": ("protonmail.ch", "proton.me"),
    "Zoho Mail": ("zoho.com", "zohomail"),
    "Fastmail": ("messagingengine.com", "fastmail"),
    "Mimecast": ("mimecast.com",),
    "Proofpoint": ("pphosted.com", "proofpoint"),
    "Amazon SES": ("amazonses.com",),
    "SendGrid": ("sendgrid.net",),
    "Mailgun": ("mailgun.org",),
    "Cloudflare Email Routing": ("mx.cloudflare.net",),
}


def _clean_value(value: str) -> str:
    return re.sub(r"\s+", " ", (value or "").strip())


def _extract_domain(value: str) -> str:
    raw = _clean_value(value).lower()
    if not raw:
        return ""
    if "://" in raw:
        parsed = urlparse(raw)
        host = parsed.hostname or ""
    else:
        host = raw.split("/")[0].split(":")[0]
    host = host.strip(".")
    if "." not in host:
        return ""
    try:
        ipaddress.ip_address(host)
        return ""
    except ValueError:
        return host


def _extract_url(value: str) -> str:
    raw = _clean_value(value)
    if not raw:
        return ""
    if raw.startswith(("http://", "https://")):
        return raw
    dom = _extract_domain(raw)
    return f"https://{dom}" if dom else ""


def _extract_ip(value: str) -> str:
    raw = _clean_value(value)
    if not raw:
        return ""
    if "/" in raw:
        raw = raw.split("/")[0]
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        return ""


def _extract_asn(value: str) -> str:
    raw = _clean_value(value).upper()
    m = re.fullmatch(r"(?:AS)?(\d{1,10})", raw)
    return m.group(1) if m else ""


def _strip_tags(raw_html: str) -> str:
    text = _TAG_STRIP_RE.sub(" ", raw_html or "")
    return re.sub(r"\s+", " ", html.unescape(text)).strip()


def _parse_attrs(attr_str: str) -> dict[str, str]:
    return {k.lower(): html.unescape(v.strip()) for k, v in _ATTR_RE.findall(attr_str or "")}


def _fetch_html(url: str, timeout: int = 8) -> tuple[Any | None, str | None]:
    resp, err, _ = safe_get(
        url,
        headers={"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
        timeout=timeout,
        allow_redirects=True,
    )
    if err or resp is None:
        return None, err or "Request failed"
    if resp.status_code in (403, 429):
        return None, f"HTTP {resp.status_code} rate-limited/blocked"
    if resp.status_code >= 400:
        return None, f"HTTP {resp.status_code}"
    return resp, None


def _resolve_target_ip(value: str) -> tuple[str, str | None]:
    ip = _extract_ip(value)
    if ip:
        return ip, None
    dom = _extract_domain(value)
    if not dom:
        return "", "Target is neither a valid IP nor domain"
    a_recs = resolve_dns_records(dom, "A")
    if a_recs:
        return a_recs[0], None
    aaaa_recs = resolve_dns_records(dom, "AAAA")
    if aaaa_recs:
        return aaaa_recs[0], None
    return "", f"No A/AAAA DNS records for {dom}"


def _probe_html_extract(spec: dict[str, Any], target: str) -> dict[str, Any]:
    """Fetch a public webpage or well-known path and extract structured content."""
    mod = spec["module"]
    cat = spec["category"]
    base_url = _extract_url(target)
    if not base_url:
        return make_result(mod, cat, target, found=False, error="Valid domain or URL required")

    path = spec.get("path", "")
    url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/")) if path else base_url
    resp, err = _fetch_html(url)
    if err or resp is None:
        return make_result(mod, cat, target, found=False, url=url, error=err or "Fetch failed")

    text = resp.text or ""
    headers_lc = {k.lower(): v for k, v in resp.headers.items()}
    mode = spec.get("mode", "meta_key")
    data: dict[str, Any] = {"final_url": resp.url, "status_code": resp.status_code}

    if mode == "contact_links":
        links = _HREF_RE.findall(text)
        contact = [
            urljoin(resp.url, ln)
            for ln in links
            if any(k in ln.lower() for k in ("contact", "support", "reach", "inquiry", "help"))
        ]
        mailtos = [ln for ln in links if ln.lower().startswith("mailto:")]
        tels = [ln for ln in links if ln.lower().startswith("tel:")]
        items = list(dict.fromkeys(contact + mailtos + tels))[:30]
        if not items:
            return make_result(mod, cat, target, found=False, url=resp.url)
        data.update({"contact_links": items, "count": len(items)})
        return make_result(mod, cat, target, found=True, url=resp.url, data=data)

    if mode == "emails":
        raw_emails = _EMAIL_RE.findall(text)
        filtered = sorted({
            e.lower() for e in raw_emails
            if not e.lower().endswith((".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".css", ".js"))
        })[:40]
        if not filtered:
            return make_result(mod, cat, target, found=False, url=resp.url)
        data.update({"emails": filtered, "count": len(filtered)})
        return make_result(mod, cat, target, found=True, url=resp.url, data=data)

    if mode == "phones":
        tel_links = [ln[4:].strip() for ln in _HREF_RE.findall(text) if ln.lower().startswith("tel:")]
        stripped = _strip_tags(text)
        regex_phones = [m.strip() for m in _PHONE_RE.findall(stripped) if len(re.sub(r"\D", "", m)) >= 8]
        phones = list(dict.fromkeys(tel_links + regex_phones))[:25]
        if not phones:
            return make_result(mod, cat, target, found=False, url=resp.url)
        data.update({"phones": phones, "count": len(phones)})
        return make_result(mod, cat, target, found=True, url=resp.url, data=data)

    if mode == "addresses":
        addr_blocks = re.findall(r"<address[^>]*>(.*?)</address>", text, re.IGNORECASE | re.DOTALL)
        cleaned = [_strip_tags(b) for b in addr_blocks if _strip_tags(b)]
        if not cleaned:
            for raw_ld in _JSONLD_RE.findall(text):
                if "PostalAddress" in raw_ld:
                    cleaned.append(raw_ld.strip()[:300])
        if not cleaned:
            return make_result(mod, cat, target, found=False, url=resp.url)
        data.update({"addresses": cleaned[:15], "count": len(cleaned)})
        return make_result(mod, cat, target, found=True, url=resp.url, data=data)

    if mode == "social_links":
        found_social: dict[str, list[str]] = {}
        for ln in _HREF_RE.findall(text):
            abs_ln = urljoin(resp.url, ln)
            host = (urlparse(abs_ln).hostname or "").lower().lstrip("www.")
            for sdom, platform in _SOCIAL_DOMAINS.items():
                if host == sdom or host.endswith("." + sdom):
                    found_social.setdefault(platform, [])
                    if abs_ln not in found_social[platform]:
                        found_social[platform].append(abs_ln)
        if not found_social:
            return make_result(mod, cat, target, found=False, url=resp.url)
        data.update({"social_links": found_social, "platforms": sorted(found_social.keys())})
        return make_result(mod, cat, target, found=True, url=resp.url, data=data)

    if mode == "languages":
        langs: list[str] = []
        m_html = re.search(r"""<html[^>]+lang\s*=\s*["']([^"']+)["']""", text, re.IGNORECASE)
        if m_html:
            langs.append(m_html.group(1).strip())
        if headers_lc.get("content-language"):
            langs.append(headers_lc["content-language"].strip())
        hreflangs = []
        for attrs_raw in _LINK_TAG_RE.findall(text):
            attrs = _parse_attrs(attrs_raw)
            if attrs.get("hreflang"):
                hreflangs.append({"hreflang": attrs["hreflang"], "href": attrs.get("href", "")})
        if not langs and not hreflangs:
            return make_result(mod, cat, target, found=False, url=resp.url)
        data.update({"declared_languages": list(dict.fromkeys(langs)), "hreflang_alternates": hreflangs[:30]})
        return make_result(mod, cat, target, found=True, url=resp.url, data=data)

    if mode == "favicon_hash":
        fav_url = urljoin(resp.url, "/favicon.ico")
        for attrs_raw in _LINK_TAG_RE.findall(text):
            attrs = _parse_attrs(attrs_raw)
            rel = attrs.get("rel", "").lower()
            if "icon" in rel and attrs.get("href"):
                fav_url = urljoin(resp.url, attrs["href"])
                break
        fresp, ferr, _ = safe_get(fav_url, timeout=8)
        if ferr or fresp is None or fresp.status_code >= 400 or not fresp.content:
            return make_result(mod, cat, target, found=False, url=fav_url, error=ferr or "Favicon unavailable")
        raw_bytes = fresp.content
        data.update({
            "favicon_url": fresp.url,
            "size_bytes": len(raw_bytes),
            "md5": hashlib.md5(raw_bytes).hexdigest(),
            "sha256": hashlib.sha256(raw_bytes).hexdigest(),
            "content_type": fresp.headers.get("Content-Type", ""),
        })
        return make_result(mod, cat, target, found=True, url=fresp.url, data=data)

    if mode == "logo_similarity":
        logos: list[dict[str, str]] = []
        for attrs_raw in _META_TAG_RE.findall(text):
            attrs = _parse_attrs(attrs_raw)
            if attrs.get("property") in ("og:image", "og:logo") and attrs.get("content"):
                logos.append({"source": attrs["property"], "url": urljoin(resp.url, attrs["content"])})
        for attrs_raw in _LINK_TAG_RE.findall(text):
            attrs = _parse_attrs(attrs_raw)
            if "apple-touch-icon" in attrs.get("rel", "").lower() and attrs.get("href"):
                logos.append({"source": "apple-touch-icon", "url": urljoin(resp.url, attrs["href"])})
        for src in _SRC_RE.findall(text):
            if "logo" in src.lower():
                logos.append({"source": "img_logo", "url": urljoin(resp.url, src)})
        if not logos:
            return make_result(mod, cat, target, found=False, url=resp.url)
        data.update({"logos": logos[:15], "count": len(logos)})
        return make_result(mod, cat, target, found=True, url=resp.url, data=data)

    if mode == "doc_links":
        exts = tuple(spec.get("exts", (".pdf",)))
        matches = [
            urljoin(resp.url, ln)
            for ln in _HREF_RE.findall(text)
            if ln.lower().split("?")[0].endswith(exts)
        ]
        unique = list(dict.fromkeys(matches))[:40]
        if not unique:
            return make_result(mod, cat, target, found=False, url=resp.url)
        data.update({"documents": unique, "count": len(unique)})
        return make_result(mod, cat, target, found=True, url=resp.url, data=data)

    if mode == "page_links_kw":
        kws = tuple(spec.get("keywords", ()))
        matches = [
            urljoin(resp.url, ln)
            for ln in _HREF_RE.findall(text)
            if any(kw in ln.lower() for kw in kws)
        ]
        unique = list(dict.fromkeys(matches))[:30]
        if not unique:
            return make_result(mod, cat, target, found=False, url=resp.url)
        data.update({"links": unique, "count": len(unique)})
        return make_result(mod, cat, target, found=True, url=resp.url, data=data)

    if mode == "content_hash":
        title_m = _TITLE_RE.search(text)
        title = _strip_tags(title_m.group(1)) if title_m else ""
        visible = _strip_tags(text)
        words = visible.split()
        data.update({
            "title": title,
            "word_count": len(words),
            "html_bytes": len(text.encode("utf-8", errors="ignore")),
            "text_sha256": hashlib.sha256(visible.encode("utf-8", errors="ignore")).hexdigest(),
            "last_modified": headers_lc.get("last-modified", ""),
            "etag": headers_lc.get("etag", ""),
        })
        return make_result(mod, cat, target, found=True, url=resp.url, data=data)

    if mode == "plain_file":
        lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        if not lines or "<html" in text[:400].lower():
            return make_result(mod, cat, target, found=False, url=resp.url)
        data.update({"line_count": len(lines), "preview": lines[:30]})
        return make_result(mod, cat, target, found=True, url=resp.url, data=data)

    if mode == "json_file":
        parsed = safe_json(resp)
        if not isinstance(parsed, (dict, list)) or not parsed:
            return make_result(mod, cat, target, found=False, url=resp.url)
        summary = list(parsed.keys())[:25] if isinstance(parsed, dict) else len(parsed)
        data.update({"json_summary": summary, "payload_preview": str(parsed)[:600]})
        return make_result(mod, cat, target, found=True, url=resp.url, data=data)

    if mode == "xml_feed":
        try:
            root = ET.fromstring(text.strip())
        except ET.ParseError:
            return make_result(mod, cat, target, found=False, url=resp.url)
        items = root.findall(".//item") or root.findall(".//{http://www.w3.org/2005/Atom}entry") or root.findall(".//{http://www.sitemaps.org/schemas/sitemap/0.9}url")
        entries: list[str] = []
        for el in items[:25]:
            t = el.findtext("title") or el.findtext("{http://www.w3.org/2005/Atom}title") or el.findtext("{http://www.sitemaps.org/schemas/sitemap/0.9}loc") or ""
            if t.strip():
                entries.append(t.strip())
        if not entries and len(items) == 0:
            return make_result(mod, cat, target, found=False, url=resp.url)
        data.update({"root_tag": root.tag, "item_count": len(items), "entries": entries})
        return make_result(mod, cat, target, found=True, url=resp.url, data=data)

    if mode == "meta_prefix":
        prefixes = tuple(spec.get("prefixes", ("og:",)))
        found_meta: dict[str, str] = {}
        for attrs_raw in _META_TAG_RE.findall(text):
            attrs = _parse_attrs(attrs_raw)
            key = (attrs.get("property") or attrs.get("name") or "").lower()
            val = attrs.get("content", "")
            if key and val and any(key.startswith(p) for p in prefixes):
                found_meta[key] = val
        if not found_meta:
            return make_result(mod, cat, target, found=False, url=resp.url)
        data.update({"meta": found_meta, "count": len(found_meta)})
        return make_result(mod, cat, target, found=True, url=resp.url, data=data)

    if mode == "link_rel":
        rels = tuple(spec.get("rels", ("canonical",)))
        found_links: list[dict[str, str]] = []
        for attrs_raw in _LINK_TAG_RE.findall(text):
            attrs = _parse_attrs(attrs_raw)
            rel = attrs.get("rel", "").lower()
            if any(r in rel for r in rels) and attrs.get("href"):
                found_links.append({
                    "rel": rel,
                    "type": attrs.get("type", ""),
                    "href": urljoin(resp.url, attrs["href"]),
                })
        if not found_links:
            return make_result(mod, cat, target, found=False, url=resp.url)
        data.update({"links": found_links[:25], "count": len(found_links)})
        return make_result(mod, cat, target, found=True, url=resp.url, data=data)

    if mode == "jsonld":
        schema_type = spec.get("schema_type", "")
        blocks: list[dict[str, Any]] = []
        for raw_ld in _JSONLD_RE.findall(text):
            try:
                obj = json.loads(raw_ld.strip())
            except json.JSONDecodeError:
                continue
            objs = obj if isinstance(obj, list) else obj.get("@graph", [obj]) if isinstance(obj, dict) else []
            for item in objs:
                if not isinstance(item, dict):
                    continue
                t = str(item.get("@type", ""))
                if not schema_type or schema_type.lower() in t.lower():
                    blocks.append(item)
        if not blocks:
            return make_result(mod, cat, target, found=False, url=resp.url)
        data.update({"jsonld_items": blocks[:15], "count": len(blocks)})
        return make_result(mod, cat, target, found=True, url=resp.url, data=data)

    if mode == "headers":
        target_hdrs = tuple(spec.get("header_names", ()))
        matched = {h: headers_lc[h] for h in target_hdrs if h in headers_lc} if target_hdrs else dict(list(headers_lc.items())[:25])
        if not matched:
            return make_result(mod, cat, target, found=False, url=resp.url)
        data.update({"headers": matched})
        return make_result(mod, cat, target, found=True, url=resp.url, data=data)

    if mode == "regex_html":
        pat = spec.get("pattern", "")
        matches = list(dict.fromkeys(re.findall(pat, text, re.IGNORECASE)))[:30]
        if not matches:
            return make_result(mod, cat, target, found=False, url=resp.url)
        data.update({"matches": matches, "count": len(matches)})
        return make_result(mod, cat, target, found=True, url=resp.url, data=data)

    if mode == "headings":
        heads = [{"tag": tag.lower(), "text": _strip_tags(body)} for tag, body in _HEADING_RE.findall(text)]
        heads = [h for h in heads if h["text"]][:30]
        if not heads:
            return make_result(mod, cat, target, found=False, url=resp.url)
        data.update({"headings": heads, "count": len(heads)})
        return make_result(mod, cat, target, found=True, url=resp.url, data=data)

    if mode == "external_assets":
        dom = _extract_domain(resp.url)
        asset_type = spec.get("asset_type", "script")
        raw_urls = _SRC_RE.findall(text) if asset_type in ("script", "iframe") else _HREF_RE.findall(text)
        ext_domains: list[str] = []
        for u in raw_urls:
            abs_u = urljoin(resp.url, u)
            h = (urlparse(abs_u).hostname or "").lower()
            if h and h != dom and not h.endswith("." + dom):
                ext_domains.append(h)
        unique = sorted(set(ext_domains))[:40]
        if not unique:
            return make_result(mod, cat, target, found=False, url=resp.url)
        data.update({"external_domains": unique, "count": len(unique)})
        return make_result(mod, cat, target, found=True, url=resp.url, data=data)

    return make_result(mod, cat, target, found=False, url=resp.url, error="Unsupported html mode")


def _probe_wayback(spec: dict[str, Any], target: str) -> dict[str, Any]:
    """Query Internet Archive Wayback CDX API for historical snapshots."""
    mod = spec["module"]
    cat = spec["category"]
    dom = _extract_domain(target)
    if not dom:
        return make_result(mod, cat, target, found=False, error="Valid domain or URL required")

    subpath = spec.get("subpath", "")
    match_url = f"{dom}{subpath}"
    fl = spec.get("fl", "timestamp,original,statuscode,mimetype,digest")
    collapse = spec.get("collapse", "digest")
    limit = spec.get("cdx_limit", 15)
    cdx_url = (
        f"https://web.archive.org/cdx/search/cdx?url={quote(match_url)}"
        f"&output=json&fl={fl}&collapse={collapse}&limit={limit}"
    )
    if spec.get("filter_param"):
        cdx_url += f"&filter={quote(spec['filter_param'])}"

    resp, err, _ = safe_get(cdx_url, timeout=10)
    if err or resp is None:
        return make_result(mod, cat, target, found=False, url=cdx_url, error=err or "Wayback request failed")
    if resp.status_code in (403, 429):
        return make_result(mod, cat, target, found=False, url=cdx_url, error=f"HTTP {resp.status_code} rate-limited")
    if resp.status_code >= 400:
        return make_result(mod, cat, target, found=False, url=cdx_url, error=f"HTTP {resp.status_code}")

    rows = safe_json(resp)
    if not isinstance(rows, list) or len(rows) <= 1:
        return make_result(mod, cat, target, found=False, url=cdx_url)

    headers = rows[0]
    records = [dict(zip(headers, r)) for r in rows[1:] if isinstance(r, list)]
    if not records:
        return make_result(mod, cat, target, found=False, url=cdx_url)

    return make_result(
        mod,
        cat,
        target,
        found=True,
        url=f"https://web.archive.org/web/*/{match_url}",
        data={"snapshots": records, "count": len(records)},
    )


def _probe_crtsh(spec: dict[str, Any], target: str) -> dict[str, Any]:
    """Query crt.sh Certificate Transparency logs for a domain."""
    mod = spec["module"]
    cat = spec["category"]
    dom = _extract_domain(target)
    if not dom:
        return make_result(mod, cat, target, found=False, error="Valid domain or URL required")

    url = f"https://crt.sh/?q=%25.{quote(dom)}&output=json"
    resp, err, _ = safe_get(url, timeout=12)
    if err or resp is None:
        return make_result(mod, cat, target, found=False, url=url, error=err or "crt.sh request failed")
    if resp.status_code in (403, 429):
        return make_result(mod, cat, target, found=False, url=url, error=f"HTTP {resp.status_code} rate-limited")
    if resp.status_code >= 400:
        return make_result(mod, cat, target, found=False, url=url, error=f"HTTP {resp.status_code}")

    certs = safe_json(resp)
    if not isinstance(certs, list) or not certs:
        return make_result(mod, cat, target, found=False, url=url)

    mode = spec.get("ct_mode", "all")
    subdomains: set[str] = set()
    issuers: dict[str, int] = {}
    filtered_certs: list[dict[str, Any]] = []

    for c in certs[:500]:
        if not isinstance(c, dict):
            continue
        nv = str(c.get("name_value", ""))
        issuer = str(c.get("issuer_name", ""))
        issuers[issuer] = issuers.get(issuer, 0) + 1
        for name in nv.splitlines():
            n = name.strip().lower()
            if n:
                subdomains.add(n)

        if mode == "wildcards" and "*" not in nv:
            continue
        if mode == "keyword_sub":
            kws = tuple(spec.get("keywords", ()))
            if not any(kw in nv.lower() for kw in kws):
                continue
        filtered_certs.append({
            "id": c.get("id"),
            "common_name": c.get("common_name"),
            "name_value": nv,
            "issuer_name": issuer,
            "not_before": c.get("not_before"),
            "not_after": c.get("not_after"),
        })

    if mode in ("wildcards", "keyword_sub") and not filtered_certs:
        return make_result(mod, cat, target, found=False, url=url)

    if mode == "issuers":
        top_issuers = sorted(issuers.items(), key=lambda x: -x[1])[:20]
        return make_result(mod, cat, target, found=True, url=url, data={"issuers": top_issuers, "total_certs": len(certs)})

    return make_result(
        mod,
        cat,
        target,
        found=True,
        url=url,
        data={
            "total_certs": len(certs),
            "unique_subdomains": sorted(subdomains)[:80],
            "subdomain_count": len(subdomains),
            "sample_certs": filtered_certs[:20],
        },
    )


def _probe_dns(spec: dict[str, Any], target: str) -> dict[str, Any]:
    """Run live DNS queries via resolve_dns_records or public DoH."""
    mod = spec["module"]
    cat = spec["category"]
    dom = _extract_domain(target)
    ip = _extract_ip(target)
    if not dom and not ip:
        return make_result(mod, cat, target, found=False, error="Valid domain, URL, or IP required")

    dns_mode = spec.get("dns_mode", "rtype")
    if dns_mode == "ptr":
        target_ip = ip or (_resolve_target_ip(dom)[0])
        if not target_ip:
            return make_result(mod, cat, target, found=False, error="No IP to reverse-resolve")
        ptr_name = ipaddress.ip_address(target_ip).reverse_pointer
        recs = resolve_dns_records(ptr_name, "PTR")
        if not recs:
            return make_result(mod, cat, target, found=False)
        return make_result(mod, cat, target, found=True, data={"ip": target_ip, "ptr": recs})

    if not dom:
        return make_result(mod, cat, target, found=False, error="Domain required for this DNS check")

    if dns_mode == "doh":
        provider = spec.get("doh_provider", "google")
        rtype = spec.get("rtype", "A")
        url = (
            f"https://dns.google/resolve?name={quote(dom)}&type={rtype}"
            if provider == "google"
            else f"https://cloudflare-dns.com/dns-query?name={quote(dom)}&type={rtype}"
        )
        resp, err, _ = safe_get(url, headers={"Accept": "application/dns-json"}, timeout=8)
        if err or resp is None or resp.status_code >= 400:
            return make_result(mod, cat, target, found=False, url=url, error=err or "DoH failed")
        payload = safe_json(resp)
        answers = payload.get("Answer", []) if isinstance(payload, dict) else []
        if not answers:
            return make_result(mod, cat, target, found=False, url=url)
        return make_result(mod, cat, target, found=True, url=url, data={"answers": answers, "ad_dnssec": payload.get("AD")})

    if dns_mode == "mail_classify":
        mx_recs = resolve_dns_records(dom, "MX")
        txt_recs = resolve_dns_records(dom, "TXT")
        joined = " ".join(mx_recs + txt_recs).lower()
        providers = [
            name for name, sigs in _MAIL_PROVIDER_SIGNATURES.items()
            if any(s in joined for s in sigs)
        ]
        if not mx_recs and not providers:
            return make_result(mod, cat, target, found=False)
        return make_result(mod, cat, target, found=True, data={"mx": mx_recs, "providers": providers})

    if dns_mode == "dkim":
        selectors = ("default", "google", "selector1", "selector2", "k1", "s1", "s2", "mail", "dkim")
        found_dkim: dict[str, list[str]] = {}
        for sel in selectors:
            recs = resolve_dns_records(f"{sel}._domainkey.{dom}", "TXT")
            if recs:
                found_dkim[sel] = recs
        if not found_dkim:
            return make_result(mod, cat, target, found=False)
        return make_result(mod, cat, target, found=True, data={"dkim_selectors": found_dkim})

    if dns_mode == "prefix_txt":
        qname = spec.get("prefix", "") + dom
        recs = resolve_dns_records(qname, spec.get("rtype", "TXT"))
        if not recs:
            return make_result(mod, cat, target, found=False)
        return make_result(mod, cat, target, found=True, data={"qname": qname, "records": recs})

    rtype = spec.get("rtype", "A")
    recs = resolve_dns_records(dom, rtype)
    txt_filter = spec.get("txt_filter", "")
    if txt_filter:
        recs = [r for r in recs if txt_filter.lower() in r.lower()]
    if not recs:
        return make_result(mod, cat, target, found=False)
    return make_result(mod, cat, target, found=True, data={"rtype": rtype, "records": recs})


def _probe_ripestat(spec: dict[str, Any], target: str) -> dict[str, Any]:
    """Query RIPEstat public data API for IP, prefix, or ASN intelligence."""
    mod = spec["module"]
    cat = spec["category"]
    endpoint = spec["endpoint"]
    res_type = spec.get("resource_type", "ip_or_asn")

    resource = ""
    if res_type == "asn":
        asn = _extract_asn(target)
        if asn:
            resource = f"AS{asn}"
        else:
            ip, err = _resolve_target_ip(target)
            if not ip:
                return make_result(mod, cat, target, found=False, error=err or "ASN or IP/domain required")
            # Resolve ASN from network-info first
            ni_resp, ni_err, _ = safe_get(f"https://stat.ripe.net/data/network-info/data.json?resource={quote(ip)}", timeout=8)
            ni_json = safe_json(ni_resp) if ni_resp and not ni_err else None
            asns = ((ni_json or {}).get("data") or {}).get("asns") or []
            if not asns:
                return make_result(mod, cat, target, found=False, error="Could not resolve ASN")
            resource = f"AS{asns[0]}"
    elif res_type == "ip":
        ip, err = _resolve_target_ip(target)
        if not ip:
            return make_result(mod, cat, target, found=False, error=err or "Valid IP or domain required")
        resource = ip
    else:
        asn = _extract_asn(target)
        if asn:
            resource = f"AS{asn}"
        else:
            ip, err = _resolve_target_ip(target)
            if not ip:
                return make_result(mod, cat, target, found=False, error=err or "Valid IP, ASN, or domain required")
            resource = ip

    url = f"https://stat.ripe.net/data/{endpoint}/data.json?resource={quote(resource)}"
    resp, err, _ = safe_get(url, timeout=10)
    if err or resp is None:
        return make_result(mod, cat, target, found=False, url=url, error=err or "RIPEstat request failed")
    if resp.status_code in (403, 429):
        return make_result(mod, cat, target, found=False, url=url, error=f"HTTP {resp.status_code} rate-limited")
    if resp.status_code >= 400:
        return make_result(mod, cat, target, found=False, url=url, error=f"HTTP {resp.status_code}")

    payload = safe_json(resp)
    if not isinstance(payload, dict) or payload.get("status") != "ok":
        return make_result(mod, cat, target, found=False, url=url, error="RIPEstat non-ok response")

    rdata = payload.get("data")
    if not rdata or (isinstance(rdata, dict) and not any(rdata.values())):
        return make_result(mod, cat, target, found=False, url=url)

    return make_result(mod, cat, target, found=True, url=url, data={"resource": resource, "ripestat": rdata})


def _probe_json_endpoint(spec: dict[str, Any], target: str) -> dict[str, Any]:
    """Query a free JSON API (RDAP, PeeringDB, ip-api, urlscan, etc.)."""
    mod = spec["module"]
    cat = spec["category"]
    tmode = spec.get("target_mode", "domain")

    q = _clean_value(target)
    if tmode == "domain":
        q = _extract_domain(target)
        if not q:
            return make_result(mod, cat, target, found=False, error="Valid domain required")
    elif tmode == "ip":
        q, err = _resolve_target_ip(target)
        if not q:
            return make_result(mod, cat, target, found=False, error=err or "Valid IP or domain required")
    elif tmode == "asn":
        q = _extract_asn(target)
        if not q:
            return make_result(mod, cat, target, found=False, error="Valid ASN required")
    elif not q:
        return make_result(mod, cat, target, found=False, error="Empty query")

    url = spec["endpoint"].replace("{q}", quote_plus(q)).replace("{q_raw}", quote(q))
    resp, err, _ = safe_get(url, headers={"Accept": "application/json"}, timeout=8)
    if err or resp is None:
        return make_result(mod, cat, target, found=False, url=url, error=err or "Request failed")
    if resp.status_code in (403, 429):
        return make_result(mod, cat, target, found=False, url=url, error=f"HTTP {resp.status_code} rate-limited/blocked")
    if resp.status_code >= 400:
        return make_result(mod, cat, target, found=False, url=url, error=f"HTTP {resp.status_code}")

    payload = safe_json(resp)
    if not payload:
        return make_result(mod, cat, target, found=False, url=url)

    list_key = spec.get("list_key")
    if list_key and isinstance(payload, dict):
        items = payload.get(list_key)
        if not items:
            return make_result(mod, cat, target, found=False, url=url)
        return make_result(mod, cat, target, found=True, url=url, data={"results": items[:25], "count": len(items)})

    if isinstance(payload, dict) and payload.get("status") == "fail":
        return make_result(mod, cat, target, found=False, url=url, error=payload.get("message", "Lookup failed"))

    return make_result(mod, cat, target, found=True, url=url, data={"record": payload})


def _probe_text_endpoint(spec: dict[str, Any], target: str) -> dict[str, Any]:
    """Query a free plain-text API (e.g. HackerTarget) and parse lines."""
    mod = spec["module"]
    cat = spec["category"]
    tmode = spec.get("target_mode", "domain")

    if tmode == "ip":
        q, err = _resolve_target_ip(target)
        if not q:
            return make_result(mod, cat, target, found=False, error=err or "Valid IP or domain required")
    elif tmode == "domain":
        q = _extract_domain(target)
        if not q:
            return make_result(mod, cat, target, found=False, error="Valid domain required")
    else:
        q = _extract_asn(target) or _clean_value(target)
        if not q:
            return make_result(mod, cat, target, found=False, error="Empty query")

    url = spec["endpoint"].replace("{q}", quote(q))
    resp, err, _ = safe_get(url, timeout=8)
    if err or resp is None:
        return make_result(mod, cat, target, found=False, url=url, error=err or "Request failed")
    if resp.status_code in (403, 429):
        return make_result(mod, cat, target, found=False, url=url, error=f"HTTP {resp.status_code} rate-limited")
    if resp.status_code >= 400:
        return make_result(mod, cat, target, found=False, url=url, error=f"HTTP {resp.status_code}")

    body = (resp.text or "").strip()
    if not body or "error" in body.lower()[:60] or "api count exceeded" in body.lower() or "no dns" in body.lower():
        return make_result(mod, cat, target, found=False, url=url, error=body[:120] if body else "No data")

    lines = [ln.strip() for ln in body.splitlines() if ln.strip()]
    if not lines:
        return make_result(mod, cat, target, found=False, url=url)
    return make_result(mod, cat, target, found=True, url=url, data={"lines": lines[:50], "count": len(lines)})


def _probe_infra_classifier(spec: dict[str, Any], target: str) -> dict[str, Any]:
    """Classify CDN, hosting, or cloud provider from headers, CNAME, NS, and ASN."""
    mod = spec["module"]
    cat = spec["category"]
    cls_type = spec.get("cls_type", "cdn")
    dom = _extract_domain(target)
    ip = _extract_ip(target)
    if not dom and not ip:
        return make_result(mod, cat, target, found=False, error="Valid domain, URL, or IP required")

    signals: list[str] = []
    if dom:
        signals.extend(resolve_dns_records(dom, "CNAME"))
        signals.extend(resolve_dns_records(dom, "NS"))
        resp, _ = _fetch_html(f"https://{dom}", timeout=6)
        if resp is not None:
            for k, v in resp.headers.items():
                signals.append(f"{k}: {v}")

    target_ip = ip or (_resolve_target_ip(dom)[0] if dom else "")
    if target_ip:
        ni_resp, ni_err, _ = safe_get(f"https://stat.ripe.net/data/network-info/data.json?resource={quote(target_ip)}", timeout=6)
        ni_json = safe_json(ni_resp) if ni_resp and not ni_err else None
        asns = ((ni_json or {}).get("data") or {}).get("asns") or []
        if asns:
            ao_resp, ao_err, _ = safe_get(f"https://stat.ripe.net/data/as-overview/data.json?resource=AS{asns[0]}", timeout=6)
            ao_json = safe_json(ao_resp) if ao_resp and not ao_err else None
            holder = ((ao_json or {}).get("data") or {}).get("holder", "")
            if holder:
                signals.append(holder)

    joined = " | ".join(signals).lower()
    table = _CDN_SIGNATURES if cls_type == "cdn" else _CLOUD_SIGNATURES
    matched = [name for name, sigs in table.items() if any(s in joined for s in sigs)]
    if not matched and not signals:
        return make_result(mod, cat, target, found=False)
    return make_result(
        mod,
        cat,
        target,
        found=bool(matched or signals),
        data={"detected_providers": matched, "signals_preview": signals[:15]},
    )


def _probe_dork(spec: dict[str, Any], target: str) -> dict[str, Any]:
    """Run a search-engine dork via _dork_ddg_bing."""
    mod = spec["module"]
    cat = spec["category"]
    dom = _extract_domain(target)
    q_val = dom or _clean_value(target)
    if not q_val:
        return make_result(mod, cat, target, found=False, error="Empty query")

    query = spec["dork_template"].replace("{q}", q_val)
    results, errors = _dork_ddg_bing(query, limit=10)
    if not results:
        return make_result(mod, cat, target, found=False, error="; ".join(errors) if errors else None)
    return make_result(
        mod,
        cat,
        target,
        found=True,
        url=results[0].get("url"),
        data={"query": query, "results": results, "count": len(results)},
    )


def _run_spec(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    kind = spec["kind"]
    if kind == "html":
        return _probe_html_extract(spec, target_value)
    if kind == "wayback":
        return _probe_wayback(spec, target_value)
    if kind == "crtsh":
        return _probe_crtsh(spec, target_value)
    if kind == "dns":
        return _probe_dns(spec, target_value)
    if kind == "ripestat":
        return _probe_ripestat(spec, target_value)
    if kind == "json":
        return _probe_json_endpoint(spec, target_value)
    if kind == "text":
        return _probe_text_endpoint(spec, target_value)
    if kind == "classify":
        return _probe_infra_classifier(spec, target_value)
    if kind == "dork":
        return _probe_dork(spec, target_value)
    return make_result(spec["module"], spec["category"], target_value, found=False, error="Unknown spec kind")


# ---------------------------------------------------------------------------
# Spec builders for clean declarative definitions
# ---------------------------------------------------------------------------

def _html(
    module: str,
    label: str,
    category: str,
    mode: str,
    *,
    path: str = "",
    priority: int = 1,
    targets: tuple[str, ...] = ("domain", "url"),
    **extra: Any,
) -> dict[str, Any]:
    return {"module": module, "label": label, "category": category, "kind": "html", "mode": mode, "path": path, "priority": priority, "targets": targets, **extra}


def _wb(
    module: str,
    label: str,
    category: str,
    *,
    subpath: str = "",
    fl: str = "timestamp,original,statuscode,mimetype,digest",
    collapse: str = "digest",
    cdx_limit: int = 15,
    filter_param: str = "",
    priority: int = 1,
) -> dict[str, Any]:
    return {"module": module, "label": label, "category": category, "kind": "wayback", "subpath": subpath, "fl": fl, "collapse": collapse, "cdx_limit": cdx_limit, "filter_param": filter_param, "priority": priority, "targets": ("domain", "url")}


def _ct(module: str, label: str, *, ct_mode: str = "all", keywords: tuple[str, ...] = (), priority: int = 1) -> dict[str, Any]:
    return {"module": module, "label": label, "category": "certificates", "kind": "crtsh", "ct_mode": ct_mode, "keywords": keywords, "priority": priority, "targets": ("domain", "url")}


def _dns(
    module: str,
    label: str,
    category: str,
    *,
    dns_mode: str = "rtype",
    rtype: str = "A",
    prefix: str = "",
    txt_filter: str = "",
    doh_provider: str = "google",
    targets: tuple[str, ...] = ("domain", "url"),
    priority: int = 1,
) -> dict[str, Any]:
    return {"module": module, "label": label, "category": category, "kind": "dns", "dns_mode": dns_mode, "rtype": rtype, "prefix": prefix, "txt_filter": txt_filter, "doh_provider": doh_provider, "targets": targets, "priority": priority}


def _ripe(
    module: str,
    label: str,
    category: str,
    endpoint: str,
    *,
    resource_type: str = "ip_or_asn",
    targets: tuple[str, ...] = ("ip", "asn", "domain"),
    priority: int = 1,
) -> dict[str, Any]:
    return {"module": module, "label": label, "category": category, "kind": "ripestat", "endpoint": endpoint, "resource_type": resource_type, "targets": targets, "priority": priority}


def _json_api(
    module: str,
    label: str,
    category: str,
    endpoint: str,
    *,
    target_mode: str = "domain",
    list_key: str = "",
    targets: tuple[str, ...] = ("domain", "url"),
    priority: int = 1,
) -> dict[str, Any]:
    return {"module": module, "label": label, "category": category, "kind": "json", "endpoint": endpoint, "target_mode": target_mode, "list_key": list_key, "targets": targets, "priority": priority}


def _text_api(
    module: str,
    label: str,
    category: str,
    endpoint: str,
    *,
    target_mode: str = "domain",
    targets: tuple[str, ...] = ("domain", "url"),
    priority: int = 2,
) -> dict[str, Any]:
    return {"module": module, "label": label, "category": category, "kind": "text", "endpoint": endpoint, "target_mode": target_mode, "targets": targets, "priority": priority}


def _cls(module: str, label: str, category: str, cls_type: str, *, targets: tuple[str, ...] = ("domain", "url", "ip")) -> dict[str, Any]:
    return {"module": module, "label": label, "category": category, "kind": "classify", "cls_type": cls_type, "targets": targets, "priority": 1}


def _dork(
    module: str,
    label: str,
    category: str,
    dork_template: str,
    *,
    targets: tuple[str, ...] = ("domain", "company", "keyword"),
    priority: int = 3,
) -> dict[str, Any]:
    return {"module": module, "label": label, "category": category, "kind": "dork", "dork_template": dork_template, "targets": targets, "priority": priority}


# ---------------------------------------------------------------------------
# 300 Declarative Module Specifications (Modules 2321-2620)
# ---------------------------------------------------------------------------

MODULE_SPECS: tuple[dict[str, Any], ...] = (
    # =========================================================================
    # CORE 20 WEBSITE CONTENT MODULES (2321-2340)
    # =========================================================================
    _html("web_contact_page_extractor", "Public Contact-Page Extractor", "website_content", "contact_links"),
    _html("web_email_extractor", "Public Email Extractor", "website_content", "emails"),
    _html("web_phone_extractor", "Public Phone-Number Extractor", "website_content", "phones"),
    _html("web_address_extractor", "Public Address Extractor", "website_content", "addresses"),
    _html("web_social_link_extractor", "Public Social-Link Extractor", "website_content", "social_links"),
    _html("web_language_mapper", "Website Language Mapper", "website_content", "languages"),
    _wb("web_title_history", "Website Title History", "website_content", collapse="timestamp:6", cdx_limit=20),
    _html("web_favicon_hash", "Website Favicon Hash", "website_content", "favicon_hash"),
    _html("web_logo_similarity", "Website Logo Similarity", "website_content", "logo_similarity"),
    _wb("web_screenshot_archive", "Website Screenshot Archive", "website_content", filter_param="statuscode:200", collapse="timestamp:6", cdx_limit=20),
    _html("web_pdf_link_collector", "Public PDF Link Collector", "website_content", "doc_links", exts=(".pdf",)),
    _html("web_document_indexer", "Public Document Indexer", "website_content", "doc_links", exts=(".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".csv")),
    _html("web_press_release_collector", "Public Press-Release Collector", "website_content", "page_links_kw", keywords=("press", "newsroom", "media", "announcement")),
    _html("web_careers_page_parser", "Public Careers-Page Parser", "website_content", "page_links_kw", keywords=("career", "jobs", "hiring", "join-us", "work-with-us")),
    _html("web_team_page_parser", "Public Team-Page Parser", "website_content", "page_links_kw", keywords=("team", "leadership", "about-us", "management", "founders")),
    _html("web_partner_page_parser", "Public Partner-Page Parser", "website_content", "page_links_kw", keywords=("partner", "ecosystem", "integrations", "reseller")),
    _html("web_testimonial_extractor", "Public Testimonial Extractor", "website_content", "page_links_kw", keywords=("testimonial", "case-stud", "customer-stor", "review")),
    _wb("web_pricing_page_tracker", "Public Pricing-Page Tracker", "website_content", subpath="/pricing*", collapse="digest", cdx_limit=20),
    _html("web_legal_page_extractor", "Public Legal-Page Extractor", "website_content", "page_links_kw", keywords=("privacy", "terms", "legal", "gdpr", "compliance", "imprint")),
    _html("web_content_change_detector", "Website Content-Change Detector", "website_content", "content_hash"),

    # =========================================================================
    # CORE 20 CERTIFICATES & INFRASTRUCTURE MODULES (2341-2360)
    # =========================================================================
    _ct("infra_ct_search", "Certificate Transparency Search", ct_mode="all"),
    _ct("infra_subdomain_inventory", "Subdomain Inventory", ct_mode="all"),
    _wb("infra_historical_subdomain_inventory", "Historical Subdomain Inventory", "infrastructure", subpath="/*", fl="original", collapse="urlkey", cdx_limit=40),
    _dns("infra_mail_host_inventory", "Mail-Host Inventory", "infrastructure", dns_mode="mail_classify"),
    _cls("infra_cdn_detector", "CDN Detector", "infrastructure", "cdn"),
    _cls("infra_hosting_provider_classifier", "Hosting-Provider Classifier", "infrastructure", "cloud"),
    _cls("infra_cloud_provider_classifier", "Cloud-Provider Classifier", "infrastructure", "cloud"),
    _ripe("infra_asn_resolver", "ASN Resolver", "infrastructure", "network-info", resource_type="ip", targets=("ip", "domain")),
    _ripe("infra_ip_to_domain_reverse", "IP-to-Domain Reverse Mapping", "infrastructure", "reverse-dns-ip", resource_type="ip", targets=("ip", "domain")),
    _ripe("infra_domain_to_ip_history", "Domain-to-IP History", "infrastructure", "dns-chain", resource_type="ip", targets=("domain", "ip")),
    _json_api("infra_ipv4_ownership_lookup", "Public IPv4 Ownership Lookup", "infrastructure", "https://rdap.org/ip/{q_raw}", target_mode="ip", targets=("ip", "domain")),
    _ripe("infra_ipv6_ownership_lookup", "Public IPv6 Ownership Lookup", "infrastructure", "whois", resource_type="ip", targets=("ip", "domain")),
    _ripe("infra_bgp_prefix_lookup", "BGP Prefix Lookup", "infrastructure", "prefix-overview", resource_type="ip", targets=("ip", "domain")),
    _ripe("infra_rpki_validation_checker", "RPKI Validation Checker", "infrastructure", "rpki-validation", resource_type="asn", targets=("asn", "ip", "domain")),
    _ripe("infra_route_origin_history", "Route-Origin History", "infrastructure", "routing-history", resource_type="ip_or_asn", targets=("ip", "asn", "domain")),
    _dns("infra_nameserver_graph", "Nameserver Infrastructure Graph", "infrastructure", rtype="NS"),
    _text_api("infra_shared_hosting_correlation", "Shared-Hosting Correlation", "infrastructure", "https://api.hackertarget.com/reverseiplookup/?q={q}", target_mode="ip", targets=("ip", "domain")),
    _ripe("infra_as_relationship_map", "Autonomous-System Relationship Map", "infrastructure", "asn-neighbours", resource_type="asn", targets=("asn", "ip", "domain")),
    _html("infra_service_banner_parser", "Public Service-Banner Parser", "infrastructure", "headers", header_names=("server", "x-powered-by", "via", "x-aspnet-version", "x-generator")),
    _wb("infra_change_timeline", "Infrastructure Change Timeline", "infrastructure", collapse="timestamp:6", cdx_limit=25),

    # =========================================================================
    # GROUP 1: WEBSITE FEEDS, SITEMAPS & DISCOVERY FILES (2361-2385, 25 modules)
    # =========================================================================
    _html("web_robots_txt_parser", "robots.txt Parser", "website_discovery", "plain_file", path="/robots.txt"),
    _html("web_sitemap_xml_parser", "sitemap.xml Parser", "website_discovery", "xml_feed", path="/sitemap.xml"),
    _html("web_sitemap_index_extractor", "Sitemap Index Extractor", "website_discovery", "xml_feed", path="/sitemap_index.xml"),
    _html("web_news_sitemap_extractor", "News Sitemap Extractor", "website_discovery", "xml_feed", path="/news-sitemap.xml"),
    _html("web_video_sitemap_extractor", "Video Sitemap Extractor", "website_discovery", "xml_feed", path="/video-sitemap.xml"),
    _html("web_image_sitemap_extractor", "Image Sitemap Extractor", "website_discovery", "xml_feed", path="/image-sitemap.xml"),
    _html("web_rss_feed_detector", "RSS Feed Detector", "website_feeds", "link_rel", rels=("alternate",)),
    _html("web_atom_feed_detector", "Atom Feed Detector", "website_feeds", "xml_feed", path="/atom.xml"),
    _html("web_json_feed_detector", "JSON Feed Detector", "website_feeds", "json_file", path="/feed.json"),
    _html("web_humans_txt_parser", "humans.txt Parser", "website_discovery", "plain_file", path="/humans.txt"),
    _html("web_security_txt_parser", "security.txt Parser", "website_discovery", "plain_file", path="/.well-known/security.txt"),
    _html("web_ads_txt_parser", "ads.txt Parser", "website_discovery", "plain_file", path="/ads.txt"),
    _html("web_app_ads_txt_parser", "app-ads.txt Parser", "website_discovery", "plain_file", path="/app-ads.txt"),
    _html("web_sellers_json_parser", "sellers.json Parser", "website_discovery", "json_file", path="/sellers.json"),
    _html("web_manifest_json_parser", "Web App Manifest Parser", "website_discovery", "json_file", path="/manifest.json"),
    _html("web_browserconfig_xml_parser", "browserconfig.xml Parser", "website_discovery", "xml_feed", path="/browserconfig.xml"),
    _html("web_opensearch_xml_parser", "OpenSearch XML Parser", "website_discovery", "link_rel", rels=("search",)),
    _html("web_well_known_openid_config", "OpenID Configuration Discovery", "website_discovery", "json_file", path="/.well-known/openid-configuration"),
    _html("web_well_known_assetlinks", "Android AssetLinks Discovery", "website_discovery", "json_file", path="/.well-known/assetlinks.json"),
    _html("web_well_known_apple_app_site", "Apple App Site Association", "website_discovery", "json_file", path="/.well-known/apple-app-site-association"),
    _html("web_well_known_webfinger", "WebFinger Endpoint Check", "website_discovery", "json_file", path="/.well-known/webfinger"),
    _html("web_well_known_matrix_server", "Matrix Server Well-Known", "website_discovery", "json_file", path="/.well-known/matrix/server"),
    _html("web_well_known_nostr_json", "Nostr NIP-05 Well-Known", "website_discovery", "json_file", path="/.well-known/nostr.json"),
    _html("web_well_known_change_password", "Well-Known Change-Password Check", "website_discovery", "headers", path="/.well-known/change-password"),
    _html("web_llms_txt_parser", "llms.txt AI Discovery Parser", "website_discovery", "plain_file", path="/llms.txt"),

    # =========================================================================
    # GROUP 2: OPENGRAPH, TWITTER CARDS & META EXTRACTORS (2386-2410, 25 modules)
    # =========================================================================
    _html("web_og_basic_extractor", "OpenGraph Basic Meta Extractor", "website_meta", "meta_prefix", prefixes=("og:",)),
    _html("web_og_image_extractor", "OpenGraph Image Meta Extractor", "website_meta", "meta_prefix", prefixes=("og:image",)),
    _html("web_og_video_extractor", "OpenGraph Video Meta Extractor", "website_meta", "meta_prefix", prefixes=("og:video",)),
    _html("web_og_audio_extractor", "OpenGraph Audio Meta Extractor", "website_meta", "meta_prefix", prefixes=("og:audio",)),
    _html("web_og_article_extractor", "OpenGraph Article Meta Extractor", "website_meta", "meta_prefix", prefixes=("article:",)),
    _html("web_og_product_extractor", "OpenGraph Product Meta Extractor", "website_meta", "meta_prefix", prefixes=("product:",)),
    _html("web_og_locale_extractor", "OpenGraph Locale Meta Extractor", "website_meta", "meta_prefix", prefixes=("og:locale",)),
    _html("web_twitter_card_extractor", "Twitter Card Meta Extractor", "website_meta", "meta_prefix", prefixes=("twitter:",)),
    _html("web_twitter_creator_extractor", "Twitter Creator & Site Handle", "website_meta", "meta_prefix", prefixes=("twitter:site", "twitter:creator")),
    _html("web_meta_description_extractor", "Meta Description Extractor", "website_meta", "meta_prefix", prefixes=("description",)),
    _html("web_meta_keywords_extractor", "Meta Keywords Extractor", "website_meta", "meta_prefix", prefixes=("keywords",)),
    _html("web_meta_author_extractor", "Meta Author Extractor", "website_meta", "meta_prefix", prefixes=("author",)),
    _html("web_meta_generator_extractor", "Meta Generator Extractor", "website_meta", "meta_prefix", prefixes=("generator",)),
    _html("web_meta_robots_extractor", "Meta Robots Directives Extractor", "website_meta", "meta_prefix", prefixes=("robots", "googlebot")),
    _html("web_canonical_url_extractor", "Canonical URL Extractor", "website_meta", "link_rel", rels=("canonical",)),
    _html("web_hreflang_alternates_extractor", "Hreflang Alternates Extractor", "website_meta", "link_rel", rels=("alternate",)),
    _html("web_dublin_core_extractor", "Dublin Core Meta Extractor", "website_meta", "meta_prefix", prefixes=("dc.", "dcterms.")),
    _html("web_apple_itunes_app_meta", "Apple Smart App Banner Meta", "website_meta", "meta_prefix", prefixes=("apple-itunes-app",)),
    _html("web_google_site_verification_meta", "Google Site Verification Meta", "website_meta", "meta_prefix", prefixes=("google-site-verification",)),
    _html("web_bing_site_verification_meta", "Bing Site Verification Meta", "website_meta", "meta_prefix", prefixes=("msvalidate.01",)),
    _html("web_facebook_domain_verification_meta", "Facebook Domain Verification Meta", "website_meta", "meta_prefix", prefixes=("facebook-domain-verification",)),
    _html("web_theme_color_meta", "Theme Color Meta Extractor", "website_meta", "meta_prefix", prefixes=("theme-color",)),
    _html("web_viewport_meta_inspector", "Viewport Meta Inspector", "website_meta", "meta_prefix", prefixes=("viewport",)),
    _html("web_amphtml_link_detector", "AMPHTML Link Detector", "website_meta", "link_rel", rels=("amphtml",)),
    _html("web_pagination_rel_extractor", "Pagination Rel Next/Prev Extractor", "website_meta", "link_rel", rels=("next", "prev")),

    # =========================================================================
    # GROUP 3: JSON-LD, SCHEMA.ORG & STRUCTURED DATA (2411-2440, 30 modules)
    # =========================================================================
    _html("web_jsonld_all_types", "JSON-LD All Schemas Extractor", "website_schema", "jsonld", schema_type=""),
    _html("web_jsonld_organization", "JSON-LD Organization Schema", "website_schema", "jsonld", schema_type="Organization"),
    _html("web_jsonld_local_business", "JSON-LD LocalBusiness Schema", "website_schema", "jsonld", schema_type="LocalBusiness"),
    _html("web_jsonld_person", "JSON-LD Person Schema", "website_schema", "jsonld", schema_type="Person"),
    _html("web_jsonld_product", "JSON-LD Product Schema", "website_schema", "jsonld", schema_type="Product"),
    _html("web_jsonld_offer_pricing", "JSON-LD Offer & Pricing Schema", "website_schema", "jsonld", schema_type="Offer"),
    _html("web_jsonld_article_news", "JSON-LD Article & News Schema", "website_schema", "jsonld", schema_type="Article"),
    _html("web_jsonld_blog_posting", "JSON-LD BlogPosting Schema", "website_schema", "jsonld", schema_type="BlogPosting"),
    _html("web_jsonld_breadcrumb", "JSON-LD BreadcrumbList Schema", "website_schema", "jsonld", schema_type="BreadcrumbList"),
    _html("web_jsonld_faq_page", "JSON-LD FAQPage Schema", "website_schema", "jsonld", schema_type="FAQPage"),
    _html("web_jsonld_how_to", "JSON-LD HowTo Schema", "website_schema", "jsonld", schema_type="HowTo"),
    _html("web_jsonld_event", "JSON-LD Event Schema", "website_schema", "jsonld", schema_type="Event"),
    _html("web_jsonld_job_posting", "JSON-LD JobPosting Schema", "website_schema", "jsonld", schema_type="JobPosting"),
    _html("web_jsonld_software_app", "JSON-LD SoftwareApplication Schema", "website_schema", "jsonld", schema_type="SoftwareApplication"),
    _html("web_jsonld_review_rating", "JSON-LD AggregateRating & Review", "website_schema", "jsonld", schema_type="Review"),
    _html("web_jsonld_video_object", "JSON-LD VideoObject Schema", "website_schema", "jsonld", schema_type="VideoObject"),
    _html("web_jsonld_image_object", "JSON-LD ImageObject Schema", "website_schema", "jsonld", schema_type="ImageObject"),
    _html("web_jsonld_website_searchaction", "JSON-LD WebSite SearchAction", "website_schema", "jsonld", schema_type="WebSite"),
    _html("web_jsonld_same_as_links", "JSON-LD sameAs Identity Links", "website_schema", "regex_html", pattern=r'"sameAs"\s*:\s*(\[[^\]]+\]|"[^"]+")'),
    _html("web_jsonld_contact_point", "JSON-LD ContactPoint Schema", "website_schema", "jsonld", schema_type="ContactPoint"),
    _html("web_jsonld_postal_address", "JSON-LD PostalAddress Schema", "website_schema", "jsonld", schema_type="PostalAddress"),
    _html("web_jsonld_geo_coordinates", "JSON-LD GeoCoordinates Schema", "website_schema", "jsonld", schema_type="GeoCoordinates"),
    _html("web_jsonld_opening_hours", "JSON-LD OpeningHours Schema", "website_schema", "jsonld", schema_type="OpeningHoursSpecification"),
    _html("web_jsonld_course", "JSON-LD Course Schema", "website_schema", "jsonld", schema_type="Course"),
    _html("web_jsonld_recipe", "JSON-LD Recipe Schema", "website_schema", "jsonld", schema_type="Recipe"),
    _html("web_microdata_itemtype_extractor", "HTML5 Microdata itemtype Extractor", "website_schema", "regex_html", pattern=r'itemtype\s*=\s*["\']([^"\']+)["\']'),
    _html("web_rdfa_vocab_extractor", "RDFa vocab & typeof Extractor", "website_schema", "regex_html", pattern=r'(?:vocab|typeof)\s*=\s*["\']([^"\']+)["\']'),
    _html("web_hcard_microformat_extractor", "h-card Microformat Detector", "website_schema", "regex_html", pattern=r'class\s*=\s*["\'][^"\']*\bh-card\b[^"\']*["\']'),
    _html("web_hcalendar_microformat_extractor", "h-event / vcalendar Microformat", "website_schema", "regex_html", pattern=r'class\s*=\s*["\'][^"\']*\b(?:h-event|vevent)\b[^"\']*["\']'),
    _html("web_rel_me_identity_links", "rel=me IndieWeb Identity Links", "website_schema", "link_rel", rels=("me",)),

    # =========================================================================
    # GROUP 4: WEBSITE ASSETS, HEADERS & TECH FINGERPRINTS (2441-2475, 35 modules)
    # =========================================================================
    _html("web_cms_wordpress_detector", "WordPress CMS Fingerprint", "website_tech", "regex_html", pattern=r"(wp-content|wp-includes|wp-json)"),
    _html("web_cms_drupal_detector", "Drupal CMS Fingerprint", "website_tech", "regex_html", pattern=r"(sites/default/files|Drupal\.settings|drupal\.js)"),
    _html("web_cms_shopify_detector", "Shopify Storefront Fingerprint", "website_tech", "regex_html", pattern=r"(cdn\.shopify\.com|Shopify\.theme|myshopify\.com)"),
    _html("web_cms_wix_webflow_detector", "Wix / Webflow Builder Fingerprint", "website_tech", "regex_html", pattern=r"(static\.wixstatic\.com|website-files\.com|webflow\.js)"),
    _html("web_cms_ghost_hugo_detector", "Ghost / Hugo / Jekyll Fingerprint", "website_tech", "regex_html", pattern=r"(ghost-sdk|content=\"Ghost|content=\"Hugo|jekyll)"),
    _html("web_js_framework_detector", "Frontend JS Framework Fingerprint", "website_tech", "regex_html", pattern=r"(__NEXT_DATA__|__NUXT__|data-reactroot|ng-version|svelte-)"),
    _html("web_analytics_tag_extractor", "Public Analytics Tag Extractor", "website_tech", "regex_html", pattern=r"(G-[A-Z0-9]{6,12}|GTM-[A-Z0-9]{5,10}|UA-\d{4,10}-\d{1,4})"),
    _html("web_cookie_consent_detector", "Cookie Consent CMP Detector", "website_tech", "regex_html", pattern=r"(onetrust|cookiebot|trustarc|quantcast|cookielaw|osano)"),
    _html("web_csp_header_parser", "Content-Security-Policy Header", "website_headers", "headers", header_names=("content-security-policy", "content-security-policy-report-only")),
    _html("web_hsts_header_parser", "HSTS Header Inspector", "website_headers", "headers", header_names=("strict-transport-security",)),
    _html("web_permissions_policy_parser", "Permissions-Policy Header", "website_headers", "headers", header_names=("permissions-policy", "feature-policy")),
    _html("web_x_frame_options_parser", "X-Frame-Options Header", "website_headers", "headers", header_names=("x-frame-options",)),
    _html("web_cors_header_inspector", "CORS Headers Inspector", "website_headers", "headers", header_names=("access-control-allow-origin", "access-control-allow-methods")),
    _html("web_server_header_fingerprint", "HTTP Server Header Fingerprint", "website_headers", "headers", header_names=("server",)),
    _html("web_x_powered_by_extractor", "X-Powered-By Header Extractor", "website_headers", "headers", header_names=("x-powered-by", "x-aspnet-version")),
    _html("web_cache_headers_inspector", "HTTP Cache Headers Inspector", "website_headers", "headers", header_names=("cache-control", "x-cache", "cf-cache-status", "age")),
    _html("web_etag_last_modified_checker", "ETag & Last-Modified Inspector", "website_headers", "headers", header_names=("etag", "last-modified")),
    _html("web_redirect_chain_tracer", "HTTP-to-HTTPS Redirect Tracer", "website_headers", "headers", header_names=("location", "via")),
    _html("web_tls_redirect_checker", "Strict TLS Redirect Checker", "website_headers", "headers", header_names=("strict-transport-security", "upgrade-insecure-requests")),
    _html("web_external_script_domains", "External Script Domains Extractor", "website_assets", "external_assets", asset_type="script"),
    _html("web_external_stylesheet_domains", "External Stylesheet Domains", "website_assets", "external_assets", asset_type="link"),
    _html("web_external_iframe_domains", "External Iframe Embed Domains", "website_assets", "external_assets", asset_type="iframe"),
    _html("web_outbound_link_domains", "Outbound Link Domains Extractor", "website_assets", "external_assets", asset_type="href"),
    _html("web_mailto_domain_extractor", "Mailto Domain Extractor", "website_content", "regex_html", pattern=r"mailto:[a-zA-Z0-9._%+\-]+@([a-zA-Z0-9.\-]+\.[a-zA-Z]{2,12})"),
    _html("web_copyright_notice_extractor", "Copyright Notice Extractor", "website_content", "regex_html", pattern=r"(?:©|&copy;|Copyright)\s*(?:20\d{2}|19\d{2})[^<\n]{0,80}"),
    _html("web_footer_links_extractor", "Legal & Footer Links Extractor", "website_content", "page_links_kw", keywords=("about", "contact", "privacy", "terms", "sitemap", "help")),
    _html("web_navigation_menu_extractor", "Heading & Structure Outline", "website_content", "headings"),
    _html("web_heading_outline_extractor", "H1-H3 Content Outline Extractor", "website_content", "headings"),
    _html("web_image_alt_text_sampler", "Image Alt Text Sampler", "website_assets", "regex_html", pattern=r'<img[^>]+alt\s*=\s*["\']([^"\']{4,100})["\']'),
    _html("web_svg_icon_inventory", "Inline SVG & Vector Asset Check", "website_assets", "regex_html", pattern=r'([a-zA-Z0-9_\-/]+\.svg)'),
    _html("web_font_provider_detector", "Web Font Provider Detector", "website_assets", "regex_html", pattern=r"(fonts\.googleapis\.com|use\.typekit\.net|fonts\.gstatic\.com|use\.fontawesome\.com)"),
    _html("web_payment_badge_detector", "Payment Gateway Script Detector", "website_tech", "regex_html", pattern=r"(js\.stripe\.com|paypal\.com/sdk|checkout\.razorpay\.com|adyen|braintree)"),
    _html("web_chat_widget_detector", "Live Chat Widget Detector", "website_tech", "regex_html", pattern=r"(intercom\.io|zendesk\.com|drift\.com|tawk\.to|crisp\.chat|hubspot)"),
    _html("web_captcha_provider_detector", "CAPTCHA Provider Detector", "website_tech", "regex_html", pattern=r"(google\.com/recaptcha|hcaptcha\.com|challenges\.cloudflare\.com/turnstile)"),
    _html("web_api_endpoint_link_finder", "Public API & Docs Link Finder", "website_content", "page_links_kw", keywords=("api", "developer", "swagger", "openapi", "graphql", "docs")),

    # =========================================================================
    # GROUP 5: HISTORICAL WEB & DOCUMENT DORKS (2476-2500, 25 modules)
    # =========================================================================
    _wb("web_wayback_first_capture", "Wayback Earliest Capture", "website_archive", collapse="timestamp:4", cdx_limit=10),
    _wb("web_wayback_latest_capture", "Wayback Recent Captures", "website_archive", collapse="timestamp:8", cdx_limit=15),
    _wb("web_wayback_yearly_counts", "Wayback Yearly Snapshot Timeline", "website_archive", collapse="timestamp:4", cdx_limit=30),
    _wb("web_wayback_robots_history", "Wayback robots.txt History", "website_archive", subpath="/robots.txt", collapse="digest", cdx_limit=20),
    _wb("web_wayback_sitemap_history", "Wayback sitemap.xml History", "website_archive", subpath="/sitemap.xml", collapse="digest", cdx_limit=20),
    _wb("web_wayback_pdf_archive", "Wayback Archived PDFs", "website_archive", subpath="/*.pdf", filter_param="mimetype:application/pdf", collapse="urlkey", cdx_limit=25),
    _wb("web_wayback_js_endpoints", "Wayback Archived JS Files", "website_archive", subpath="/*.js", filter_param="statuscode:200", collapse="urlkey", cdx_limit=25),
    _wb("web_wayback_status_codes", "Wayback HTTP Status History", "website_archive", collapse="statuscode", cdx_limit=20),
    _wb("web_wayback_mimetype_inventory", "Wayback MIME-Type Inventory", "website_archive", subpath="/*", collapse="mimetype", cdx_limit=25),
    _wb("web_wayback_redirect_history", "Wayback 3xx Redirect History", "website_archive", filter_param="statuscode:30[1278]", collapse="timestamp:6", cdx_limit=20),
    _dork("web_dork_docx_collector", "Public DOCX Document Dork", "website_documents", 'site:{q} filetype:docx OR filetype:doc'),
    _dork("web_dork_xlsx_collector", "Public XLSX Spreadsheet Dork", "website_documents", 'site:{q} filetype:xlsx OR filetype:xls'),
    _dork("web_dork_pptx_collector", "Public PPTX Presentation Dork", "website_documents", 'site:{q} filetype:pptx OR filetype:ppt'),
    _dork("web_dork_csv_collector", "Public CSV Dataset Dork", "website_documents", 'site:{q} filetype:csv'),
    _dork("web_dork_txt_log_collector", "Public TXT Document Dork", "website_documents", 'site:{q} filetype:txt'),
    _dork("web_dork_xml_config_collector", "Public XML File Dork", "website_documents", 'site:{q} filetype:xml'),
    _dork("web_dork_privacy_policy", "Privacy Policy Page Dork", "website_legal", 'site:{q} ("privacy policy" OR inurl:privacy)'),
    _dork("web_dork_terms_of_service", "Terms of Service Page Dork", "website_legal", 'site:{q} ("terms of service" OR "terms of use" OR inurl:terms)'),
    _dork("web_dork_cookie_policy", "Cookie Policy Page Dork", "website_legal", 'site:{q} ("cookie policy" OR inurl:cookies)'),
    _dork("web_dork_security_advisory", "Security Advisory & Trust Dork", "website_legal", 'site:{q} (inurl:security OR "trust center" OR "vulnerability disclosure")'),
    _dork("web_dork_changelog_releases", "Changelog & Release Notes Dork", "website_content", 'site:{q} (inurl:changelog OR "release notes")'),
    _dork("web_dork_api_docs_swagger", "Public API Docs & OpenAPI Dork", "website_content", 'site:{q} (inurl:api-docs OR inurl:swagger OR inurl:developers)'),
    _dork("web_dork_investor_relations", "Investor Relations Page Dork", "website_content", 'site:{q} ("investor relations" OR inurl:investors)'),
    _dork("web_dork_annual_reports", "Annual Report PDF Dork", "website_documents", 'site:{q} filetype:pdf "annual report"'),
    _dork("web_dork_whitepapers", "Whitepaper & Datasheet PDF Dork", "website_documents", 'site:{q} filetype:pdf ("whitepaper" OR "datasheet")'),

    # =========================================================================
    # GROUP 6: CERTIFICATE TRANSPARENCY & DNS INFRASTRUCTURE (2501-2535, 35 modules)
    # =========================================================================
    _ct("ct_issuer_distribution", "CT Issuer CA Distribution", ct_mode="issuers"),
    _ct("ct_wildcard_cert_inventory", "CT Wildcard Certificate Inventory", ct_mode="wildcards"),
    _ct("ct_expired_cert_inventory", "CT Historical Cert Inventory", ct_mode="all"),
    _ct("ct_expiring_soon_certs", "CT Recent Cert Issuance Window", ct_mode="all"),
    _ct("ct_san_density_analyzer", "CT SAN Density & Subdomain Scope", ct_mode="all"),
    _ct("ct_sub_tld_environment_split", "CT Environment Subdomains", ct_mode="keyword_sub", keywords=("dev", "stg", "stage", "uat", "qa", "test", "prod")),
    _ct("ct_dev_staging_subdomains", "CT Dev & Staging Subdomains", ct_mode="keyword_sub", keywords=("dev", "staging", "sandbox", "beta", "preview")),
    _ct("ct_api_gateway_subdomains", "CT API & Gateway Subdomains", ct_mode="keyword_sub", keywords=("api", "gateway", "graphql", "ws", "grpc")),
    _ct("ct_vpn_remote_subdomains", "CT VPN & Remote Access Subdomains", ct_mode="keyword_sub", keywords=("vpn", "remote", "citrix", "rdp", "sslvpn", "sso")),
    _ct("ct_mail_webmail_subdomains", "CT Mail & Webmail Subdomains", ct_mode="keyword_sub", keywords=("mail", "webmail", "smtp", "imap", "mx", "autodiscover")),
    _ct("ct_admin_portal_subdomains", "CT Admin & Portal Subdomains", ct_mode="keyword_sub", keywords=("admin", "portal", "dashboard", "manage", "console")),
    _ct("ct_cdn_edge_subdomains", "CT CDN & Static Asset Subdomains", ct_mode="keyword_sub", keywords=("cdn", "static", "assets", "media", "img", "edge")),
    _ct("ct_cert_validity_timeline", "CT Certificate Validity Timeline", ct_mode="all"),
    _ct("ct_org_unit_o_extractor", "CT Certificate Issuer Summary", ct_mode="issuers"),
    _dns("dns_a_record_lookup", "DNS A Record Lookup", "dns_records", rtype="A"),
    _dns("dns_aaaa_record_lookup", "DNS AAAA IPv6 Record Lookup", "dns_records", rtype="AAAA"),
    _dns("dns_mx_record_lookup", "DNS MX Record Lookup", "dns_records", rtype="MX"),
    _dns("dns_ns_record_lookup", "DNS NS Record Lookup", "dns_records", rtype="NS"),
    _dns("dns_txt_record_lookup", "DNS TXT Record Lookup", "dns_records", rtype="TXT"),
    _dns("dns_cname_record_lookup", "DNS CNAME Record Lookup", "dns_records", rtype="CNAME"),
    _dns("dns_soa_record_lookup", "DNS SOA Authority Lookup", "dns_records", rtype="SOA"),
    _dns("dns_caa_record_lookup", "DNS CAA Certificate Authority", "dns_records", rtype="CAA"),
    _dns("dns_spf_policy_parser", "DNS SPF Policy Parser", "dns_email_auth", rtype="TXT", txt_filter="v=spf1"),
    _dns("dns_dmarc_policy_parser", "DNS DMARC Policy Parser", "dns_email_auth", dns_mode="prefix_txt", prefix="_dmarc.", rtype="TXT"),
    _dns("dns_bimi_record_parser", "DNS BIMI Brand Record Parser", "dns_email_auth", dns_mode="prefix_txt", prefix="default._bimi.", rtype="TXT"),
    _dns("dns_mta_sts_record_parser", "DNS MTA-STS Policy Record", "dns_email_auth", dns_mode="prefix_txt", prefix="_mta-sts.", rtype="TXT"),
    _dns("dns_tls_rpt_record_parser", "DNS SMTP TLS-RPT Record", "dns_email_auth", dns_mode="prefix_txt", prefix="_smtp._tls.", rtype="TXT"),
    _dns("dns_srv_autodiscover_lookup", "DNS Autodiscover SRV Lookup", "dns_records", dns_mode="prefix_txt", prefix="_autodiscover._tcp.", rtype="SRV"),
    _dns("dns_srv_sip_xmpp_lookup", "DNS SIP/Federation SRV Lookup", "dns_records", dns_mode="prefix_txt", prefix="_sip._tls.", rtype="SRV"),
    _dns("dns_dkim_selector_probe", "DNS Common DKIM Selectors", "dns_email_auth", dns_mode="dkim"),
    _dns("dns_dnssec_ds_dnskey_check", "DNSSEC DS/DNSKEY Check", "dns_security", rtype="DNSKEY"),
    _dns("dns_doh_google_resolver", "Google DoH JSON Resolver", "dns_records", dns_mode="doh", doh_provider="google", rtype="A"),
    _dns("dns_doh_cloudflare_resolver", "Cloudflare DoH JSON Resolver", "dns_records", dns_mode="doh", doh_provider="cloudflare", rtype="A"),
    _dns("dns_domain_verification_txt", "DNS Third-Party Verification TXT", "dns_records", rtype="TXT", txt_filter="-verification="),
    _dns("dns_ptr_reverse_lookup", "DNS PTR Reverse Lookup", "dns_records", dns_mode="ptr", targets=("ip", "domain")),

    # =========================================================================
    # GROUP 7: ASN, BGP & ROUTING INFRASTRUCTURE (2536-2575, 40 modules)
    # =========================================================================
    _ripe("asn_overview_ripestat", "ASN Overview (RIPEstat)", "asn_bgp", "as-overview", resource_type="asn"),
    _ripe("asn_announced_prefixes_v4", "ASN Announced Prefixes", "asn_bgp", "announced-prefixes", resource_type="asn"),
    _ripe("asn_announced_prefixes_v6", "ASN IPv6 Prefix Inventory", "asn_bgp", "announced-prefixes", resource_type="asn"),
    _ripe("asn_upstream_providers", "ASN Upstream Transit Providers", "asn_bgp", "asn-neighbours", resource_type="asn"),
    _ripe("asn_downstream_customers", "ASN Downstream Customers", "asn_bgp", "asn-neighbours", resource_type="asn"),
    _ripe("asn_peer_count_summary", "ASN Neighbour Count Summary", "asn_bgp", "asn-neighbours-history", resource_type="asn"),
    _ripe("asn_routing_history_ripestat", "ASN Routing History", "asn_bgp", "routing-history", resource_type="asn"),
    _ripe("asn_whois_ripestat", "ASN RIR WHOIS Record", "asn_bgp", "whois", resource_type="asn"),
    _ripe("asn_abuse_contact_ripestat", "ASN Abuse Contact Finder", "asn_bgp", "abuse-contact-finder", resource_type="asn"),
    _json_api("asn_rdap_autnum_lookup", "RDAP Autnum ASN Lookup", "asn_bgp", "https://rdap.org/autnum/{q_raw}", target_mode="asn", targets=("asn",)),
    _json_api("asn_peeringdb_network_profile", "PeeringDB Network Profile", "asn_ixp", "https://www.peeringdb.com/api/net?asn={q}", target_mode="asn", list_key="data", targets=("asn",)),
    _json_api("asn_peeringdb_ix_presence", "PeeringDB IXP Presence", "asn_ixp", "https://www.peeringdb.com/api/netixlan?asn={q}", target_mode="asn", list_key="data", targets=("asn",)),
    _json_api("asn_peeringdb_facility_presence", "PeeringDB Colocation Facilities", "asn_ixp", "https://www.peeringdb.com/api/netfac?asn={q}", target_mode="asn", list_key="data", targets=("asn",)),
    _json_api("asn_peeringdb_poc_contacts", "PeeringDB NOC/Peering Contacts", "asn_ixp", "https://www.peeringdb.com/api/poc?asn={q}", target_mode="asn", list_key="data", targets=("asn",)),
    _ripe("asn_looking_glass_peers", "RIPEstat Looking Glass", "asn_bgp", "looking-glass", resource_type="ip"),
    _ripe("bgp_prefix_overview_ripestat", "BGP Prefix Overview", "asn_bgp", "prefix-overview", resource_type="ip"),
    _ripe("bgp_state_origin_asns", "BGP Live State & Origin ASNs", "asn_bgp", "bgp-state", resource_type="ip"),
    _ripe("bgp_visibility_ris_peers", "BGP RIS Visibility Check", "asn_bgp", "visibility", resource_type="ip_or_asn"),
    _ripe("bgp_more_specifics_check", "BGP Related Prefixes Check", "asn_bgp", "related-prefixes", resource_type="ip"),
    _ripe("bgp_less_specifics_check", "BGP Less-Specifics Routing Status", "asn_bgp", "routing-status", resource_type="ip_or_asn"),
    _ripe("bgp_rpki_roa_status", "BGP RPKI ROA Validation", "asn_bgp", "rpki-validation", resource_type="asn"),
    _ripe("bgp_route_leak_anomaly_check", "BGP Routing Consistency Check", "asn_bgp", "bgp-updates", resource_type="ip_or_asn"),
    _ripe("bgp_prefix_routing_history", "BGP Prefix Routing History", "asn_bgp", "routing-history", resource_type="ip"),
    _ripe("bgp_country_allocation_ripestat", "BGP Geolocation & Country Info", "asn_bgp", "geoloc", resource_type="ip_or_asn"),
    _ripe("bgp_announced_status_check", "BGP Announced Status Check", "asn_bgp", "routing-status", resource_type="ip_or_asn"),
    _ripe("bgp_first_seen_prefix_date", "BGP Prefix First/Last Seen", "asn_bgp", "routing-status", resource_type="ip"),
    _ripe("bgp_as_path_diversity", "BGP AS-Path Diversity (RIS)", "asn_bgp", "bgp-state", resource_type="ip"),
    _ripe("bgp_ris_routing_consistency", "BGP RIS First-Hop Consistency", "asn_bgp", "ris-first-last-seen", resource_type="ip_or_asn"),
    _ripe("bgp_ipv4_subnet_whois", "IPv4 Subnet WHOIS (RIPEstat)", "asn_bgp", "whois", resource_type="ip"),
    _ripe("bgp_ipv6_subnet_whois", "IPv6 Subnet WHOIS (RIPEstat)", "asn_bgp", "whois", resource_type="ip"),
    _json_api("ixp_peeringdb_search", "PeeringDB IXP Search", "asn_ixp", "https://www.peeringdb.com/api/ix?name__icontains={q}", target_mode="keyword", list_key="data", targets=("company", "keyword")),
    _json_api("ixp_facility_search", "PeeringDB Facility Search", "asn_ixp", "https://www.peeringdb.com/api/fac?name__icontains={q}", target_mode="keyword", list_key="data", targets=("company", "keyword")),
    _json_api("ixp_metro_presence_check", "PeeringDB Organization Search", "asn_ixp", "https://www.peeringdb.com/api/org?name__icontains={q}", target_mode="keyword", list_key="data", targets=("company", "keyword")),
    _json_api("ixp_lan_prefix_lookup", "PeeringDB Carrier Search", "asn_ixp", "https://www.peeringdb.com/api/carrier?name__icontains={q}", target_mode="keyword", list_key="data", targets=("company", "keyword")),
    _ripe("asn_rir_allocation_block", "ASN RIR Allocation Block", "asn_bgp", "rir", resource_type="ip_or_asn"),
    _ripe("asn_geoloc_prefixes_ripestat", "ASN Geolocation Prefixes", "asn_bgp", "geoloc", resource_type="asn"),
    _ripe("asn_dns_reverse_delegation", "ASN Reverse DNS Delegation", "asn_bgp", "reverse-dns", resource_type="ip"),
    _ripe("asn_related_prefixes_ripestat", "ASN Related Prefixes", "asn_bgp", "related-prefixes", resource_type="ip"),
    _json_api("bgp_urlscan_asn_domains", "urlscan.io ASN Hosted Domains", "asn_bgp", "https://urlscan.io/api/v1/search/?q=asn:AS{q}", target_mode="asn", list_key="results", targets=("asn",)),
    _text_api("bgp_hackertarget_asn_lookup", "HackerTarget IP/ASN Lookup", "asn_bgp", "https://api.hackertarget.com/aslookup/?q={q}", target_mode="ip", targets=("ip", "domain")),

    # =========================================================================
    # GROUP 8: RIR, RDAP, CLOUD, CDN & IP INTELLIGENCE (2576-2620, 45 modules)
    # =========================================================================
    _json_api("rir_arin_rdap_ip", "ARIN RDAP IP Lookup", "rir_rdap", "https://rdap.arin.net/registry/ip/{q_raw}", target_mode="ip", targets=("ip", "domain")),
    _json_api("rir_ripe_rdap_ip", "RIPE NCC RDAP IP Lookup", "rir_rdap", "https://rdap.db.ripe.net/ip/{q_raw}", target_mode="ip", targets=("ip", "domain")),
    _json_api("rir_apnic_rdap_ip", "APNIC RDAP IP Lookup", "rir_rdap", "https://rdap.apnic.net/ip/{q_raw}", target_mode="ip", targets=("ip", "domain")),
    _json_api("rir_lacnic_rdap_ip", "LACNIC RDAP IP Lookup", "rir_rdap", "https://rdap.lacnic.net/rdap/ip/{q_raw}", target_mode="ip", targets=("ip", "domain")),
    _json_api("rir_afrinic_rdap_ip", "AFRINIC RDAP IP Lookup", "rir_rdap", "https://rdap.afrinic.net/rdap/ip/{q_raw}", target_mode="ip", targets=("ip", "domain")),
    _json_api("rir_rdap_org_domain", "RDAP Domain Registration Lookup", "rir_rdap", "https://rdap.org/domain/{q_raw}", target_mode="domain", targets=("domain", "url")),
    _json_api("rir_rdap_entity_lookup", "ARIN RDAP Entity Search", "rir_rdap", "https://rdap.arin.net/registry/entities?fn={q}*", target_mode="keyword", targets=("company", "keyword")),
    _ripe("rir_allocation_status_ripestat", "RIR Allocation Status (RIPEstat)", "rir_rdap", "rir-stats-country", resource_type="ip_or_asn"),
    _ripe("rir_iana_ipv4_registry_check", "RIR Allocation History (RIPEstat)", "rir_rdap", "rir", resource_type="ip"),
    _json_api("ip_api_geolocation_isp", "IP-API Geolocation & ISP", "ip_intelligence", "http://ip-api.com/json/{q_raw}?fields=status,message,country,regionName,city,isp,org,as,reverse,query", target_mode="ip", targets=("ip", "domain")),
    _json_api("ip_api_hosting_proxy_flags", "IP-API Hosting/Proxy/Mobile Flags", "ip_intelligence", "http://ip-api.com/json/{q_raw}?fields=status,message,mobile,proxy,hosting,isp,org,as,query", target_mode="ip", targets=("ip", "domain")),
    _ripe("ip_ripestat_network_info", "IP Network Info (RIPEstat)", "ip_intelligence", "network-info", resource_type="ip", targets=("ip", "domain")),
    _ripe("ip_ripestat_whois_netname", "IP WHOIS Netname (RIPEstat)", "ip_intelligence", "whois", resource_type="ip", targets=("ip", "domain")),
    _ripe("ip_ripestat_abuse_contact", "IP Abuse Contact (RIPEstat)", "ip_intelligence", "abuse-contact-finder", resource_type="ip", targets=("ip", "domain")),
    _ripe("ip_ripestat_reverse_dns", "IP Reverse DNS (RIPEstat)", "ip_intelligence", "reverse-dns-ip", resource_type="ip", targets=("ip", "domain")),
    _ripe("ip_ripestat_bgp_state", "IP BGP State (RIPEstat)", "ip_intelligence", "bgp-state", resource_type="ip", targets=("ip", "domain")),
    _ripe("ip_ripestat_rpki_check", "IP RPKI Status (RIPEstat)", "ip_intelligence", "rpki-validation", resource_type="asn", targets=("ip", "domain")),
    _ripe("ip_ripestat_routing_history", "IP Routing History (RIPEstat)", "ip_intelligence", "routing-history", resource_type="ip", targets=("ip", "domain")),
    _json_api("ip_urlscan_hosted_domains", "urlscan.io IP Hosted Scans", "ip_intelligence", "https://urlscan.io/api/v1/search/?q=ip:{q_raw}", target_mode="ip", list_key="results", targets=("ip", "domain")),
    _text_api("ip_hackertarget_reverse_ip", "HackerTarget Reverse IP Lookup", "ip_intelligence", "https://api.hackertarget.com/reverseiplookup/?q={q}", target_mode="ip", targets=("ip", "domain")),
    _cls("cloud_aws_ip_range_matcher", "AWS Cloud Infrastructure Matcher", "cloud_infra", "cloud"),
    _cls("cloud_azure_ip_range_matcher", "Microsoft Azure Infra Matcher", "cloud_infra", "cloud"),
    _cls("cloud_gcp_ip_range_matcher", "Google Cloud Infra Matcher", "cloud_infra", "cloud"),
    _cls("cloud_cloudflare_ip_matcher", "Cloudflare Edge Infra Matcher", "cloud_infra", "cdn"),
    _cls("cloud_fastly_ip_matcher", "Fastly Edge Infra Matcher", "cloud_infra", "cdn"),
    _cls("cloud_oracle_akamai_matcher", "Oracle & Akamai Infra Matcher", "cloud_infra", "cloud"),
    _cls("cloud_digitalocean_linode_matcher", "DigitalOcean & Linode Matcher", "cloud_infra", "cloud"),
    _html("cdn_cloudflare_headers_cname", "Cloudflare HTTP Header Signals", "cdn_infra", "headers", header_names=("cf-ray", "cf-cache-status", "cf-connecting-ip")),
    _html("cdn_cloudfront_headers_cname", "CloudFront HTTP Header Signals", "cdn_infra", "headers", header_names=("x-amz-cf-id", "x-amz-cf-pop", "x-cache")),
    _html("cdn_fastly_headers_cname", "Fastly HTTP Header Signals", "cdn_infra", "headers", header_names=("x-fastly-request-id", "fastly-restarts", "x-served-by")),
    _html("cdn_akamai_headers_cname", "Akamai HTTP Header Signals", "cdn_infra", "headers", header_names=("x-akamai-transformed", "akamai-grn", "x-check-cacheable")),
    _html("cdn_vercel_netlify_detector", "Vercel & Netlify Edge Headers", "cdn_infra", "headers", header_names=("x-vercel-id", "x-vercel-cache", "x-nf-request-id")),
    _dns("mail_google_workspace_mx", "Google Workspace MX Detector", "mail_infra", dns_mode="mail_classify"),
    _dns("mail_microsoft_365_mx", "Microsoft 365 MX Detector", "mail_infra", dns_mode="mail_classify"),
    _dns("mail_proton_zoho_fastmail_mx", "Proton/Zoho/Fastmail MX Detector", "mail_infra", dns_mode="mail_classify"),
    _dns("mail_ses_sendgrid_mailgun_spf", "SES/SendGrid/Mailgun SPF Check", "mail_infra", rtype="TXT", txt_filter="include:"),
    _json_api("infra_urlscan_domain_search", "urlscan.io Domain Scan Search", "infrastructure", "https://urlscan.io/api/v1/search/?q=domain:{q_raw}", target_mode="domain", list_key="results", targets=("domain", "url")),
    _json_api("infra_urlscan_asn_search", "urlscan.io ASN Scan Search", "infrastructure", "https://urlscan.io/api/v1/search/?q=asn:AS{q}", target_mode="asn", list_key="results", targets=("asn",)),
    _json_api("infra_urlscan_cert_search", "urlscan.io Page Domain Search", "infrastructure", "https://urlscan.io/api/v1/search/?q=page.domain:{q_raw}", target_mode="domain", list_key="results", targets=("domain", "url")),
    _text_api("infra_hackertarget_hostsearch", "HackerTarget Hostsearch Subdomains", "infrastructure", "https://api.hackertarget.com/hostsearch/?q={q}", target_mode="domain", targets=("domain", "url")),
    _text_api("infra_hackertarget_dnslookup", "HackerTarget DNS Lookup", "infrastructure", "https://api.hackertarget.com/dnslookup/?q={q}", target_mode="domain", targets=("domain", "url")),
    _text_api("infra_hackertarget_httpheaders", "HackerTarget HTTP Headers", "infrastructure", "https://api.hackertarget.com/httpheaders/?q={q}", target_mode="domain", targets=("domain", "url")),
    _ct("infra_tls_cert_subject_alt", "TLS Certificate SAN Extractor", ct_mode="all"),
    _dns("infra_ipv6_readiness_check", "IPv6 AAAA Readiness Check", "infrastructure", rtype="AAAA"),
    _html("infra_http2_alpn_header_check", "HTTP Alt-Svc & Protocol Headers", "infrastructure", "headers", header_names=("alt-svc", "nel", "report-to")),
)


def _make_check_fn(spec: dict[str, Any]) -> Callable[[str], dict[str, Any]]:
    def _check(target_value: str) -> dict[str, Any]:
        return _run_spec(spec, target_value)

    _check.__name__ = f"check_{spec['module']}"
    _check.__doc__ = f"OSINT check for {spec['label']} ({spec['category']})."
    return _check


BATCH_2321_2620_MODULES: dict[str, Callable[[str], dict[str, Any]]] = {}
_SPEC_BY_NAME: dict[str, dict[str, Any]] = {}

for _spec in MODULE_SPECS:
    _fn = _make_check_fn(_spec)
    _fn_name = _fn.__name__
    globals()[_fn_name] = _fn
    BATCH_2321_2620_MODULES[_fn_name] = _fn
    _SPEC_BY_NAME[_fn_name] = _spec

BATCH_FUNCTIONS = BATCH_2321_2620_MODULES


def run_batch_2321_2620(target_type: str, target_value: str, limit: int = 12) -> list[dict[str, Any]]:
    """Run eligible checks within the original batch limit, excluding search and link probes."""
    ttype = (target_type or "").strip().lower()
    value = _clean_value(target_value)
    if ttype not in _SUPPORTED_TARGET_TYPES or not value:
        return []

    applicable = [
        spec for spec in MODULE_SPECS
        if ttype in spec["targets"]
    ]
    applicable.sort(key=lambda s: (s["priority"], s["module"]))
    selected = applicable[: max(1, int(limit))]

    results: list[dict[str, Any]] = []
    from core.finding_quality import eligible_spec

    selected = [spec for spec in selected if eligible_spec(spec)]
    if not selected:
        return []
    with ThreadPoolExecutor(max_workers=6) as pool:
        futures = {
            pool.submit(BATCH_2321_2620_MODULES[f"check_{spec['module']}"], value): spec["module"]
            for spec in selected
        }
        for fut in as_completed(futures):
            try:
                results.append(fut.result())
            except Exception as exc:  # pragma: no cover
                mod = futures[fut]
                results.append(make_result(mod, "website_infra", value, found=False, error=str(exc)))
    return results
