"""Modules 321-370: Document/Artifact Forensics (321-345) & Dark/Onion/Paste/Stealer Intel (346-370).

All 50 modules are 100% free, zero-API-key checks returning the MODULE_CONTRACT.md schema:
  {"module": str, "category": str, "found": bool, "identifier": str,
   "url": str | None, "data": dict, "error": str | None}
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import html
import io
import json
import random
import re
import socket
import threading
import time
from typing import Any, Callable
from urllib.parse import quote, unquote, urljoin, urlparse
import xml.etree.ElementTree as ET
import zipfile

try:
    from modules.free_batch_01 import (
        make_result,
        safe_get,
        safe_head,
        safe_json,
        safe_post,
        safe_xml,
    )
except ImportError:  # pragma: no cover
    from free_batch_01 import (  # type: ignore
        make_result,
        safe_get,
        safe_head,
        safe_json,
        safe_post,
        safe_xml,
    )


_DESKTOP_UAS: tuple[str, ...] = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0",
)

_CACHE_LOCK = threading.Lock()
_TIMED_CACHE: dict[str, tuple[float, Any]] = {}

_BOT_MARKERS: tuple[str, ...] = (
    "cf-turnstile", "g-recaptcha", "hcaptcha", "please verify you are a human",
    "enable javascript and cookies to continue", "attention required! | cloudflare",
    "unusual traffic from your computer",
)


def _headers(extra: dict[str, str] | None = None) -> dict[str, str]:
    hdrs = {
        "User-Agent": random.choice(_DESKTOP_UAS),
        "Accept-Language": "en-US,en;q=0.9",
    }
    if extra:
        hdrs.update(extra)
    return hdrs


def _clean_domain(domain_or_url: str) -> str:
    raw = (domain_or_url or "").strip().lower()
    if "://" in raw:
        raw = urlparse(raw).netloc or raw
    return raw.split("/", 1)[0].split(":", 1)[0].strip()


def _clean_base_url(url_or_dom: str) -> str:
    raw = (url_or_dom or "").strip()
    if not raw:
        return ""
    if raw.startswith(("http://", "https://")):
        return raw.rstrip("/")
    return f"https://{_clean_domain(raw)}"


def _is_soft_html(resp: Any) -> bool:
    ct = ((resp.headers.get("Content-Type") or "") if resp is not None else "").lower()
    body_head = ((resp.text or "")[:400] if resp is not None else "").lower()
    return "text/html" in ct or "<html" in body_head or "<!doctype html" in body_head


def _dork_ddg_bing(query: str, limit: int = 10) -> tuple[list[dict[str, str]], list[str]]:
    """Run quoted/site search dork across DuckDuckGo HTML and Bing without CAPTCHA bypass."""
    hits: list[dict[str, str]] = []
    seen: set[str] = set()
    errs: list[str] = []

    def _collect(url: str, title: str, snip: str, engine: str) -> None:
        u = html.unescape(url).strip()
        if "uddg=" in u:
            m = re.search(r"uddg=([^&]+)", u)
            if m:
                u = unquote(m.group(1))
        if not u.startswith(("http://", "https://")):
            return
        host = (urlparse(u).netloc or "").lower()
        if not host or any(se in host for se in ("duckduckgo.com", "bing.com", "microsoft.com", "msn.com", "google.com")):
            return
        if u in seen:
            return
        seen.add(u)
        clean_title = re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", title))).strip()[:160]
        clean_snip = re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", snip))).strip()[:240]
        hits.append({"title": clean_title or host, "url": u, "snippet": clean_snip, "engine": engine})

    ddg_resp, ddg_err, _ = safe_post(
        "https://html.duckduckgo.com/html/",
        data={"q": query},
        headers=_headers({"Referer": "https://html.duckduckgo.com/"}),
        timeout=8,
    )
    if ddg_err or ddg_resp is None:
        errs.append(f"DDG: {ddg_err or 'no response'}")
    elif ddg_resp.status_code == 200 and not any(m in (ddg_resp.text or "").lower() for m in _BOT_MARKERS):
        for href, t_html, tail in re.findall(
            r'<a[^>]*class=["\'][^"\']*result__a[^"\']*["\'][^>]*href=["\']([^"\']+)["\'][^>]*>(.*?)</a>(.*?)(?=<div[^>]*class=["\'][^"\']*result\b|$)',
            ddg_resp.text,
            re.DOTALL | re.IGNORECASE,
        )[:limit]:
            sm = re.search(r'class=["\'][^"\']*result__snippet[^"\']*["\'][^>]*>(.*?)</a>', tail, re.DOTALL | re.IGNORECASE)
            _collect(href, t_html, sm.group(1) if sm else "", "DuckDuckGo")

    if len(hits) < 3:
        b_resp, b_err, _ = safe_get(
            "https://www.bing.com/search",
            params={"q": query},
            headers=_headers({"Accept": "text/html,application/xhtml+xml"}),
            timeout=8,
        )
        if b_err or b_resp is None:
            errs.append(f"Bing: {b_err or 'no response'}")
        elif b_resp.status_code == 200 and not any(m in (b_resp.text or "").lower() for m in _BOT_MARKERS):
            for block in re.findall(r'<li[^>]*class=["\'][^"\']*b_algo[^"\']*["\'][^>]*>(.*?)</li>', b_resp.text, re.DOTALL | re.IGNORECASE)[:limit]:
                lm = re.search(r'<h2[^>]*>\s*<a[^>]*href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', block, re.DOTALL | re.IGNORECASE)
                if lm:
                    sm = re.search(r'<p[^>]*>(.*?)</p>', block, re.DOTALL | re.IGNORECASE)
                    _collect(lm.group(1), lm.group(2), sm.group(1) if sm else "", "Bing")

    return hits[:limit], errs


def _cached_fetch(cache_key: str, ttl_seconds: int, loader: Callable[[], tuple[Any, str | None]]) -> tuple[Any, str | None]:
    now = time.time()
    with _CACHE_LOCK:
        cached = _TIMED_CACHE.get(cache_key)
        if cached and (now - cached[0]) < ttl_seconds:
            return cached[1], None
    data, err = loader()
    if data is not None and not err:
        with _CACHE_LOCK:
            _TIMED_CACHE[cache_key] = (now, data)
    return data, err


def _dork_module(mod: str, cat: str, ident: str, query: str) -> dict[str, Any]:
    if not ident:
        return make_result(mod, cat, ident, error="Empty query")
    hits, errs = _dork_ddg_bing(query, limit=10)
    if not hits:
        if errs and len(errs) == 2:
            return make_result(mod, cat, ident, error="; ".join(errs))
        return make_result(mod, cat, ident, found=False)
    return make_result(
        mod,
        cat,
        ident,
        found=True,
        url=hits[0]["url"],
        data={"query": query, "count": len(hits), "results": hits},
    )


# =============================================================================
# PILLAR 1: DOCUMENT, FILE & LEAKED ARTIFACT FORENSICS (Modules 321-345)
# =============================================================================

def dork_public_pdfs(domain: str) -> dict[str, Any]:
    """321. Discover public PDFs via DDG/Bing dork + Wayback CDX."""
    mod, cat = "dork_public_pdfs", "Document Forensics"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(mod, cat, dom, error="Empty domain")
    hits, errs = _dork_ddg_bing(f"site:{dom} filetype:pdf", limit=10)
    wb_urls: list[str] = []
    wb_resp, wb_err, _ = safe_get(
        f"http://web.archive.org/cdx/search/cdx?url={quote(dom, safe='')}/*&output=json&filter=mimetype:application/pdf&filter=statuscode:200&collapse=urlkey&limit=15",
        headers=_headers(),
        timeout=8,
    )
    if not wb_err and wb_resp is not None and wb_resp.status_code == 200:
        rows, j_err = safe_json(wb_resp)
        if not j_err and isinstance(rows, list) and len(rows) > 1:
            for row in rows[1:]:
                if isinstance(row, list) and len(row) >= 3 and row[2] not in wb_urls:
                    wb_urls.append(row[2])
    if not hits and not wb_urls:
        return make_result(mod, cat, dom, error="; ".join(errs) if errs else None)
    first_url = hits[0]["url"] if hits else (wb_urls[0] if wb_urls else None)
    return make_result(mod, cat, dom, found=True, url=first_url, data={"dork_results": hits, "wayback_pdfs": wb_urls})


def dork_public_spreadsheets(domain: str) -> dict[str, Any]:
    """322. Discover exposed spreadsheets on domain via search dorks."""
    dom = _clean_domain(domain)
    return _dork_module("dork_public_spreadsheets", "Document Forensics", dom, f"site:{dom} (filetype:xlsx OR filetype:xls OR filetype:csv)")


def dork_public_docs(domain: str) -> dict[str, Any]:
    """323. Discover exposed Word/PowerPoint/ODT documents on domain."""
    dom = _clean_domain(domain)
    return _dork_module("dork_public_docs", "Document Forensics", dom, f"site:{dom} (filetype:docx OR filetype:pptx OR filetype:odt)")


def extract_pdf_author_meta(pdf_url: str) -> dict[str, Any]:
    """324. Download PDF in memory (max 5MB) and extract Author/Creator/Producer metadata."""
    mod, cat = "extract_pdf_author_meta", "Document Forensics"
    u = (pdf_url or "").strip()
    if not u.startswith(("http://", "https://")):
        return make_result(mod, cat, u, error="Invalid URL")
    resp, err, meta = safe_get(u, headers=_headers({"Accept": "application/pdf"}), timeout=8, stream=True)
    if err or resp is None:
        return make_result(mod, cat, u, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(mod, cat, u, found=False if resp.status_code == 404 else False, error=None if resp.status_code == 404 else f"HTTP {resp.status_code}")

    chunks: list[bytes] = []
    size = 0
    for chunk in resp.iter_content(chunk_size=32768):
        if chunk:
            chunks.append(chunk)
            size += len(chunk)
            if size >= 5 * 1024 * 1024:
                break
    raw = b"".join(chunks)
    if not raw.startswith(b"%PDF"):
        return make_result(mod, cat, u, found=False)

    extracted: dict[str, Any] = {"size_bytes": len(raw)}
    try:
        import pypdf  # type: ignore
        reader = pypdf.PdfReader(io.BytesIO(raw))
        info = reader.metadata or {}
        for k in ("/Author", "/Creator", "/Producer", "/CreationDate", "/Title"):
            if info.get(k):
                extracted[k.lstrip("/").lower()] = str(info[k])
    except Exception:
        pass

    if not any(k in extracted for k in ("author", "creator", "producer", "creationdate")):
        raw_latin = raw.decode("latin-1", errors="ignore")
        for key in ("Author", "Creator", "Producer", "CreationDate", "Title"):
            m = re.search(rf"/{key}\s*\(([^()\\]{{1,200}})\)", raw_latin)
            if m and m.group(1).strip():
                extracted[key.lower()] = m.group(1).strip()

    has_meta = any(k in extracted for k in ("author", "creator", "producer", "creationdate", "title"))
    return make_result(mod, cat, u, found=has_meta, url=u if has_meta else None, data=extracted)


def extract_ooxml_core_meta(doc_url: str) -> dict[str, Any]:
    """325. Download DOCX/XLSX/PPTX in memory (max 5MB) and parse docProps/core.xml."""
    mod, cat = "extract_ooxml_core_meta", "Document Forensics"
    u = (doc_url or "").strip()
    if not u.startswith(("http://", "https://")):
        return make_result(mod, cat, u, error="Invalid URL")
    resp, err, meta = safe_get(u, headers=_headers(), timeout=8, stream=True)
    if err or resp is None:
        return make_result(mod, cat, u, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(mod, cat, u, found=False, error=None if resp.status_code == 404 else f"HTTP {resp.status_code}")

    chunks: list[bytes] = []
    size = 0
    for chunk in resp.iter_content(chunk_size=32768):
        if chunk:
            chunks.append(chunk)
            size += len(chunk)
            if size >= 5 * 1024 * 1024:
                break
    raw = b"".join(chunks)
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            if "docProps/core.xml" not in zf.namelist():
                return make_result(mod, cat, u, found=False)
            xml_bytes = zf.read("docProps/core.xml")
            root = ET.fromstring(xml_bytes)
    except (zipfile.BadZipFile, ET.ParseError, KeyError, ValueError):
        return make_result(mod, cat, u, found=False)

    out: dict[str, Any] = {}
    for elem in root.iter():
        tag = elem.tag.split("}")[-1]
        val = (elem.text or "").strip()
        if tag in ("creator", "lastModifiedBy", "created", "modified", "title", "subject") and val:
            out[tag] = val
    return make_result(mod, cat, u, found=bool(out), url=u if out else None, data=out)


def probe_exposed_git_head(domain: str) -> dict[str, Any]:
    """326. Check for publicly exposed /.git/HEAD and /.git/config."""
    mod, cat = "probe_exposed_git_head", "Exposed Artifacts"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(mod, cat, dom, error="Empty domain")
    base = f"https://{dom}"
    resp, err, meta = safe_get(f"{base}/.git/HEAD", headers=_headers(), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, dom, data=meta, error=err)
    if resp.status_code != 200 or _is_soft_html(resp):
        return make_result(mod, cat, dom, found=False)
    head_txt = (resp.text or "").strip()
    if not head_txt.startswith("ref: refs/") and not re.fullmatch(r"[0-9a-fA-F]{40}", head_txt):
        return make_result(mod, cat, dom, found=False)

    cfg_resp, _, _ = safe_get(f"{base}/.git/config", headers=_headers(), timeout=6)
    cfg_snippet = (cfg_resp.text or "")[:300] if (cfg_resp is not None and cfg_resp.status_code == 200 and not _is_soft_html(cfg_resp)) else None
    return make_result(mod, cat, dom, found=True, url=f"{base}/.git/HEAD", data={"git_head": head_txt[:120], "git_config_exposed": bool(cfg_snippet)})


def probe_exposed_env_files(domain: str) -> dict[str, Any]:
    """327. Probe /.env, /.env.production, /.env.backup, /config.json verifying key patterns."""
    mod, cat = "probe_exposed_env_files", "Exposed Artifacts"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(mod, cat, dom, error="Empty domain")
    base = f"https://{dom}"
    hits: list[dict[str, Any]] = []
    for path in ("/.env", "/.env.production", "/.env.backup", "/config.json"):
        resp, err, _ = safe_get(f"{base}{path}", headers=_headers(), timeout=6)
        if err or resp is None or resp.status_code != 200 or _is_soft_html(resp):
            continue
        txt = (resp.text or "")[:4096]
        matched_keys = [k for k in ("DB_", "APP_KEY", "SECRET", "API_KEY", "AWS_ACCESS_KEY") if k in txt]
        if matched_keys:
            hits.append({"path": path, "url": f"{base}{path}", "indicators": matched_keys})
    if not hits:
        return make_result(mod, cat, dom, found=False)
    return make_result(mod, cat, dom, found=True, url=hits[0]["url"], data={"exposed_files": hits})


def probe_exposed_backups(domain: str) -> dict[str, Any]:
    """328. Probe /backup.zip, /dump.sql, /db.sqlite3, /site.tar.gz verifying non-HTML content."""
    mod, cat = "probe_exposed_backups", "Exposed Artifacts"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(mod, cat, dom, error="Empty domain")
    base = f"https://{dom}"
    hits: list[dict[str, Any]] = []
    allowed_cts = ("application/zip", "application/x-gzip", "application/gzip", "application/octet-stream", "application/sql", "text/plain", "application/x-sqlite3")
    for path in ("/backup.zip", "/dump.sql", "/db.sqlite3", "/site.tar.gz"):
        resp, err, _ = safe_head(f"{base}{path}", headers=_headers(), timeout=6)
        if err or resp is None or resp.status_code != 200:
            continue
        ct = (resp.headers.get("Content-Type") or "").lower()
        cl = int(resp.headers.get("Content-Length") or 0) if str(resp.headers.get("Content-Length") or "").isdigit() else 0
        if "text/html" in ct:
            continue
        if any(a in ct for a in allowed_cts) and cl > 0:
            hits.append({"path": path, "url": f"{base}{path}", "content_type": ct, "content_length": cl})
    if not hits:
        return make_result(mod, cat, dom, found=False)
    return make_result(mod, cat, dom, found=True, url=hits[0]["url"], data={"exposed_backups": hits})


def probe_swagger_openapi(domain: str) -> dict[str, Any]:
    """329. Probe common Swagger / OpenAPI specification endpoints."""
    mod, cat = "probe_swagger_openapi", "Attack Surface"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(mod, cat, dom, error="Empty domain")
    base = f"https://{dom}"
    for path in ("/swagger.json", "/openapi.json", "/api-docs", "/v2/api-docs"):
        resp, err, _ = safe_get(f"{base}{path}", headers=_headers({"Accept": "application/json"}), timeout=6)
        if err or resp is None or resp.status_code != 200:
            continue
        payload, j_err = safe_json(resp)
        if not j_err and isinstance(payload, dict) and ("swagger" in payload or "openapi" in payload):
            paths_dict = payload.get("paths") if isinstance(payload.get("paths"), dict) else {}
            return make_result(
                mod,
                cat,
                dom,
                found=True,
                url=f"{base}{path}",
                data={
                    "spec_version": payload.get("openapi") or payload.get("swagger"),
                    "title": (payload.get("info") or {}).get("title") if isinstance(payload.get("info"), dict) else None,
                    "endpoint_count": len(paths_dict),
                },
            )
    return make_result(mod, cat, dom, found=False)


def probe_spring_actuator(domain: str) -> dict[str, Any]:
    """330. Probe Spring Boot Actuator /health, /env, and /mappings endpoints."""
    mod, cat = "probe_spring_actuator", "Attack Surface"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(mod, cat, dom, error="Empty domain")
    base = f"https://{dom}"
    exposed: list[dict[str, Any]] = []
    for path in ("/actuator/health", "/actuator/env", "/actuator/mappings"):
        resp, err, _ = safe_get(f"{base}{path}", headers=_headers({"Accept": "application/json"}), timeout=6)
        if err or resp is None or resp.status_code != 200:
            continue
        payload, j_err = safe_json(resp)
        if not j_err and isinstance(payload, dict) and any(k in payload for k in ("status", "activeProfiles", "propertySources", "contexts")):
            exposed.append({"path": path, "url": f"{base}{path}", "keys": list(payload.keys())[:10]})
    if not exposed:
        return make_result(mod, cat, dom, found=False)
    return make_result(mod, cat, dom, found=True, url=exposed[0]["url"], data={"actuator_endpoints": exposed})


def probe_graphql_introspection(url: str) -> dict[str, Any]:
    """331. Test /graphql and /api/graphql for open schema introspection."""
    mod, cat = "probe_graphql_introspection", "Attack Surface"
    base = _clean_base_url(url)
    if not base:
        return make_result(mod, cat, url, error="Empty URL")
    query_body = {"query": "{__schema{types{name}}}"}
    for ep in (base if base.endswith("graphql") else f"{base}/graphql", f"{base}/api/graphql"):
        resp, err, _ = safe_post(ep, json_body=query_body, headers=_headers({"Content-Type": "application/json", "Accept": "application/json"}), timeout=6)
        if err or resp is None or resp.status_code != 200:
            continue
        payload, j_err = safe_json(resp)
        if not j_err and isinstance(payload, dict):
            types = (((payload.get("data") or {}).get("__schema") or {}).get("types")) or []
            if isinstance(types, list) and types:
                type_names = [t.get("name") for t in types[:20] if isinstance(t, dict) and t.get("name")]
                return make_result(mod, cat, base, found=True, url=ep, data={"type_count": len(types), "sample_types": type_names})
    return make_result(mod, cat, base, found=False)


def _fetch_homepage_js_urls(domain: str) -> tuple[list[str], str | None]:
    dom = _clean_domain(domain)
    if not dom:
        return [], "Empty domain"
    base = f"https://{dom}"
    resp, err, _ = safe_get(base, headers=_headers({"Accept": "text/html"}), timeout=8)
    if err or resp is None or resp.status_code != 200:
        return [], err or (f"HTTP {resp.status_code}" if resp is not None else "No response")
    js_urls: list[str] = []
    for src in re.findall(r'<script[^>]+src=["\']([^"\']+\.js(?:\?[^"\']*)?)["\']', resp.text or "", re.IGNORECASE):
        full = urljoin(base + "/", html.unescape(src).strip())
        if full.startswith(("http://", "https://")) and full not in js_urls:
            js_urls.append(full)
        if len(js_urls) >= 5:
            break
    return js_urls, None


def check_sourcemap_js_leaks(domain: str) -> dict[str, Any]:
    """332. Inspect up to 5 public JS bundles on homepage for //# sourceMappingURL=."""
    mod, cat = "sourcemap_js_leaks", "Attack Surface"
    dom = _clean_domain(domain)
    js_urls, err = _fetch_homepage_js_urls(dom)
    if err and not js_urls:
        return make_result(mod, cat, dom, error=err)
    maps: list[dict[str, str]] = []
    for j_url in js_urls:
        r, j_err, _ = safe_get(j_url, headers=_headers(), timeout=6)
        if j_err or r is None or r.status_code != 200:
            continue
        m = re.search(r"//[#@]\s*sourceMappingURL=(\S+)", (r.text or "")[-4096:])
        if m:
            maps.append({"js_url": j_url, "sourcemap": urljoin(j_url, m.group(1))})
    if not maps:
        return make_result(mod, cat, dom, found=False)
    return make_result(mod, cat, dom, found=True, url=maps[0]["sourcemap"], data={"sourcemaps": maps})


def scan_js_for_hardcoded_keys(domain: str) -> dict[str, Any]:
    """333. Scan public homepage JS bundles for AWS, Google/Firebase, and Stripe live key prefixes."""
    mod, cat = "scan_js_for_hardcoded_keys", "Exposed Artifacts"
    dom = _clean_domain(domain)
    js_urls, err = _fetch_homepage_js_urls(dom)
    if err and not js_urls:
        return make_result(mod, cat, dom, error=err)
    patterns = {
        "aws_access_key": r"\b(AKIA[0-9A-Z]{16})\b",
        "google_or_firebase_api_key": r"\b(AIza[0-9A-Za-z\-_]{35})\b",
        "stripe_live_key": r"\b(sk_live_[0-9a-zA-Z]{16,})\b",
    }
    findings: list[dict[str, str]] = []
    for j_url in js_urls:
        r, j_err, _ = safe_get(j_url, headers=_headers(), timeout=6)
        if j_err or r is None or r.status_code != 200:
            continue
        txt = (r.text or "")[:300000]
        for label, pat in patterns.items():
            for match in re.findall(pat, txt)[:3]:
                masked = match[:8] + "..." + match[-4:]
                findings.append({"type": label, "masked_value": masked, "js_url": j_url})
    if not findings:
        return make_result(mod, cat, dom, found=False)
    return make_result(mod, cat, dom, found=True, url=findings[0]["js_url"], data={"findings": findings})


def check_robots_txt_disallowed(domain: str) -> dict[str, Any]:
    """334. Fetch /robots.txt and extract Disallow and Sitemap paths."""
    mod, cat = "robots_txt_disallowed", "Domain Recon"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(mod, cat, dom, error="Empty domain")
    url = f"https://{dom}/robots.txt"
    resp, err, meta = safe_get(url, headers=_headers(), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, dom, data=meta, error=err)
    if resp.status_code != 200 or _is_soft_html(resp):
        return make_result(mod, cat, dom, found=False)
    disallow = re.findall(r"(?im)^\s*Disallow:\s*(.+)$", resp.text or "")
    sitemaps = re.findall(r"(?im)^\s*Sitemap:\s*(.+)$", resp.text or "")
    disallow_clean = [d.strip() for d in disallow if d.strip()][:40]
    sitemaps_clean = [s.strip() for s in sitemaps if s.strip()][:15]
    if not disallow_clean and not sitemaps_clean:
        return make_result(mod, cat, dom, found=False)
    return make_result(mod, cat, dom, found=True, url=url, data={"disallow": disallow_clean, "sitemaps": sitemaps_clean})


def check_security_txt_contacts(domain: str) -> dict[str, Any]:
    """335. Fetch /.well-known/security.txt (fallback /security.txt) for Contact, Encryption, and Policy."""
    mod, cat = "security_txt_contacts", "Domain Recon"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(mod, cat, dom, error="Empty domain")
    for path in ("/.well-known/security.txt", "/security.txt"):
        url = f"https://{dom}{path}"
        resp, err, _ = safe_get(url, headers=_headers(), timeout=6)
        if err or resp is None or resp.status_code != 200 or _is_soft_html(resp):
            continue
        txt = resp.text or ""
        contacts = [c.strip() for c in re.findall(r"(?im)^Contact:\s*(.+)$", txt)]
        encryption = [e.strip() for e in re.findall(r"(?im)^Encryption:\s*(.+)$", txt)]
        policies = [p.strip() for p in re.findall(r"(?im)^Policy:\s*(.+)$", txt)]
        if contacts or encryption or policies:
            return make_result(mod, cat, dom, found=True, url=url, data={"contacts": contacts, "encryption": encryption, "policies": policies})
    return make_result(mod, cat, dom, found=False)


def check_wayback_deleted_pages(domain: str) -> dict[str, Any]:
    """336. Find archived 200 URLs on Wayback CDX that now return 404/410 live."""
    mod, cat = "wayback_deleted_pages", "Domain Recon"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(mod, cat, dom, error="Empty domain")
    cdx_url = f"http://web.archive.org/cdx/search/cdx?url={quote(dom, safe='')}/*&output=json&filter=statuscode:200&collapse=urlkey&limit=20"
    resp, err, meta = safe_get(cdx_url, headers=_headers(), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, dom, data=meta, error=err)
    rows, j_err = safe_json(resp)
    if j_err or not isinstance(rows, list) or len(rows) <= 1:
        return make_result(mod, cat, dom, found=False)

    urls = [r[2] for r in rows[1:11] if isinstance(r, list) and len(r) >= 3 and r[2].startswith("http")]
    deleted: list[dict[str, Any]] = []
    for u in urls[:8]:
        hr, h_err, _ = safe_head(u, headers=_headers(), timeout=5)
        if not h_err and hr is not None and hr.status_code in (404, 410):
            deleted.append({"url": u, "live_status": hr.status_code, "wayback_url": f"https://web.archive.org/web/*/{u}"})
    if not deleted:
        return make_result(mod, cat, dom, found=False)
    return make_result(mod, cat, dom, found=True, url=deleted[0]["wayback_url"], data={"deleted_pages": deleted})


def check_github_gist_secret_dork(keyword: str) -> dict[str, Any]:
    """337. Dork gist.github.com for public Gists mentioning keyword."""
    return _dork_module("github_gist_secret_dork", "Code & Paste Leaks", keyword, f'site:gist.github.com "{keyword}"')


def check_gitlab_public_snippets(keyword: str) -> dict[str, Any]:
    """338. Dork gitlab.com/-/snippets for public snippets mentioning keyword."""
    return _dork_module("gitlab_public_snippets", "Code & Paste Leaks", keyword, f'site:gitlab.com/-/snippets "{keyword}"')


def check_trello_public_boards_dork(keyword: str) -> dict[str, Any]:
    """339. Dork trello.com for public boards mentioning keyword."""
    return _dork_module("trello_public_boards_dork", "Exposed Artifacts", keyword, f'site:trello.com "{keyword}"')


def check_notion_public_pages_dork(keyword: str) -> dict[str, Any]:
    """340. Dork notion.site for public Notion pages mentioning keyword."""
    return _dork_module("notion_public_pages_dork", "Exposed Artifacts", keyword, f'site:notion.site "{keyword}"')


def check_google_drive_public_dork(keyword: str) -> dict[str, Any]:
    """341. Dork Google Drive & Docs for public links mentioning keyword."""
    return _dork_module("google_drive_public_dork", "Exposed Artifacts", keyword, f'(site:drive.google.com OR site:docs.google.com) "{keyword}"')


def check_scribd_slideshare_docs(keyword: str) -> dict[str, Any]:
    """342. Dork Scribd and SlideShare for public documents mentioning keyword."""
    return _dork_module("scribd_slideshare_docs", "Document Forensics", keyword, f'(site:scribd.com OR site:slideshare.net) "{keyword}"')


def check_postman_public_workspaces(keyword: str) -> dict[str, Any]:
    """343. Dork postman.com for public API collections mentioning keyword."""
    return _dork_module("postman_public_workspaces", "Attack Surface", keyword, f'site:postman.com "{keyword}"')


def check_docker_compose_github_dork(domain: str) -> dict[str, Any]:
    """344. Dork GitHub for docker-compose references mentioning domain."""
    dom = _clean_domain(domain)
    return _dork_module("docker_compose_github_dork", "Code & Paste Leaks", dom, f'site:github.com "docker-compose" "{dom}"')


def check_terraform_state_leaks(keyword: str) -> dict[str, Any]:
    """345. Check public AWS S3 and GCS buckets for exposed terraform.tfstate files."""
    mod, cat = "terraform_state_leaks", "Cloud Recon"
    kw = re.sub(r"[^a-z0-9.-]", "", (keyword or "").strip().lower())
    if not kw or len(kw) < 3:
        return make_result(mod, cat, keyword, error="Invalid keyword")
    for url in (
        f"https://{kw}.s3.amazonaws.com/terraform.tfstate",
        f"https://storage.googleapis.com/{kw}/terraform.tfstate",
    ):
        resp, err, _ = safe_get(url, headers=_headers(), timeout=6)
        if err or resp is None or resp.status_code != 200:
            continue
        payload, j_err = safe_json(resp)
        if not j_err and isinstance(payload, dict) and ("terraform_version" in payload or "resources" in payload):
            return make_result(
                mod,
                cat,
                kw,
                found=True,
                url=url,
                data={"terraform_version": payload.get("terraform_version"), "resource_count": len(payload.get("resources") or [])},
            )
    return make_result(mod, cat, kw, found=False)


# =============================================================================
# PILLAR 2: DARK WEB, ONION, PASTE & STEALER INTEL (Modules 346-370)
# =============================================================================

def _detect_local_tor_port() -> int | None:
    for port in (9050, 9150):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1.2):
                return port
        except OSError:
            continue
    return None


def check_tor_socks_proxy_health(_target: str = "") -> dict[str, Any]:
    """346. Check if local Tor SOCKS5 proxy is listening on 127.0.0.1:9050 or 9150."""
    mod, cat = "tor_socks_proxy_health", "Dark Web & Tor"
    port = _detect_local_tor_port()
    if port is None:
        return make_result(mod, cat, "127.0.0.1", found=False, data={"ports_checked": [9050, 9150]})
    return make_result(mod, cat, f"127.0.0.1:{port}", found=True, data={"socks5_port": port, "proxy_uri": f"socks5h://127.0.0.1:{port}"})


def probe_onion_v3_status(onion_url: str) -> dict[str, Any]:
    """347. Fetch .onion HTML title and headers via local Tor SOCKS5 (9050/9150) if active."""
    mod, cat = "probe_onion_v3_status", "Dark Web & Tor"
    raw = (onion_url or "").strip()
    if ".onion" not in raw.lower():
        return make_result(mod, cat, raw, error="Not an .onion URL")
    target_url = raw if raw.startswith(("http://", "https://")) else f"http://{raw}"
    port = _detect_local_tor_port()
    if port is None:
        return make_result(mod, cat, target_url, found=False, error="Local Tor SOCKS5 proxy (9050/9150) not listening")

    proxy_url = f"socks5h://127.0.0.1:{port}"
    resp, err, meta = safe_get(
        target_url,
        headers=_headers(),
        proxies={"http": proxy_url, "https": proxy_url},
        timeout=8,
    )
    if err or resp is None:
        return make_result(mod, cat, target_url, data=meta, error=err)
    title_m = re.search(r"<title[^>]*>(.*?)</title>", resp.text or "", re.DOTALL | re.IGNORECASE)
    title = re.sub(r"\s+", " ", html.unescape(title_m.group(1))).strip()[:160] if title_m else None
    return make_result(
        mod,
        cat,
        target_url,
        found=True,
        url=target_url,
        data={"http_status": resp.status_code, "title": title, "server": resp.headers.get("Server"), "tor_port": port},
    )


def search_ahmia_onion_index(query: str) -> dict[str, Any]:
    """348. Query Ahmia clearnet index for .onion mentions matching target query."""
    mod, cat = "ahmia_onion_index", "Dark Web & Tor"
    q = (query or "").strip()
    if not q:
        return make_result(mod, cat, q, error="Empty query")
    endpoint = f"https://ahmia.fi/search/?q={quote(q, safe='')}"
    resp, err, meta = safe_get(endpoint, headers=_headers({"Accept": "text/html"}), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, q, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(mod, cat, q, data=meta, error=f"HTTP {resp.status_code}")

    items = re.findall(r'<li[^>]*class=["\']result["\'][^>]*>(.*?)</li>', resp.text or "", re.DOTALL | re.IGNORECASE)
    parsed: list[dict[str, str]] = []
    for block in items[:10]:
        lm = re.search(r'<a[^>]*href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', block, re.DOTALL | re.IGNORECASE)
        pm = re.search(r'<p[^>]*>(.*?)</p>', block, re.DOTALL | re.IGNORECASE)
        cm = re.search(r'<cite[^>]*>(.*?)</cite>', block, re.DOTALL | re.IGNORECASE)
        if not lm:
            continue
        onion_cite = re.sub(r"<[^>]+>", "", cm.group(1)).strip() if cm else lm.group(1)
        parsed.append({
            "title": re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", lm.group(2)))).strip()[:160],
            "onion_url": onion_cite,
            "snippet": re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", pm.group(1)))).strip()[:220] if pm else "",
        })
    if not parsed:
        return make_result(mod, cat, q, found=False)
    return make_result(mod, cat, q, found=True, url=endpoint, data={"result_count": len(parsed), "results": parsed})


def check_tor2web_onion_mirrors_dork(query: str) -> dict[str, Any]:
    """349. Dork Tor2Web mirror domains onion.ly / onion.pet for target mentions."""
    return _dork_module("tor2web_onion_mirrors_dork", "Dark Web & Tor", query, f'(site:onion.ly OR site:onion.pet) "{query}"')


def check_ransomware_live_victims(company: str) -> dict[str, Any]:
    """350. Query Ransomware.live victim search API (cached 30m)."""
    mod, cat = "ransomware_live_victims", "Dark Web & Ransomware"
    comp = (company or "").strip()
    if not comp:
        return make_result(mod, cat, comp, error="Empty company")

    def _load() -> tuple[Any, str | None]:
        r, e, _ = safe_get(f"https://api.ransomware.live/v2/searchvictims/{quote(comp, safe='')}", headers=_headers({"Accept": "application/json"}), timeout=8)
        if e or r is None:
            return None, e or "Request failed"
        if r.status_code == 404:
            return [], None
        if r.status_code != 200:
            return None, f"HTTP {r.status_code}"
        j, je = safe_json(r)
        return (j if isinstance(j, list) else []), je

    victims, err = _cached_fetch(f"rw_victim:{comp.lower()}", 1800, _load)
    if err:
        return make_result(mod, cat, comp, error=err)
    if not victims:
        return make_result(mod, cat, comp, found=False)
    return make_result(mod, cat, comp, found=True, url=f"https://www.ransomware.live/?q={quote(comp, safe='')}", data={"victim_count": len(victims), "victims": victims[:10]})


def check_ransomware_live_recent(keyword: str) -> dict[str, Any]:
    """351. Check recent Ransomware.live victims feed (cached 30m) for keyword matches."""
    mod, cat = "ransomware_live_recent", "Dark Web & Ransomware"
    kw = (keyword or "").strip().lower()
    if not kw:
        return make_result(mod, cat, keyword, error="Empty keyword")

    def _load() -> tuple[Any, str | None]:
        r, e, _ = safe_get("https://api.ransomware.live/v2/recentvictims", headers=_headers({"Accept": "application/json"}), timeout=8)
        if e or r is None:
            return None, e or "Request failed"
        if r.status_code != 200:
            return None, f"HTTP {r.status_code}"
        j, je = safe_json(r)
        return (j if isinstance(j, list) else []), je

    recent, err = _cached_fetch("rw_recent_victims", 1800, _load)
    if err:
        return make_result(mod, cat, keyword, error=err)
    matched = [
        v for v in (recent or [])
        if isinstance(v, dict) and kw in json.dumps(v, default=str).lower()
    ]
    if not matched:
        return make_result(mod, cat, keyword, found=False)
    return make_result(mod, cat, keyword, found=True, url="https://www.ransomware.live/", data={"match_count": len(matched), "victims": matched[:10]})


def check_hudsonrock_domain_stealers(domain: str) -> dict[str, Any]:
    """352. Query HudsonRock Cavalier OSINT API by domain for infostealer exposures."""
    mod, cat = "hudsonrock_domain_stealers", "Infostealers"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(mod, cat, dom, error="Empty domain")
    ep = f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain?domain={quote(dom, safe='')}"
    resp, err, meta = safe_get(ep, headers=_headers({"Accept": "application/json"}), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, dom, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(mod, cat, dom, data=meta, error=f"HTTP {resp.status_code}")
    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(mod, cat, dom, error=j_err or "Invalid JSON")
    comp = payload.get("total_corporate_services") or 0
    users = payload.get("total_user_services") or 0
    stealers = payload.get("stealers") or []
    if not comp and not users and not stealers:
        return make_result(mod, cat, dom, found=False)
    return make_result(mod, cat, dom, found=True, url=f"https://www.hudsonrock.com/search?domain={quote(dom, safe='')}", data={"total_corporate_services": comp, "total_user_services": users, "stealers_count": len(stealers)})


def check_hudsonrock_username_stealers(username: str) -> dict[str, Any]:
    """353. Query HudsonRock Cavalier OSINT API by username for infostealer logs."""
    mod, cat = "hudsonrock_username_stealers", "Infostealers"
    uname = (username or "").strip().lstrip("@")
    if not uname:
        return make_result(mod, cat, uname, error="Empty username")
    ep = f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-username?username={quote(uname, safe='')}"
    resp, err, meta = safe_get(ep, headers=_headers({"Accept": "application/json"}), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, uname, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(mod, cat, uname, data=meta, error=f"HTTP {resp.status_code}")
    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(mod, cat, uname, error=j_err or "Invalid JSON")
    stealers = payload.get("stealers") or []
    if not stealers:
        return make_result(mod, cat, uname, found=False)
    return make_result(mod, cat, uname, found=True, url=f"https://www.hudsonrock.com/search?username={quote(uname, safe='')}", data={"stealers_count": len(stealers), "stealers": stealers[:5]})


def check_xposedornot_domain_breaches(domain: str) -> dict[str, Any]:
    """354. Query XposedOrNot domain-breaches endpoint."""
    mod, cat = "xposedornot_domain_breaches", "Breaches"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(mod, cat, dom, error="Empty domain")
    ep = f"https://api.xposedornot.com/v1/domain-breaches/?domain={quote(dom, safe='')}"
    resp, err, meta = safe_get(ep, headers=_headers({"Accept": "application/json"}), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, dom, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(mod, cat, dom, found=False)
    if resp.status_code != 200:
        return make_result(mod, cat, dom, data=meta, error=f"HTTP {resp.status_code}")
    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(mod, cat, dom, error=j_err or "Invalid JSON")
    if payload.get("status") == "fail" or not payload.get("metrics"):
        return make_result(mod, cat, dom, found=False)
    return make_result(mod, cat, dom, found=True, url="https://xposedornot.com/domain-breach-analytics", data=payload)


def check_breach_directory_dorks(email_or_user: str) -> dict[str, Any]:
    """355. Dork public mentions of databreach / combolist / stealer log for target."""
    return _dork_module("breach_directory_dorks", "Breaches", email_or_user, f'"{email_or_user}" ("databreach" OR "combolist" OR "stealer log" OR "leaked")')


def check_pastebin_dork_archives(query: str) -> dict[str, Any]:
    """356. Dork Pastebin and Rentry archives."""
    return _dork_module("pastebin_dork_archives", "Code & Paste Leaks", query, f'(site:pastebin.com OR site:rentry.co) "{query}"')


def check_ghostbin_dpaste_archives(query: str) -> dict[str, Any]:
    """357. Dork dpaste.org, paste.ee, and controlc.com archives."""
    return _dork_module("ghostbin_dpaste_archives", "Code & Paste Leaks", query, f'(site:dpaste.org OR site:paste.ee OR site:controlc.com) "{query}"')


def check_throwbin_privatebin_dorks(query: str) -> dict[str, Any]:
    """358. Dork hastebin.com and ideone.com pastes."""
    return _dork_module("throwbin_privatebin_dorks", "Code & Paste Leaks", query, f'(site:hastebin.com OR site:ideone.com) "{query}"')


def check_telegram_leak_channels_dork(keyword: str) -> dict[str, Any]:
    """359. Dork t.me/s/ public Telegram preview channels."""
    return _dork_module("telegram_leak_channels_dork", "Messaging & Leaks", keyword, f'site:t.me/s/ "{keyword}"')


def check_discord_public_invite_leaks(keyword: str) -> dict[str, Any]:
    """360. Dork public Discord invite links mentioning keyword."""
    return _dork_module("discord_public_invite_leaks", "Messaging & Leaks", keyword, f'(site:discord.com/invite OR site:discord.gg) "{keyword}"')


def check_reddit_pullpush_deleted_posts(username: str) -> dict[str, Any]:
    """361. Query PullPush Reddit archive API for author's submissions (including removed/deleted)."""
    mod, cat = "reddit_pullpush_deleted_posts", "Social Archives"
    uname = (username or "").strip().lstrip("@")
    if not uname:
        return make_result(mod, cat, uname, error="Empty username")
    ep = f"https://api.pullpush.io/reddit/search/submission/?author={quote(uname, safe='')}&size=10"
    resp, err, meta = safe_get(ep, headers=_headers({"Accept": "application/json"}), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, uname, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(mod, cat, uname, data=meta, error=f"HTTP {resp.status_code}")
    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(mod, cat, uname, error=j_err or "Invalid JSON")
    posts = payload.get("data") or []
    if not posts:
        return make_result(mod, cat, uname, found=False)
    sample = [
        {"title": p.get("title"), "subreddit": p.get("subreddit"), "created_utc": p.get("created_utc"), "permalink": f"https://reddit.com{p.get('permalink')}"}
        for p in posts[:10] if isinstance(p, dict)
    ]
    return make_result(mod, cat, uname, found=True, url=f"https://www.reddit.com/user/{quote(uname, safe='')}", data={"post_count": len(posts), "posts": sample})


def check_4chan_archive_search(keyword: str) -> dict[str, Any]:
    """362. Dork 4plebs and Desuarchive 4chan archives."""
    return _dork_module("4chan_archive_search", "Social Archives", keyword, f'(site:archive.4plebs.org OR site:desuarchive.org) "{keyword}"')


def check_exploit_alert_rss_feeds(vendor: str) -> dict[str, Any]:
    """363. Parse PacketStorm / Full Disclosure public RSS feeds for vendor alerts."""
    mod, cat = "exploit_alert_rss_feeds", "Threat Intel"
    vend = (vendor or "").strip().lower()
    if not vend:
        return make_result(mod, cat, vendor, error="Empty vendor")
    feeds = (
        "https://rss.packetstormsecurity.com/files/",
        "https://seclists.org/rss/fulldisclosure.rss",
    )
    hits: list[dict[str, str]] = []
    errs: list[str] = []
    for f_url in feeds:
        root, x_err = safe_xml(f_url, timeout=8)
        if x_err or root is None:
            errs.append(x_err or "XML parse failed")
            continue
        for item in root.findall(".//item")[:40]:
            title = (item.findtext("title") or "").strip()
            link = (item.findtext("link") or "").strip()
            desc = (item.findtext("description") or "").strip()
            if vend in f"{title} {desc}".lower():
                hits.append({"title": title[:160], "url": link, "pubDate": (item.findtext("pubDate") or "").strip()})
    if not hits:
        return make_result(mod, cat, vendor, error="; ".join(errs) if errs and len(errs) == len(feeds) else None)
    return make_result(mod, cat, vendor, found=True, url=hits[0]["url"], data={"alert_count": len(hits), "alerts": hits[:10]})


def check_defacement_zone_h_dork(domain: str) -> dict[str, Any]:
    """364. Dork Zone-H defacement archive for domain."""
    dom = _clean_domain(domain)
    return _dork_module("defacement_zone_h_dork", "Threat Intel", dom, f'site:zone-h.org "{dom}"')


def check_urlhaus_domain_payloads(domain: str) -> dict[str, Any]:
    """365. Query abuse.ch URLhaus host endpoint."""
    mod, cat = "urlhaus_domain_payloads", "Threat Intel"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(mod, cat, dom, error="Empty domain")
    resp, err, meta = safe_post("https://urlhaus-api.abuse.ch/v1/host/", data={"host": dom}, headers=_headers(), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, dom, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(mod, cat, dom, data=meta, error=f"HTTP {resp.status_code}")
    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or payload.get("query_status") != "ok":
        return make_result(mod, cat, dom, found=False)
    urls = payload.get("urls") or []
    return make_result(mod, cat, dom, found=bool(urls), url=f"https://urlhaus.abuse.ch/host/{quote(dom, safe='')}/" if urls else None, data={"url_count": payload.get("url_count", len(urls)), "urls": urls[:10]})


def check_threatfox_ioc_search(ioc: str) -> dict[str, Any]:
    """366. Query abuse.ch ThreatFox IOC search."""
    mod, cat = "threatfox_ioc_search", "Threat Intel"
    term = (ioc or "").strip()
    if not term:
        return make_result(mod, cat, term, error="Empty IOC")
    resp, err, meta = safe_post("https://threatfox-api.abuse.ch/api/v1/", json_body={"query": "search_ioc", "search_term": term}, headers=_headers(), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, term, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(mod, cat, term, data=meta, error=f"HTTP {resp.status_code}")
    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or payload.get("query_status") != "ok":
        return make_result(mod, cat, term, found=False)
    data_list = payload.get("data") or []
    return make_result(mod, cat, term, found=bool(data_list), url="https://threatfox.abuse.ch/", data={"ioc_count": len(data_list), "iocs": data_list[:10]})


def check_feodo_tracker_botnet(ip: str) -> dict[str, Any]:
    """367. Check Feodo Tracker IP blocklist (cached 2h)."""
    mod, cat = "feodo_tracker_botnet", "Threat Intel"
    ip_clean = (ip or "").strip()
    if not ip_clean:
        return make_result(mod, cat, ip_clean, error="Empty IP")

    def _load() -> tuple[Any, str | None]:
        r, e, _ = safe_get("https://feodotracker.abuse.ch/downloads/ipblocklist.json", headers=_headers(), timeout=8)
        if e or r is None:
            return None, e or "Request failed"
        if r.status_code != 200:
            return None, f"HTTP {r.status_code}"
        j, je = safe_json(r)
        return (j if isinstance(j, list) else []), je

    rows, err = _cached_fetch("feodo_ipblocklist", 7200, _load)
    if err:
        return make_result(mod, cat, ip_clean, error=err)
    hits = [row for row in (rows or []) if isinstance(row, dict) and row.get("ip_address") == ip_clean]
    if not hits:
        return make_result(mod, cat, ip_clean, found=False)
    return make_result(mod, cat, ip_clean, found=True, url="https://feodotracker.abuse.ch/browse/", data={"matches": hits})


def check_ssl_blacklist_ja3(ja3_hash: str) -> dict[str, Any]:
    """368. Match JA3 hash against abuse.ch SSLBL CSV (cached 2h)."""
    mod, cat = "ssl_blacklist_ja3", "Threat Intel"
    h = (ja3_hash or "").strip().lower()
    if not h:
        return make_result(mod, cat, h, error="Empty JA3 hash")

    def _load() -> tuple[Any, str | None]:
        r, e, _ = safe_get("https://sslbl.abuse.ch/blacklist/ja3_fingerprints.csv", headers=_headers(), timeout=8)
        if e or r is None:
            return None, e or "Request failed"
        if r.status_code != 200:
            return None, f"HTTP {r.status_code}"
        mapping: dict[str, dict[str, str]] = {}
        for line in (r.text or "").splitlines():
            if not line or line.startswith("#"):
                continue
            parts = [p.strip() for p in line.split(",")]
            if len(parts) >= 4:
                mapping[parts[0].lower()] = {"ja3_md5": parts[0].lower(), "first_seen": parts[1], "last_seen": parts[2], "listing_reason": parts[3]}
        return mapping, None

    mapping, err = _cached_fetch("sslbl_ja3_csv", 7200, _load)
    if err:
        return make_result(mod, cat, h, error=err)
    match = (mapping or {}).get(h)
    if not match:
        return make_result(mod, cat, h, found=False)
    return make_result(mod, cat, h, found=True, url="https://sslbl.abuse.ch/ja3-fingerprints/", data=match)


def check_vxunderground_github_refs(query: str) -> dict[str, Any]:
    """369. Dork GitHub for vx-underground references matching query."""
    return _dork_module("vxunderground_github_refs", "Threat Intel", query, f'site:github.com "vx-underground" "{query}"')


def generate_dark_exposure_risk_score(findings: list[dict[str, Any]] | str | None = None) -> dict[str, Any]:
    """370. Aggregate breach, infostealer, ransomware, and exposed .env/.git hits into a 0-100 risk score card."""
    mod, cat = "dark_exposure_risk_score", "Exposure Summary"
    items = findings if isinstance(findings, list) else []
    ident = str(findings) if isinstance(findings, str) else (
        next((str(x.get("identifier")) for x in items if isinstance(x, dict) and x.get("identifier")), "target")
    )

    weights = {
        "exposed_env_files": 35,
        "exposed_git_head": 30,
        "exposed_backups": 30,
        "terraform_state_leaks": 35,
        "js_hardcoded_keys": 30,
        "scan_js_for_hardcoded_keys": 30,
        "ransomware_live_victims": 40,
        "ransomware_live_recent": 35,
        "hudsonrock_domain_stealers": 25,
        "hudsonrock_username_stealers": 25,
        "xposedornot_domain_breaches": 20,
        "urlhaus_domain_payloads": 25,
        "feodo_tracker_botnet": 30,
        "ahmia_onion_index": 15,
    }
    score = 0
    drivers: list[str] = []
    for f in items:
        if not isinstance(f, dict) or not f.get("found"):
            continue
        m_name = str(f.get("module") or "")
        w = weights.get(m_name, 0)
        if not w and any(k in m_name for k in ("breach", "stealer", "ransomware", "exposed", "leak")):
            w = 10
        if w > 0:
            score += w
            drivers.append(f"{m_name} (+{w})")

    score = min(100, score)
    severity = "Critical" if score >= 75 else ("High" if score >= 50 else ("Medium" if score >= 25 else "Low"))
    if score == 0:
        return make_result(mod, cat, ident, found=False, data={"risk_score": 0, "severity": "Low", "drivers": []})
    return make_result(mod, cat, ident, found=True, data={"risk_score": score, "severity": severity, "drivers": drivers})


# =============================================================================
# Orchestrator
# =============================================================================

def run_batch_321_370(target_type: str, target_value: str) -> list[dict[str, Any]]:
    """Run all applicable Modules 321-370 for the given target_type and target_value."""
    t_type = (target_type or "").strip().lower()
    t_val = (target_value or "").strip()
    if not t_val:
        return []

    tasks: list[tuple[Callable[[str], dict[str, Any]], str]] = []
    if t_type == "domain":
        dom = _clean_domain(t_val)
        tasks = [
            (dork_public_pdfs, dom), (dork_public_spreadsheets, dom), (dork_public_docs, dom),
            (probe_exposed_git_head, dom), (probe_exposed_env_files, dom), (probe_exposed_backups, dom),
            (probe_swagger_openapi, dom), (probe_spring_actuator, dom), (probe_graphql_introspection, dom),
            (check_sourcemap_js_leaks, dom), (scan_js_for_hardcoded_keys, dom),
            (check_robots_txt_disallowed, dom), (check_security_txt_contacts, dom),
            (check_wayback_deleted_pages, dom), (check_docker_compose_github_dork, dom),
            (check_terraform_state_leaks, dom), (check_hudsonrock_domain_stealers, dom),
            (check_xposedornot_domain_breaches, dom), (check_defacement_zone_h_dork, dom),
            (check_urlhaus_domain_payloads, dom), (check_threatfox_ioc_search, dom),
            (search_ahmia_onion_index, dom), (check_pastebin_dork_archives, dom),
        ]
    elif t_type == "url":
        low = t_val.lower()
        if ".pdf" in low:
            tasks.append((extract_pdf_author_meta, t_val))
        if any(ext in low for ext in (".docx", ".xlsx", ".pptx")):
            tasks.append((extract_ooxml_core_meta, t_val))
        if ".onion" in low:
            tasks.append((probe_onion_v3_status, t_val))
        tasks.append((probe_graphql_introspection, t_val))
    elif t_type == "username":
        u = t_val.lstrip("@")
        tasks = [
            (check_hudsonrock_username_stealers, u), (check_breach_directory_dorks, u),
            (check_reddit_pullpush_deleted_posts, u), (check_github_gist_secret_dork, u),
            (check_gitlab_public_snippets, u), (check_pastebin_dork_archives, u),
            (check_ghostbin_dpaste_archives, u), (check_throwbin_privatebin_dorks, u),
            (check_telegram_leak_channels_dork, u), (check_discord_public_invite_leaks, u),
            (search_ahmia_onion_index, u),
        ]
    elif t_type == "email":
        tasks = [
            (check_breach_directory_dorks, t_val), (check_pastebin_dork_archives, t_val),
            (check_ghostbin_dpaste_archives, t_val), (check_github_gist_secret_dork, t_val),
            (check_telegram_leak_channels_dork, t_val),
        ]
    elif t_type in ("company", "keyword", "person"):
        tasks = [
            (check_github_gist_secret_dork, t_val), (check_gitlab_public_snippets, t_val),
            (check_trello_public_boards_dork, t_val), (check_notion_public_pages_dork, t_val),
            (check_google_drive_public_dork, t_val), (check_scribd_slideshare_docs, t_val),
            (check_postman_public_workspaces, t_val), (check_terraform_state_leaks, t_val),
            (search_ahmia_onion_index, t_val), (check_tor2web_onion_mirrors_dork, t_val),
            (check_ransomware_live_victims, t_val), (check_ransomware_live_recent, t_val),
            (check_pastebin_dork_archives, t_val), (check_telegram_leak_channels_dork, t_val),
            (check_discord_public_invite_leaks, t_val), (check_4chan_archive_search, t_val),
            (check_exploit_alert_rss_feeds, t_val), (check_vxunderground_github_refs, t_val),
        ]
    elif t_type == "ip":
        tasks = [(check_feodo_tracker_botnet, t_val), (check_threatfox_ioc_search, t_val)]
    elif t_type == "hash":
        tasks = [(check_ssl_blacklist_ja3, t_val), (check_threatfox_ioc_search, t_val)]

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

    risk_card = generate_dark_exposure_risk_score(results)
    if risk_card.get("found"):
        results.append(risk_card)
    return results
