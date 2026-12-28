"""Modules 3821-4120: Threat Intelligence, Vulnerability/CVE, Malware,
Network Telemetry, Public Advisories & Public Paste/Dark-Web Index Mentions.

All 300 modules are 100% free, zero-API-key checks returning the MODULE_CONTRACT.md schema:
  {"module": str, "category": str, "found": bool, "identifier": str,
   "url": str | None, "data": dict, "error": str | None}
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import ipaddress
import re
import threading
import time
from typing import Any, Callable
from urllib.parse import quote, urlparse

try:
    from modules.free_batch_01 import make_result, safe_get, safe_json, safe_post
except ImportError:  # pragma: no cover
    from free_batch_01 import make_result, safe_get, safe_json, safe_post  # type: ignore

try:
    from modules.free_batch_321_370 import _dork_ddg_bing
except ImportError:  # pragma: no cover
    try:
        from free_batch_321_370 import _dork_ddg_bing  # type: ignore
    except ImportError:  # pragma: no cover
        def _dork_ddg_bing(query: str, limit: int = 10) -> tuple[list[dict[str, str]], list[str]]:
            return [], ["_dork_ddg_bing helper unavailable"]


_BROWSER_HEADERS: dict[str, str] = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}

_BOT_MARKERS: tuple[str, ...] = (
    "cf-turnstile",
    "g-recaptcha",
    "hcaptcha",
    "please verify you are a human",
    "enable javascript and cookies to continue",
    "attention required! | cloudflare",
    "unusual traffic from your computer",
)

_DEFAULT_NOT_FOUND: tuple[str, ...] = (
    "no results found",
    "nothing found",
    "0 results",
    "page not found",
    "does not exist",
    "no records found",
    "no matches found",
    "not found",
    "no vulnerabilities found",
)

_FEED_CACHE_LOCK = threading.Lock()
_FEED_CACHE: dict[str, tuple[float, list[str]]] = {}
_FEED_CACHE_TTL = 300.0

_SUPPORTED_TYPES: frozenset[str] = frozenset(
    {"ip", "domain", "url", "hash", "cve", "asn", "package", "keyword"}
)


def _clean_query(target_value: str) -> str:
    return re.sub(r"\s+", " ", (target_value or "").strip())


def _clean_domain(value: str) -> str:
    raw = _clean_query(value).lower()
    if "://" in raw:
        raw = urlparse(raw).netloc or raw
    return raw.split("/", 1)[0].split(":", 1)[0].strip()


def _clean_asn(value: str) -> str:
    raw = _clean_query(value).upper()
    if raw.startswith("AS"):
        raw = raw[2:]
    return re.sub(r"[^0-9]", "", raw)


def _slugify(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def _extract_nested(payload: Any, path: tuple[Any, ...]) -> Any:
    cur = payload
    for key in path:
        if cur is None:
            return None
        if isinstance(key, int) and isinstance(cur, list):
            if -len(cur) <= key < len(cur):
                cur = cur[key]
            else:
                return None
        elif isinstance(cur, dict):
            cur = cur.get(key)
        else:
            return None
    return cur


def _format_url(template: str, query: str) -> str:
    encoded = quote(query, safe="")
    domain = _clean_domain(query)
    asn_num = _clean_asn(query)
    slug = _slugify(query)
    return (
        template.replace("{q}", encoded)
        .replace("{q_upper}", quote(query.upper(), safe=""))
        .replace("{q_lower}", quote(query.lower(), safe=""))
        .replace("{domain}", quote(domain, safe=""))
        .replace("{asn}", quote(asn_num, safe=""))
        .replace("{slug}", slug)
        .replace("{raw}", query)
    )


def _probe_json_api(
    module_name: str,
    category: str,
    target_value: str,
    url_template: str,
    *,
    results_path: tuple[Any, ...] = (),
    headers: dict[str, str] | None = None,
    method: str = "GET",
    post_form_key: str | None = None,
    post_json_key: str | None = None,
    filter_key: str | None = None,
) -> dict[str, Any]:
    """Query a free JSON API endpoint and return normalized MODULE_CONTRACT output."""
    q = _clean_query(target_value)
    if not q:
        return make_result(module_name, category, target_value, found=False, error="Empty query")

    url = _format_url(url_template, q)
    req_headers = {"Accept": "application/json, text/plain, */*"}
    if headers:
        req_headers.update(headers)

    if method.upper() == "POST":
        if post_json_key:
            resp, err, _meta = safe_post(url, json_body={post_json_key: q}, headers=req_headers, timeout=8)
        elif post_form_key:
            resp, err, _meta = safe_post(url, form_data={post_form_key: q}, headers=req_headers, timeout=8)
        else:
            resp, err, _meta = safe_post(url, headers=req_headers, timeout=8)
    else:
        resp, err, _meta = safe_get(url, headers=req_headers, timeout=8)

    if err or resp is None:
        return make_result(
            module_name, category, target_value, found=False, url=url, error=err or "No response"
        )

    if resp.status_code in (401, 403, 404, 429) or resp.status_code >= 500:
        return make_result(
            module_name,
            category,
            target_value,
            found=False,
            url=url,
            data={"http_status": resp.status_code},
            error=f"HTTP {resp.status_code}",
        )

    payload = safe_json(resp)
    if payload is None:
        return make_result(
            module_name,
            category,
            target_value,
            found=False,
            url=url,
            data={"http_status": resp.status_code},
            error="Non-JSON response",
        )

    # Check common API error/empty status flags
    if isinstance(payload, dict):
        q_status = str(payload.get("query_status") or payload.get("status") or "").lower()
        if q_status in {"no_results", "not_found", "fail", "error", "illegal_hash", "invalid_ip"}:
            return make_result(
                module_name, category, target_value, found=False, url=url, data={"status": q_status}
            )
        if payload.get("found") is False or payload.get("noise") is False and payload.get("riot") is False and "greynoise" in url:
            if "greynoise" in url and payload.get("message"):
                return make_result(
                    module_name, category, target_value, found=False, url=url, data=payload
                )

    extracted = _extract_nested(payload, results_path) if results_path else payload

    if filter_key and isinstance(extracted, list):
        q_low = q.lower()
        extracted = [
            item
            for item in extracted
            if isinstance(item, dict) and q_low in str(item.get(filter_key, "")).lower()
        ]

    if isinstance(extracted, list):
        items = [x for x in extracted if x is not None]
        return make_result(
            module_name,
            category,
            target_value,
            found=len(items) > 0,
            url=url if items else None,
            data={"count": len(items), "results": items[:5]},
        )
    if isinstance(extracted, dict):
        has_data = len(extracted) > 0
        return make_result(
            module_name,
            category,
            target_value,
            found=has_data,
            url=url if has_data else None,
            data={"result": extracted} if has_data else {"count": 0},
        )
    return make_result(module_name, category, target_value, found=False, url=url, data={"count": 0})


def _probe_osv_post(
    module_name: str,
    category: str,
    target_value: str,
    ecosystem: str = "",
) -> dict[str, Any]:
    """Query OSV.dev POST /v1/query for a package name (optionally scoped to ecosystem) or commit hash."""
    q = _clean_query(target_value)
    if not q:
        return make_result(module_name, category, target_value, found=False, error="Empty query")

    url = "https://api.osv.dev/v1/query"
    if re.fullmatch(r"[0-9a-fA-F]{40}", q):
        body: dict[str, Any] = {"commit": q}
    else:
        pkg: dict[str, Any] = {"name": q}
        if ecosystem:
            pkg["ecosystem"] = ecosystem
        body = {"package": pkg}

    resp, err, _meta = safe_post(url, json_body=body, headers={"Accept": "application/json"}, timeout=8)
    if err or resp is None:
        return make_result(module_name, category, target_value, found=False, url=url, error=err or "No response")
    if resp.status_code >= 400:
        return make_result(
            module_name, category, target_value, found=False, url=url, error=f"HTTP {resp.status_code}"
        )
    payload = safe_json(resp)
    if not isinstance(payload, dict):
        return make_result(module_name, category, target_value, found=False, url=url, error="Non-JSON response")
    vulns = payload.get("vulns") or []
    return make_result(
        module_name,
        category,
        target_value,
        found=len(vulns) > 0,
        url=url if vulns else None,
        data={"count": len(vulns), "vulns": [v.get("id") for v in vulns[:10] if isinstance(v, dict)]},
    )


def _probe_hibp_range(module_name: str, category: str, target_value: str) -> dict[str, Any]:
    """Check SHA-1 hash against HIBP Pwned Passwords k-anonymity range API."""
    q = _clean_query(target_value).upper()
    if not re.fullmatch(r"[0-9A-F]{40}", q):
        return make_result(
            module_name, category, target_value, found=False, error="Requires 40-char SHA-1 hash"
        )
    prefix, suffix = q[:5], q[5:]
    url = f"https://api.pwnedpasswords.com/range/{prefix}"
    resp, err, _meta = safe_get(url, headers={"Add-Padding": "true"}, timeout=8)
    if err or resp is None:
        return make_result(module_name, category, target_value, found=False, url=url, error=err or "No response")
    if resp.status_code >= 400:
        return make_result(
            module_name, category, target_value, found=False, url=url, error=f"HTTP {resp.status_code}"
        )
    for line in (resp.text or "").splitlines():
        parts = line.strip().split(":", 1)
        if len(parts) == 2 and parts[0].upper() == suffix:
            count = int(parts[1]) if parts[1].isdigit() else 1
            return make_result(
                module_name,
                category,
                target_value,
                found=count > 0,
                url=url,
                data={"sha1_prefix": prefix, "breach_count": count},
            )
    return make_result(module_name, category, target_value, found=False, url=url, data={"breach_count": 0})


def _probe_html_endpoint(
    module_name: str,
    category: str,
    target_value: str,
    url_template: str,
    *,
    not_found_markers: tuple[str, ...] = (),
    positive_markers: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Probe a public HTML advisory/lookup page without bypassing anti-bot or CAPTCHA gates."""
    q = _clean_query(target_value)
    if not q:
        return make_result(module_name, category, target_value, found=False, error="Empty query")

    url = _format_url(url_template, q)
    resp, err, _meta = safe_get(url, headers=_BROWSER_HEADERS, timeout=8)
    if err or resp is None:
        return make_result(
            module_name, category, target_value, found=False, url=url, error=err or "No response"
        )

    if resp.status_code in (401, 403, 404, 410, 429) or resp.status_code >= 500:
        return make_result(
            module_name,
            category,
            target_value,
            found=False,
            url=url,
            data={"http_status": resp.status_code},
            error=f"HTTP {resp.status_code}",
        )

    body = resp.text or ""
    low = body.lower()
    if any(marker in low for marker in _BOT_MARKERS):
        return make_result(
            module_name,
            category,
            target_value,
            found=False,
            url=url,
            data={"http_status": resp.status_code},
            error="Anti-bot/CAPTCHA gate encountered",
        )

    nf_markers = not_found_markers or _DEFAULT_NOT_FOUND
    if any(marker in low for marker in nf_markers):
        return make_result(
            module_name, category, target_value, found=False, url=url, data={"http_status": resp.status_code}
        )

    tokens = [tok.lower() for tok in q.split() if len(tok) >= 2]
    token_match = any(tok in low for tok in tokens) if tokens else (q.lower() in low)
    pos_match = any(m.lower() in low for m in positive_markers) if positive_markers else True

    if resp.status_code == 200 and token_match and pos_match:
        title_m = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
        title = re.sub(r"\s+", " ", title_m.group(1)).strip()[:140] if title_m else ""
        return make_result(
            module_name,
            category,
            target_value,
            found=True,
            url=url,
            data={"http_status": resp.status_code, "title": title},
        )

    return make_result(
        module_name, category, target_value, found=False, url=url, data={"http_status": resp.status_code}
    )


def _fetch_text_feed(url: str) -> tuple[list[str], str | None]:
    now = time.time()
    with _FEED_CACHE_LOCK:
        cached = _FEED_CACHE.get(url)
        if cached and (now - cached[0]) < _FEED_CACHE_TTL:
            return cached[1], None

    resp, err, _meta = safe_get(url, headers={"Accept": "text/plain,text/csv,*/*"}, timeout=8)
    if err or resp is None:
        return [], err or "No response"
    if resp.status_code >= 400:
        return [], f"HTTP {resp.status_code}"

    lines = [
        ln.strip()
        for ln in (resp.text or "").splitlines()
        if ln.strip() and not ln.strip().startswith(("#", ";", "//"))
    ]
    with _FEED_CACHE_LOCK:
        _FEED_CACHE[url] = (now, lines)
    return lines, None


def _probe_text_feed(
    module_name: str,
    category: str,
    target_value: str,
    feed_url: str,
    *,
    cidr_mode: bool = False,
) -> dict[str, Any]:
    """Check an IP, CIDR, domain, hash, or URL against a public plain-text/CSV threat feed."""
    q = _clean_query(target_value)
    if not q:
        return make_result(module_name, category, target_value, found=False, error="Empty query")

    lines, err = _fetch_text_feed(feed_url)
    if err:
        return make_result(module_name, category, target_value, found=False, url=feed_url, error=err)

    q_low = q.lower()
    dom_low = _clean_domain(q)
    matches: list[str] = []

    ip_obj = None
    if cidr_mode:
        try:
            ip_obj = ipaddress.ip_address(q)
        except ValueError:
            ip_obj = None

    for ln in lines:
        if ip_obj is not None:
            token = ln.split(";", 1)[0].split(",", 1)[0].split()[0].strip()
            try:
                if "/" in token:
                    if ip_obj in ipaddress.ip_network(token, strict=False):
                        matches.append(ln[:160])
                        break
                elif token == q:
                    matches.append(ln[:160])
                    break
            except ValueError:
                pass
        else:
            ln_low = ln.lower()
            if q_low in ln_low or (dom_low and len(dom_low) >= 4 and dom_low in ln_low):
                matches.append(ln[:160])
                if len(matches) >= 5:
                    break

    return make_result(
        module_name,
        category,
        target_value,
        found=len(matches) > 0,
        url=feed_url if matches else None,
        data={"feed_entries": len(lines), "matches": matches},
    )


def _probe_dork(
    module_name: str,
    category: str,
    target_value: str,
    site_domain: str,
    *,
    extra_terms: str = "",
    limit: int = 8,
) -> dict[str, Any]:
    """Query DuckDuckGo/Bing via _dork_ddg_bing for a site-scoped public OSINT lookup."""
    q = _clean_query(target_value)
    if not q:
        return make_result(module_name, category, target_value, found=False, error="Empty query")

    parts = [f"site:{site_domain}" if site_domain else "", f'"{q}"', extra_terms.strip()]
    query = " ".join(p for p in parts if p)
    hits, errs = _dork_ddg_bing(query, limit=limit)
    dom_low = site_domain.lower().lstrip("www.")
    if dom_low:
        hits = [h for h in hits if dom_low in (h.get("url") or "").lower()]

    return make_result(
        module_name,
        category,
        target_value,
        found=len(hits) > 0,
        url=hits[0]["url"] if hits else None,
        data={"query": query, "count": len(hits), "hits": hits[:5]},
        error="; ".join(errs) if (not hits and errs) else None,
    )


def _json_spec(
    mod_id: int,
    name: str,
    category: str,
    url: str,
    target_types: tuple[str, ...],
    *,
    results_path: tuple[Any, ...] = (),
    method: str = "GET",
    post_form_key: str | None = None,
    post_json_key: str | None = None,
    filter_key: str | None = None,
    priority: int = 1,
) -> dict[str, Any]:
    return {
        "id": mod_id,
        "name": name,
        "category": category,
        "kind": "json",
        "url": url,
        "target_types": target_types,
        "results_path": results_path,
        "method": method,
        "post_form_key": post_form_key,
        "post_json_key": post_json_key,
        "filter_key": filter_key,
        "priority": priority,
    }


def _html_spec(
    mod_id: int,
    name: str,
    category: str,
    url: str,
    target_types: tuple[str, ...],
    *,
    positive: tuple[str, ...] = (),
    not_found: tuple[str, ...] = (),
    priority: int = 2,
) -> dict[str, Any]:
    return {
        "id": mod_id,
        "name": name,
        "category": category,
        "kind": "html",
        "url": url,
        "target_types": target_types,
        "positive": positive,
        "not_found": not_found,
        "priority": priority,
    }


def _feed_spec(
    mod_id: int,
    name: str,
    category: str,
    url: str,
    target_types: tuple[str, ...],
    *,
    cidr_mode: bool = False,
    priority: int = 1,
) -> dict[str, Any]:
    return {
        "id": mod_id,
        "name": name,
        "category": category,
        "kind": "feed",
        "url": url,
        "target_types": target_types,
        "cidr_mode": cidr_mode,
        "priority": priority,
    }


def _dork_spec(
    mod_id: int,
    name: str,
    category: str,
    domain: str,
    target_types: tuple[str, ...],
    *,
    extra: str = "",
    priority: int = 3,
) -> dict[str, Any]:
    return {
        "id": mod_id,
        "name": name,
        "category": category,
        "kind": "dork",
        "domain": domain,
        "target_types": target_types,
        "extra": extra,
        "priority": priority,
    }


def _osv_spec(
    mod_id: int,
    name: str,
    ecosystem: str,
    target_types: tuple[str, ...] = ("package",),
    priority: int = 1,
) -> dict[str, Any]:
    return {
        "id": mod_id,
        "name": name,
        "category": "vulnerability",
        "kind": "osv_post",
        "ecosystem": ecosystem,
        "target_types": target_types,
        "priority": priority,
    }


def _hibp_spec(mod_id: int, name: str) -> dict[str, Any]:
    return {
        "id": mod_id,
        "name": name,
        "category": "breach_intel",
        "kind": "hibp_range",
        "target_types": ("hash",),
        "priority": 1,
    }


_CVE_KW = ("cve", "keyword")
_CVE_ONLY = ("cve",)
_PKG_KW = ("package", "keyword")
_IP_ONLY = ("ip",)
_IP_DOM = ("ip", "domain")
_DOM_URL = ("domain", "url")
_ALL_NET = ("ip", "domain", "url")
_ALL_IOC = ("ip", "domain", "url", "hash", "cve", "keyword")
_PASTE_TARGETS = ("domain", "ip", "keyword", "hash", "cve", "url")

MODULE_SPECS: tuple[dict[str, Any], ...] = (
    # =========================================================================
    # 3821-3940: Vulnerability & Advisory Databases (120 Modules)
    # =========================================================================
    _json_spec(3821, "check_nvd_cve_v2_exact", "vulnerability", "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={q_upper}", _CVE_ONLY, results_path=("vulnerabilities",)),
    _json_spec(3822, "check_nvd_cve_v2_keyword", "vulnerability", "https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={q}&resultsPerPage=10", ("keyword", "package"), results_path=("vulnerabilities",)),
    _json_spec(3823, "check_nvd_cve_v2_cpe_match", "vulnerability", "https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString=cpe:2.3:*:{q_lower}&resultsPerPage=10", ("package",), results_path=("vulnerabilities",), priority=2),
    _json_spec(3824, "check_cisa_kev_catalog", "vulnerability", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", _CVE_ONLY, results_path=("vulnerabilities",), filter_key="cveID"),
    _json_spec(3825, "check_cisa_kev_product_search", "vulnerability", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", ("package", "keyword"), results_path=("vulnerabilities",), filter_key="product"),
    _json_spec(3826, "check_first_epss_score", "vulnerability", "https://api.first.org/data/v1/epss?cve={q_upper}", _CVE_ONLY, results_path=("data",)),
    _json_spec(3827, "check_circl_cve_lookup", "vulnerability", "https://cve.circl.lu/api/cve/{q_upper}", _CVE_ONLY),
    _json_spec(3828, "check_circl_cve_search", "vulnerability", "https://cve.circl.lu/api/search/{q_lower}", ("package", "keyword"), priority=2),
    _json_spec(3829, "check_mitre_cveawg_record", "vulnerability", "https://cveawg.mitre.org/api/cve/{q_upper}", _CVE_ONLY),
    _json_spec(3830, "check_osv_vuln_by_id", "vulnerability", "https://api.osv.dev/v1/vulns/{q_upper}", _CVE_ONLY),
    _osv_spec(3831, "check_osv_package_generic", "", ("package", "hash")),
    _osv_spec(3832, "check_osv_pypi_package", "PyPI"),
    _osv_spec(3833, "check_osv_npm_package", "npm"),
    _osv_spec(3834, "check_osv_crates_package", "crates.io"),
    _osv_spec(3835, "check_osv_go_package", "Go"),
    _osv_spec(3836, "check_osv_rubygems_package", "RubyGems"),
    _osv_spec(3837, "check_osv_packagist_package", "Packagist"),
    _osv_spec(3838, "check_osv_nuget_package", "NuGet"),
    _osv_spec(3839, "check_osv_maven_package", "Maven"),
    _osv_spec(3840, "check_osv_debian_package", "Debian"),
    _osv_spec(3841, "check_osv_ubuntu_package", "Ubuntu"),
    _osv_spec(3842, "check_osv_alpine_package", "Alpine"),
    _json_spec(3843, "check_redhat_security_cve", "advisory", "https://access.redhat.com/hydra/rest/securitydata/cve/{q_upper}.json", _CVE_ONLY),
    _json_spec(3844, "check_redhat_security_package", "advisory", "https://access.redhat.com/hydra/rest/securitydata/cve.json?package={q_lower}&per_page=10", ("package",)),
    _json_spec(3845, "check_ubuntu_cve_tracker", "advisory", "https://ubuntu.com/security/cves/{q_upper}.json", _CVE_ONLY),
    _json_spec(3846, "check_ubuntu_security_notices", "advisory", "https://ubuntu.com/security/notices.json?details={q}", ("cve", "package", "keyword"), results_path=("notices",)),
    _html_spec(3847, "check_debian_security_tracker", "advisory", "https://security-tracker.debian.org/tracker/{q_upper}", _CVE_ONLY, positive=("debian", "cve")),
    _html_spec(3848, "check_debian_source_package", "advisory", "https://security-tracker.debian.org/tracker/source-package/{q_lower}", ("package",), positive=("source package", "debian")),
    _json_spec(3849, "check_arch_linux_security_cve", "advisory", "https://security.archlinux.org/{q_upper}/json", _CVE_ONLY),
    _json_spec(3850, "check_arch_linux_security_package", "advisory", "https://security.archlinux.org/package/{q_lower}/json", ("package",)),
    _json_spec(3851, "check_go_vulndb_id", "vulnerability", "https://vuln.go.dev/ID/{q_upper}.json", ("cve", "keyword")),
    _json_spec(3852, "check_alpine_secdb_index", "advisory", "https://secdb.alpinelinux.org/v3.20/main.json", ("cve", "package"), results_path=("packages",), priority=2),
    _html_spec(3853, "check_suse_security_cve", "advisory", "https://www.suse.com/security/cve/{q_upper}.html", _CVE_ONLY, positive=("suse", "cve")),
    _html_spec(3854, "check_ghsa_advisory_web", "advisory", "https://github.com/advisories?query={q}", ("cve", "package", "keyword"), positive=("advisories", "github")),
    _dork_spec(3855, "check_ghsa_dork_search", "advisory", "github.com/advisories", _CVE_KW + ("package",)),
    _dork_spec(3856, "check_fedora_bodhi_advisories", "advisory", "bodhi.fedoraproject.org", ("cve", "package", "keyword")),
    _dork_spec(3857, "check_redhat_bugzilla_cve", "advisory", "bugzilla.redhat.com", _CVE_KW),
    _dork_spec(3858, "check_suse_bugzilla_cve", "advisory", "bugzilla.suse.com", _CVE_KW),
    _dork_spec(3859, "check_oracle_cpu_advisories", "advisory", "oracle.com/security-alerts", _CVE_KW),
    _dork_spec(3860, "check_cisco_psirt_advisories", "advisory", "sec.cloudapps.cisco.com", _CVE_KW),
    _html_spec(3861, "check_msrc_microsoft_vuln", "advisory", "https://msrc.microsoft.com/update-guide/vulnerability/{q_upper}", _CVE_ONLY, positive=("microsoft", "cve")),
    _dork_spec(3862, "check_msrc_microsoft_dork", "advisory", "msrc.microsoft.com", _CVE_KW),
    _dork_spec(3863, "check_apple_security_releases", "advisory", "support.apple.com", _CVE_KW, extra="security"),
    _dork_spec(3864, "check_mozilla_mfsa_advisories", "advisory", "mozilla.org/en-US/security/advisories", _CVE_KW),
    _dork_spec(3865, "check_apache_httpd_advisories", "advisory", "httpd.apache.org/security", _CVE_KW),
    _dork_spec(3866, "check_apache_tomcat_advisories", "advisory", "tomcat.apache.org/security", _CVE_KW),
    _dork_spec(3867, "check_apache_struts_advisories", "advisory", "cwiki.apache.org/confluence/display/WW", _CVE_KW, extra="security"),
    _dork_spec(3868, "check_apache_logging_advisories", "advisory", "logging.apache.org/security.html", _CVE_KW),
    _json_spec(3869, "check_kubernetes_official_cve_feed", "advisory", "https://kubernetes.io/docs/reference/issues-security/official-cve-feed/index.json", ("cve", "package", "keyword"), results_path=("items",), filter_key="id"),
    _dork_spec(3870, "check_jenkins_security_advisories", "advisory", "jenkins.io/security/advisory", ("cve", "package", "keyword")),
    _dork_spec(3871, "check_wpscan_wordpress_vulns", "advisory", "wpscan.com/vulnerability", ("cve", "package", "keyword")),
    _dork_spec(3872, "check_patchstack_wordpress_db", "advisory", "patchstack.com/database", ("cve", "package", "keyword")),
    _dork_spec(3873, "check_wordfence_threat_intel", "advisory", "wordfence.com/threat-intel", ("cve", "package", "keyword")),
    _dork_spec(3874, "check_drupal_security_advisories", "advisory", "drupal.org/security", ("cve", "package", "keyword")),
    _dork_spec(3875, "check_atlassian_security_advisories", "advisory", "confluence.atlassian.com/security", _CVE_KW),
    _dork_spec(3876, "check_vmware_broadcom_advisories", "advisory", "support.broadcom.com", _CVE_KW, extra="VMSA"),
    _dork_spec(3877, "check_fortinet_psirt_advisories", "advisory", "fortiguard.fortinet.com/psirt", _CVE_KW),
    _dork_spec(3878, "check_paloalto_security_advisories", "advisory", "security.paloaltonetworks.com", _CVE_KW),
    _dork_spec(3879, "check_ivanti_security_advisories", "advisory", "forums.ivanti.com", _CVE_KW, extra="security advisory"),
    _dork_spec(3880, "check_sonicwall_psirt_advisories", "advisory", "psirt.global.sonicwall.com", _CVE_KW),
    _dork_spec(3881, "check_citrix_netscaler_bulletins", "advisory", "support.citrix.com", _CVE_KW, extra="security bulletin"),
    _dork_spec(3882, "check_f5_myf5_security_advisories", "advisory", "my.f5.com/manage/s/article", _CVE_KW),
    _dork_spec(3883, "check_juniper_security_advisories", "advisory", "supportportal.juniper.net", _CVE_KW, extra="JSA"),
    _dork_spec(3884, "check_checkpoint_security_advisories", "advisory", "support.checkpoint.com", _CVE_KW, extra="vulnerability"),
    _dork_spec(3885, "check_sophos_security_advisories", "advisory", "sophos.com/en-us/security-advisories", _CVE_KW),
    _dork_spec(3886, "check_zyxel_security_advisories", "advisory", "zyxel.com/global/en/support/security-advisories", _CVE_KW),
    _dork_spec(3887, "check_ubiquiti_security_advisories", "advisory", "community.ui.com/releases", _CVE_KW, extra="CVE"),
    _dork_spec(3888, "check_mikrotik_security_advisories", "advisory", "mikrotik.com", _CVE_KW, extra="CVE"),
    _dork_spec(3889, "check_openssl_security_advisories", "advisory", "openssl.org/news/secadv", _CVE_KW),
    _dork_spec(3890, "check_nginx_security_advisories", "advisory", "nginx.org/en/security_advisories.html", _CVE_KW),
    _dork_spec(3891, "check_postgresql_security_info", "advisory", "postgresql.org/support/security", _CVE_KW),
    _dork_spec(3892, "check_mariadb_security_cve", "advisory", "mariadb.com/kb/en/security", _CVE_KW),
    _dork_spec(3893, "check_php_security_advisories", "advisory", "github.com/php/php-src/security/advisories", _CVE_KW),
    _dork_spec(3894, "check_python_security_advisories", "advisory", "python.org/news/security", _CVE_KW),
    _dork_spec(3895, "check_nodejs_security_releases", "advisory", "nodejs.org/en/blog/vulnerability", _CVE_KW),
    _html_spec(3896, "check_rustsec_advisories_web", "advisory", "https://rustsec.org/advisories/{q_upper}.html", ("cve", "keyword"), positive=("rustsec", "advisory")),
    _dork_spec(3897, "check_rustsec_dork_search", "advisory", "rustsec.org/advisories", ("cve", "package", "keyword")),
    _dork_spec(3898, "check_exploitdb_public_exploits", "vulnerability", "exploit-db.com/exploits", _CVE_KW + ("package",)),
    _dork_spec(3899, "check_packetstorm_exploits", "vulnerability", "packetstormsecurity.com", _CVE_KW + ("package",)),
    _dork_spec(3900, "check_rapid7_attackerkb", "vulnerability", "attackerkb.com", _CVE_KW),
    _dork_spec(3901, "check_vulners_public_db", "vulnerability", "vulners.com", _CVE_KW + ("package",)),
    _dork_spec(3902, "check_snyk_vulnerability_db", "vulnerability", "security.snyk.io", ("cve", "package", "keyword")),
    _dork_spec(3903, "check_mend_cve_database", "vulnerability", "mend.io/vulnerability-database", ("cve", "package", "keyword")),
    _dork_spec(3904, "check_nuclei_templates_github", "vulnerability", "github.com/projectdiscovery/nuclei-templates", _CVE_KW + ("package",)),
    _dork_spec(3905, "check_zerodayinitiative_zdi", "advisory", "zerodayinitiative.com/advisories", _CVE_KW),
    _dork_spec(3906, "check_cert_cc_vulnerability_notes", "advisory", "kb.cert.org/vuls", _CVE_KW),
    _dork_spec(3907, "check_cisa_ics_cert_advisories", "advisory", "cisa.gov/news-events/ics-advisories", _CVE_KW),
    _dork_spec(3908, "check_jvn_japan_vuln_notes", "advisory", "jvn.jp/en", _CVE_KW),
    _dork_spec(3909, "check_ncsc_uk_advisories", "advisory", "ncsc.gov.uk", _CVE_KW),
    _dork_spec(3910, "check_cert_eu_advisories", "advisory", "cert.europa.eu", _CVE_KW),
    _dork_spec(3911, "check_cert_in_advisories", "advisory", "cert-in.org.in", _CVE_KW),
    _dork_spec(3912, "check_bsi_bund_cert_advisories", "advisory", "wid.cert-bund.de", _CVE_KW),
    _dork_spec(3913, "check_anssi_cert_fr_advisories", "advisory", "cert.ssi.gouv.fr", _CVE_KW),
    _dork_spec(3914, "check_gentoo_glsa_advisories", "advisory", "security.gentoo.org/glsa", ("cve", "package", "keyword")),
    _dork_spec(3915, "check_freebsd_security_advisories", "advisory", "freebsd.org/security/advisories", _CVE_KW),
    _dork_spec(3916, "check_openbsd_errata_advisories", "advisory", "openbsd.org/errata", _CVE_KW),
    _dork_spec(3917, "check_amazon_linux_alas", "advisory", "alas.aws.amazon.com", ("cve", "package", "keyword")),
    _dork_spec(3918, "check_almalinux_errata_advisories", "advisory", "errata.almalinux.org", ("cve", "package", "keyword")),
    _dork_spec(3919, "check_rockylinux_errata_advisories", "advisory", "errata.rockylinux.org", ("cve", "package", "keyword")),
    _dork_spec(3920, "check_aws_security_bulletins", "advisory", "aws.amazon.com/security/security-bulletins", _CVE_KW),
    _dork_spec(3921, "check_gcp_security_bulletins", "advisory", "cloud.google.com/support/bulletins", _CVE_KW),
    _dork_spec(3922, "check_azure_security_advisories", "advisory", "learn.microsoft.com/en-us/azure/security", _CVE_KW),
    _dork_spec(3923, "check_gitlab_security_releases", "advisory", "about.gitlab.com/releases/categories/releases", _CVE_KW),
    _dork_spec(3924, "check_docker_cve_advisories", "advisory", "docs.docker.com/security", _CVE_KW),
    _dork_spec(3925, "check_hashicorp_security_bulletins", "advisory", "discuss.hashicorp.com", _CVE_KW, extra="HCSEC"),
    _dork_spec(3926, "check_elastic_security_announcements", "advisory", "discuss.elastic.co/c/announcements/security-announcements", _CVE_KW),
    _dork_spec(3927, "check_splunk_security_advisories", "advisory", "advisory.splunk.com", _CVE_KW),
    _dork_spec(3928, "check_servicenow_security_advisories", "advisory", "support.servicenow.com", _CVE_KW, extra="CVE"),
    _dork_spec(3929, "check_salesforce_security_advisories", "advisory", "help.salesforce.com", _CVE_KW, extra="security advisory"),
    _dork_spec(3930, "check_sap_security_notes", "advisory", "support.sap.com", _CVE_KW, extra="security patch day"),
    _dork_spec(3931, "check_siemens_cert_advisories", "advisory", "cert-portal.siemens.com", _CVE_KW),
    _dork_spec(3932, "check_schneider_electric_advisories", "advisory", "se.com/ww/en/work/support/cybersecurity/security-notifications.jsp", _CVE_KW),
    _dork_spec(3933, "check_rockwell_automation_advisories", "advisory", "rockwellautomation.com/en-us/trust-center/security-advisories", _CVE_KW),
    _dork_spec(3934, "check_honeywell_security_advisories", "advisory", "honeywell.com/us/en/product-security", _CVE_KW),
    _dork_spec(3935, "check_abb_cybersecurity_advisories", "advisory", "global.abb/group/en/technology/cyber-security/alerts-and-notifications", _CVE_KW),
    _dork_spec(3936, "check_nvidia_security_bulletins", "advisory", "nvidia.custhelp.com", _CVE_KW, extra="security bulletin"),
    _dork_spec(3937, "check_amd_product_security", "advisory", "amd.com/en/resources/product-security.html", _CVE_KW),
    _dork_spec(3938, "check_intel_security_center", "advisory", "intel.com/content/www/us/en/security-center/default.html", _CVE_KW),
    _dork_spec(3939, "check_qualcomm_security_bulletins", "advisory", "docs.qualcomm.com/product/publicresources/securitybulletin", _CVE_KW),
    _dork_spec(3940, "check_cve_details_public_archive", "vulnerability", "cvedetails.com/cve", _CVE_ONLY),

    # =========================================================================
    # 3941-4060: Public Threat Feeds, Blocklists, Malware/IOC & Network Telemetry (120 Modules)
    # =========================================================================
    _json_spec(3941, "check_urlhaus_url_lookup", "malware_ioc", "https://urlhaus-api.abuse.ch/v1/url/", ("url",), method="POST", post_form_key="url"),
    _json_spec(3942, "check_urlhaus_host_lookup", "malware_ioc", "https://urlhaus-api.abuse.ch/v1/host/", ("domain", "ip"), method="POST", post_form_key="host"),
    _json_spec(3943, "check_urlhaus_payload_hash", "malware_ioc", "https://urlhaus-api.abuse.ch/v1/payload/", ("hash",), method="POST", post_form_key="sha256_hash"),
    _json_spec(3944, "check_threatfox_ioc_lookup", "threat_feed", "https://threatfox-api.abuse.ch/api/v1/", ("ip", "domain", "url", "hash"), method="POST", post_json_key="search_term", priority=2),
    _json_spec(3945, "check_malwarebazaar_hash_info", "malware_ioc", "https://mb-api.abuse.ch/api/v1/", ("hash",), method="POST", post_form_key="hash", priority=2),
    _feed_spec(3946, "check_feodo_tracker_ip_blocklist", "blocklist", "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", _IP_ONLY, cidr_mode=True),
    _feed_spec(3947, "check_feodo_tracker_recommended_ips", "blocklist", "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt", _IP_ONLY, cidr_mode=True),
    _feed_spec(3948, "check_sslbl_abuse_ch_certs", "blocklist", "https://sslbl.abuse.ch/blacklist/sslblacklist.csv", ("hash", "keyword")),
    _feed_spec(3949, "check_sslbl_abuse_ch_ja3", "blocklist", "https://sslbl.abuse.ch/blacklist/ja3_fingerprints.csv", ("hash", "keyword")),
    _feed_spec(3950, "check_spamhaus_drop_list", "blocklist", "https://www.spamhaus.org/drop/drop.txt", _IP_ONLY, cidr_mode=True),
    _feed_spec(3951, "check_spamhaus_edrop_list", "blocklist", "https://www.spamhaus.org/drop/edrop.txt", _IP_ONLY, cidr_mode=True),
    _feed_spec(3952, "check_spamhaus_dropv6_list", "blocklist", "https://www.spamhaus.org/drop/dropv6.txt", _IP_ONLY, cidr_mode=True),
    _feed_spec(3953, "check_emergingthreats_compromised_ips", "blocklist", "https://rules.emergingthreats.net/blockrules/compromised-ips.txt", _IP_ONLY, cidr_mode=True),
    _feed_spec(3954, "check_emergingthreats_fwrules_ips", "blocklist", "https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt", _IP_ONLY, cidr_mode=True),
    _feed_spec(3955, "check_cinsscore_ci_badguys", "blocklist", "https://cinsscore.com/list/ci-badguys.txt", _IP_ONLY, cidr_mode=True),
    _feed_spec(3956, "check_blocklist_de_all", "blocklist", "https://lists.blocklist.de/lists/all.txt", _IP_ONLY, cidr_mode=True),
    _feed_spec(3957, "check_blocklist_de_ssh", "blocklist", "https://lists.blocklist.de/lists/ssh.txt", _IP_ONLY, cidr_mode=True),
    _feed_spec(3958, "check_blocklist_de_apache", "blocklist", "https://lists.blocklist.de/lists/apache.txt", _IP_ONLY, cidr_mode=True),
    _feed_spec(3959, "check_blocklist_de_mail", "blocklist", "https://lists.blocklist.de/lists/mail.txt", _IP_ONLY, cidr_mode=True),
    _feed_spec(3960, "check_blocklist_de_bruteforcelogin", "blocklist", "https://lists.blocklist.de/lists/bruteforcelogin.txt", _IP_ONLY, cidr_mode=True),
    _feed_spec(3961, "check_firehol_level1_netset", "blocklist", "https://iplists.firehol.org/files/firehol_level1.netset", _IP_ONLY, cidr_mode=True),
    _feed_spec(3962, "check_firehol_level2_netset", "blocklist", "https://iplists.firehol.org/files/firehol_level2.netset", _IP_ONLY, cidr_mode=True),
    _feed_spec(3963, "check_firehol_level3_netset", "blocklist", "https://iplists.firehol.org/files/firehol_level3.netset", _IP_ONLY, cidr_mode=True),
    _feed_spec(3964, "check_firehol_webclient_netset", "blocklist", "https://iplists.firehol.org/files/firehol_webclient.netset", _IP_ONLY, cidr_mode=True),
    _feed_spec(3965, "check_greensnow_ip_blocklist", "blocklist", "https://blocklist.greensnow.co/greensnow.txt", _IP_ONLY, cidr_mode=True),
    _feed_spec(3966, "check_tor_project_bulk_exits", "threat_feed", "https://check.torproject.org/torbulkexitlist", _IP_ONLY, cidr_mode=True),
    _feed_spec(3967, "check_binary_defense_banlist", "blocklist", "https://www.binarydefense.com/banlist.txt", _IP_ONLY, cidr_mode=True),
    _feed_spec(3968, "check_talos_ip_blacklist", "blocklist", "https://talosintelligence.com/documents/ip-blacklist", _IP_ONLY, cidr_mode=True),
    _feed_spec(3969, "check_openphish_public_feed", "threat_feed", "https://openphish.com/feed.txt", _DOM_URL),
    _feed_spec(3970, "check_urlhaus_recent_csv", "threat_feed", "https://urlhaus.abuse.ch/downloads/text_recent/", _DOM_URL),
    _feed_spec(3971, "check_stamparm_ipsum_level3", "blocklist", "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt", _IP_ONLY, cidr_mode=True),
    _feed_spec(3972, "check_botvrij_ioc_domains", "threat_feed", "https://www.botvrij.eu/data/ioclist.domain.raw", ("domain",)),
    _feed_spec(3973, "check_botvrij_ioc_ips", "threat_feed", "https://www.botvrij.eu/data/ioclist.ip-dst.raw", _IP_ONLY, cidr_mode=True),
    _feed_spec(3974, "check_botvrij_ioc_sha256", "threat_feed", "https://www.botvrij.eu/data/ioclist.sha256.raw", ("hash",)),
    _json_spec(3975, "check_dshield_sans_isc_ip", "network_telemetry", "https://isc.sans.edu/api/ip/{q}?json", _IP_ONLY, results_path=("ip",)),
    _json_spec(3976, "check_dshield_sans_isc_asn", "network_telemetry", "https://isc.sans.edu/api/asnum/10/{asn}?json", ("asn",)),
    _json_spec(3977, "check_bgpview_ip_telemetry", "network_telemetry", "https://api.bgpview.io/ip/{q}", _IP_ONLY, results_path=("data",)),
    _json_spec(3978, "check_bgpview_asn_overview", "network_telemetry", "https://api.bgpview.io/asn/{asn}", ("asn",), results_path=("data",)),
    _json_spec(3979, "check_bgpview_asn_peers", "network_telemetry", "https://api.bgpview.io/asn/{asn}/peers", ("asn",), results_path=("data", "ipv4_peers")),
    _json_spec(3980, "check_bgpview_asn_prefixes", "network_telemetry", "https://api.bgpview.io/asn/{asn}/prefixes", ("asn",), results_path=("data", "ipv4_prefixes")),
    _json_spec(3981, "check_ripestat_prefix_overview", "network_telemetry", "https://stat.ripe.net/data/prefix-overview/data.json?resource={q}", _IP_ONLY, results_path=("data",)),
    _json_spec(3982, "check_ripestat_asn_overview", "network_telemetry", "https://stat.ripe.net/data/as-overview/data.json?resource=AS{asn}", ("asn",), results_path=("data",)),
    _json_spec(3983, "check_ripestat_announced_prefixes", "network_telemetry", "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}", ("asn",), results_path=("data", "prefixes")),
    _json_spec(3984, "check_ripestat_ris_peers", "network_telemetry", "https://stat.ripe.net/data/ris-peers/data.json?resource=AS{asn}", ("asn",), results_path=("data", "peers")),
    _json_spec(3985, "check_ripestat_abuse_contact", "network_telemetry", "https://stat.ripe.net/data/abuse-contact-finder/data.json?resource={q}", ("ip", "asn"), results_path=("data",)),
    _json_spec(3986, "check_ripestat_whois_info", "network_telemetry", "https://stat.ripe.net/data/whois/data.json?resource={q}", ("ip", "asn"), results_path=("data", "records")),
    _json_spec(3987, "check_ripestat_geoloc", "network_telemetry", "https://stat.ripe.net/data/geoloc/data.json?resource={q}", _IP_ONLY, results_path=("data", "locations")),
    _json_spec(3988, "check_ripestat_bgp_state", "network_telemetry", "https://stat.ripe.net/data/bgp-state/data.json?resource={q}", _IP_ONLY, results_path=("data", "bgp_state")),
    _json_spec(3989, "check_peeringdb_network_asn", "network_telemetry", "https://www.peeringdb.com/api/net?asn={asn}", ("asn",), results_path=("data",)),
    _json_spec(3990, "check_peeringdb_network_search", "network_telemetry", "https://www.peeringdb.com/api/net?name__icontains={q}", ("keyword", "domain"), results_path=("data",)),
    _html_spec(3991, "check_hurricane_electric_ip", "network_telemetry", "https://bgp.he.net/ip/{q}", _IP_ONLY, positive=("bgp", "netblock")),
    _html_spec(3992, "check_hurricane_electric_asn", "network_telemetry", "https://bgp.he.net/AS{asn}", ("asn",), positive=("bgp", "prefixes")),
    _html_spec(3993, "check_hurricane_electric_dns", "network_telemetry", "https://bgp.he.net/dns/{domain}", ("domain",), positive=("dns", "bgp")),
    _json_spec(3994, "check_shodan_internetdb_ip", "network_telemetry", "https://internetdb.shodan.io/{q}", _IP_ONLY),
    _json_spec(3995, "check_greynoise_community_ip", "threat_feed", "https://api.greynoise.io/v3/community/{q}", _IP_ONLY),
    _json_spec(3996, "check_urlscan_public_domain", "threat_feed", "https://urlscan.io/api/v1/search/?q=domain:{domain}&size=10", ("domain", "url"), results_path=("results",)),
    _json_spec(3997, "check_urlscan_public_ip", "threat_feed", "https://urlscan.io/api/v1/search/?q=ip:{q}&size=10", _IP_ONLY, results_path=("results",)),
    _json_spec(3998, "check_urlscan_public_hash", "malware_ioc", "https://urlscan.io/api/v1/search/?q=hash:{q}&size=10", ("hash",), results_path=("results",)),
    _json_spec(3999, "check_circl_hashlookup_sha256", "malware_ioc", "https://hashlookup.circl.lu/lookup/sha256/{q_lower}", ("hash",)),
    _json_spec(4000, "check_circl_hashlookup_md5", "malware_ioc", "https://hashlookup.circl.lu/lookup/md5/{q_lower}", ("hash",)),
    _json_spec(4001, "check_circl_hashlookup_sha1", "malware_ioc", "https://hashlookup.circl.lu/lookup/sha1/{q_lower}", ("hash",)),
    _hibp_spec(4002, "check_hibp_pwned_passwords_sha1"),
    _json_spec(4003, "check_stopforumspam_ip_check", "threat_feed", "https://api.stopforumspam.org/api?ip={q}&json", _IP_ONLY, results_path=("ip",)),
    _json_spec(4004, "check_phishstats_url_api", "threat_feed", "https://phishstats.info:2096/api/phishing?_where=(url,like,~{domain}~)&_size=10", _DOM_URL),
    _json_spec(4005, "check_phishstats_ip_api", "threat_feed", "https://phishstats.info:2096/api/phishing?_where=(ip,eq,{q})&_size=10", _IP_ONLY),
    _json_spec(4006, "check_arin_rdap_ip", "network_telemetry", "https://rdap.arin.net/registry/ip/{q}", _IP_ONLY),
    _json_spec(4007, "check_arin_rdap_asn", "network_telemetry", "https://rdap.arin.net/registry/autnum/{asn}", ("asn",)),
    _json_spec(4008, "check_ripe_rdap_ip", "network_telemetry", "https://rdap.db.ripe.net/ip/{q}", _IP_ONLY),
    _json_spec(4009, "check_apnic_rdap_ip", "network_telemetry", "https://rdap.apnic.net/ip/{q}", _IP_ONLY),
    _json_spec(4010, "check_lacnic_rdap_ip", "network_telemetry", "https://rdap.lacnic.net/rdap/ip/{q}", _IP_ONLY),
    _json_spec(4011, "check_afrinic_rdap_ip", "network_telemetry", "https://rdap.afrinic.net/rdap/ip/{q}", _IP_ONLY),
    _json_spec(4012, "check_crtsh_ct_logs_domain", "network_telemetry", "https://crt.sh/?q={domain}&output=json", ("domain",)),
    _json_spec(4013, "check_hackertarget_dns_records", "network_telemetry", "https://api.hackertarget.com/dnslookup/?q={domain}", ("domain",), priority=2),
    _dork_spec(4014, "check_alienvault_otx_pulses", "threat_feed", "otx.alienvault.com", _ALL_IOC),
    _dork_spec(4015, "check_pulsedive_public_iocs", "threat_feed", "pulsedive.com", _ALL_IOC),
    _dork_spec(4016, "check_maltiverse_public_iocs", "threat_feed", "maltiverse.com", _ALL_IOC),
    _dork_spec(4017, "check_virustotal_public_gui", "malware_ioc", "virustotal.com/gui", _ALL_IOC),
    _dork_spec(4018, "check_hybrid_analysis_reports", "malware_ioc", "hybrid-analysis.com/sample", ("hash", "domain", "ip", "keyword")),
    _dork_spec(4019, "check_anyrun_malware_tasks", "malware_ioc", "app.any.run/tasks", ("hash", "domain", "ip", "keyword")),
    _dork_spec(4020, "check_joesandbox_public_reports", "malware_ioc", "joesandbox.com/analysis", ("hash", "domain", "keyword")),
    _dork_spec(4021, "check_triage_hatch_public", "malware_ioc", "tria.ge", ("hash", "domain", "ip", "keyword")),
    _dork_spec(4022, "check_intezer_analyze_public", "malware_ioc", "analyze.intezer.com", ("hash", "keyword")),
    _dork_spec(4023, "check_talos_intelligence_rep", "threat_feed", "talosintelligence.com", _IP_DOM),
    _dork_spec(4024, "check_abuseipdb_public_reports", "blocklist", "abuseipdb.com/check", _IP_ONLY),
    _dork_spec(4025, "check_censys_search_public", "network_telemetry", "search.censys.io", _IP_DOM),
    _dork_spec(4026, "check_shodan_host_public", "network_telemetry", "shodan.io/host", _IP_ONLY),
    _dork_spec(4027, "check_fofa_public_mentions", "network_telemetry", "en.fofa.info", _IP_DOM),
    _dork_spec(4028, "check_zoomeye_public_mentions", "network_telemetry", "zoomeye.hk", _IP_DOM),
    _dork_spec(4029, "check_robtex_ip_domain", "network_telemetry", "robtex.com", _IP_DOM),
    _dork_spec(4030, "check_dnsdumpster_public", "network_telemetry", "dnsdumpster.com", ("domain",)),
    _dork_spec(4031, "check_securitytrails_public", "network_telemetry", "securitytrails.com", _IP_DOM),
    _dork_spec(4032, "check_threatcrowd_public", "threat_feed", "ci-www.threatcrowd.org", _IP_DOM + ("hash",)),
    _dork_spec(4033, "check_mandiant_threat_intel", "threat_feed", "cloud.google.com/blog/topics/threat-intelligence", _ALL_IOC),
    _dork_spec(4034, "check_google_tag_bulletins", "threat_feed", "blog.google/threat-analysis-group", _ALL_IOC),
    _dork_spec(4035, "check_microsoft_threat_intel", "threat_feed", "microsoft.com/en-us/security/blog", _ALL_IOC),
    _dork_spec(4036, "check_unit42_paloalto_research", "threat_feed", "unit42.paloaltonetworks.com", _ALL_IOC),
    _dork_spec(4037, "check_cisco_talos_blog", "threat_feed", "blog.talosintelligence.com", _ALL_IOC),
    _dork_spec(4038, "check_crowdstrike_adversary_blog", "threat_feed", "crowdstrike.com/en-us/blog", _ALL_IOC),
    _dork_spec(4039, "check_sentinelone_labs", "threat_feed", "sentinelone.com/labs", _ALL_IOC),
    _dork_spec(4040, "check_sophos_xops_research", "threat_feed", "news.sophos.com/en-us/category/threat-research", _ALL_IOC),
    _dork_spec(4041, "check_kaspersky_securelist", "threat_feed", "securelist.com", _ALL_IOC),
    _dork_spec(4042, "check_eset_welivesecurity", "threat_feed", "welivesecurity.com", _ALL_IOC),
    _dork_spec(4043, "check_trendmicro_research", "threat_feed", "trendmicro.com/en_us/research", _ALL_IOC),
    _dork_spec(4044, "check_proofpoint_threat_insight", "threat_feed", "proofpoint.com/us/blog/threat-insight", _ALL_IOC),
    _dork_spec(4045, "check_recordedfuture_insikt", "threat_feed", "recordedfuture.com/research", _ALL_IOC),
    _dork_spec(4046, "check_malwarebytes_threatdown", "threat_feed", "malwarebytes.com/blog/threat-intelligence", _ALL_IOC),
    _dork_spec(4047, "check_symantec_threat_hunter", "threat_feed", "symantec-enterprise-blogs.security.com", _ALL_IOC),
    _dork_spec(4048, "check_dragos_ics_threat_intel", "threat_feed", "dragos.com/blog", ("cve", "keyword", "hash", "domain")),
    _dork_spec(4049, "check_claroty_team82_research", "threat_feed", "claroty.com/team82", ("cve", "keyword", "package")),
    _dork_spec(4050, "check_bleepingcomputer_news", "threat_feed", "bleepingcomputer.com", _ALL_IOC),
    _dork_spec(4051, "check_thehackernews_articles", "threat_feed", "thehackernews.com", _ALL_IOC),
    _dork_spec(4052, "check_krebsonsecurity_archive", "threat_feed", "krebsonsecurity.com", _ALL_IOC),
    _dork_spec(4053, "check_darkreading_articles", "threat_feed", "darkreading.com", _ALL_IOC),
    _dork_spec(4054, "check_securityweek_articles", "threat_feed", "securityweek.com", _ALL_IOC),
    _dork_spec(4055, "check_therecord_recordedfuture", "threat_feed", "therecord.media", _ALL_IOC),
    _dork_spec(4056, "check_sans_isc_diary", "threat_feed", "isc.sans.edu/diary", _ALL_IOC),
    _dork_spec(4057, "check_malpedia_fraunhofer", "malware_ioc", "malpedia.caad.fkie.fraunhofer.de", ("keyword", "hash", "domain")),
    _dork_spec(4058, "check_mitre_attack_techniques", "threat_feed", "attack.mitre.org", ("keyword", "cve")),
    _dork_spec(4059, "check_sigma_rules_github", "threat_feed", "github.com/SigmaHQ/sigma", ("keyword", "cve", "hash")),
    _dork_spec(4060, "check_yara_rules_github", "malware_ioc", "github.com/Yara-Rules/rules", ("keyword", "hash")),

    # =========================================================================
    # 4061-4120: Public Paste, Code & .onion / Dark-Web Public Index Mentions (60 Modules)
    # =========================================================================
    _json_spec(4061, "check_wayback_cdx_archive", "paste_code", "https://web.archive.org/cdx/search/cdx?url={domain}/*&output=json&limit=10", _DOM_URL),
    _json_spec(4062, "check_commoncrawl_index", "paste_code", "https://index.commoncrawl.org/CC-MAIN-2024-10-index?url={domain}&output=json&limit=5", _DOM_URL, priority=2),
    _html_spec(4063, "check_ahmia_clearnet_onion_index", "darkweb_index", "https://ahmia.fi/search/?q={q}", ("domain", "keyword", "ip", "hash", "cve"), positive=("ahmia", "onion")),
    _json_spec(4064, "check_ransomware_live_victims", "darkweb_index", "https://api.ransomware.live/v2/searchvictims/{q}", ("domain", "keyword")),
    _json_spec(4065, "check_ransomware_live_groups", "darkweb_index", "https://api.ransomware.live/v2/groups", ("keyword",), filter_key="name", priority=2),
    _json_spec(4066, "check_ransomware_live_recent", "darkweb_index", "https://api.ransomware.live/v2/recentvictims", ("domain", "keyword"), filter_key="victim", priority=2),
    _dork_spec(4067, "check_pastebin_public_mentions", "paste_code", "pastebin.com", _PASTE_TARGETS),
    _dork_spec(4068, "check_rentry_co_public_pastes", "paste_code", "rentry.co", _PASTE_TARGETS),
    _dork_spec(4069, "check_justpaste_it_mentions", "paste_code", "justpaste.it", _PASTE_TARGETS),
    _dork_spec(4070, "check_controlc_public_pastes", "paste_code", "controlc.com", _PASTE_TARGETS),
    _dork_spec(4071, "check_paste_ee_public_pastes", "paste_code", "paste.ee", _PASTE_TARGETS),
    _dork_spec(4072, "check_dpaste_org_public_pastes", "paste_code", "dpaste.org", _PASTE_TARGETS),
    _dork_spec(4073, "check_ghostbin_public_pastes", "paste_code", "ghostbin.site", _PASTE_TARGETS),
    _dork_spec(4074, "check_github_gist_mentions", "paste_code", "gist.github.com", _PASTE_TARGETS + ("package",)),
    _dork_spec(4075, "check_gitlab_snippets_mentions", "paste_code", "gitlab.com/-/snippets", _PASTE_TARGETS + ("package",)),
    _dork_spec(4076, "check_bitbucket_snippets_mentions", "paste_code", "bitbucket.org/snippets", _PASTE_TARGETS + ("package",)),
    _dork_spec(4077, "check_codeberg_public_repos", "paste_code", "codeberg.org", _PASTE_TARGETS + ("package",)),
    _dork_spec(4078, "check_sourcehut_public_repos", "paste_code", "git.sr.ht", _PASTE_TARGETS + ("package",)),
    _dork_spec(4079, "check_huggingface_public_datasets", "paste_code", "huggingface.co/datasets", ("keyword", "domain", "cve")),
    _dork_spec(4080, "check_kaggle_public_datasets", "paste_code", "kaggle.com/datasets", ("keyword", "domain", "cve")),
    _dork_spec(4081, "check_dockerhub_public_images", "paste_code", "hub.docker.com", ("package", "keyword", "domain")),
    _dork_spec(4082, "check_artifacthub_helm_charts", "paste_code", "artifacthub.io", ("package", "keyword")),
    _dork_spec(4083, "check_npm_public_packages", "paste_code", "npmjs.com/package", ("package", "keyword")),
    _dork_spec(4084, "check_pypi_public_packages", "paste_code", "pypi.org/project", ("package", "keyword")),
    _dork_spec(4085, "check_grep_app_code_search", "paste_code", "grep.app", ("domain", "keyword", "package", "cve")),
    _dork_spec(4086, "check_searchcode_public_index", "paste_code", "searchcode.com", ("domain", "keyword", "package", "cve")),
    _dork_spec(4087, "check_publicwww_snippet_index", "paste_code", "publicwww.com", ("domain", "keyword")),
    _dork_spec(4088, "check_ahmia_dork_mentions", "darkweb_index", "ahmia.fi", ("domain", "keyword", "ip", "hash")),
    _dork_spec(4089, "check_ransomlook_io_index", "darkweb_index", "ransomlook.io", ("domain", "keyword")),
    _dork_spec(4090, "check_ransomwatch_telemetry", "darkweb_index", "ransomwatch.telemetry.ltd", ("domain", "keyword")),
    _dork_spec(4091, "check_darkfeed_public_index", "darkweb_index", "darkfeed.io", ("domain", "keyword")),
    _dork_spec(4092, "check_darknetlive_archive", "darkweb_index", "darknetlive.com", ("domain", "keyword")),
    _dork_spec(4093, "check_onion_live_directory", "darkweb_index", "onion.live", ("domain", "keyword")),
    _dork_spec(4094, "check_tor_taxi_directory", "darkweb_index", "tor.taxi", ("domain", "keyword")),
    _dork_spec(4095, "check_dark_fail_directory", "darkweb_index", "dark.fail", ("domain", "keyword")),
    _dork_spec(4096, "check_databreaches_net_archive", "breach_intel", "databreaches.net", ("domain", "keyword")),
    _dork_spec(4097, "check_privacyrights_breach_chronology", "breach_intel", "privacyrights.org/data-breaches", ("domain", "keyword")),
    _dork_spec(4098, "check_california_ag_breach_portal", "breach_intel", "oag.ca.gov/privacy/databreach/list", ("domain", "keyword")),
    _dork_spec(4099, "check_maine_ag_breach_notifications", "breach_intel", "apps.web.maine.gov/online/aeviewer", ("domain", "keyword")),
    _dork_spec(4100, "check_hhs_ocr_hipaa_breach_portal", "breach_intel", "ocrportal.hhs.gov/ocr/breach", ("domain", "keyword")),
    _dork_spec(4101, "check_ico_uk_enforcement_actions", "breach_intel", "ico.org.uk/action-weve-taken", ("domain", "keyword")),
    _dork_spec(4102, "check_oaic_australia_breach_notices", "breach_intel", "oaic.gov.au", ("domain", "keyword"), extra="data breach"),
    _dork_spec(4103, "check_hibp_public_breach_list", "breach_intel", "haveibeenpwned.com/PwnedWebsites", ("domain", "keyword")),
    _dork_spec(4104, "check_hudsonrock_cavalier_blog", "breach_intel", "hudsonrock.com/blog", ("domain", "keyword", "hash")),
    _dork_spec(4105, "check_dehashed_public_blog", "breach_intel", "dehashed.com", ("domain", "keyword")),
    _dork_spec(4106, "check_vxunderground_public_archive", "malware_ioc", "vx-underground.org", ("keyword", "hash", "cve")),
    _dork_spec(4107, "check_bazaar_abuse_ch_web", "malware_ioc", "bazaar.abuse.ch", ("hash", "keyword")),
    _dork_spec(4108, "check_urlhaus_abuse_ch_web", "malware_ioc", "urlhaus.abuse.ch", ("domain", "ip", "url", "hash")),
    _dork_spec(4109, "check_threatfox_abuse_ch_web", "threat_feed", "threatfox.abuse.ch", _ALL_IOC),
    _dork_spec(4110, "check_feodotracker_abuse_ch_web", "threat_feed", "feodotracker.abuse.ch", ("ip", "keyword")),
    _dork_spec(4111, "check_ransomware_live_web_dork", "darkweb_index", "ransomware.live", ("domain", "keyword")),
    _dork_spec(4112, "check_torproject_metrics_onion", "darkweb_index", "metrics.torproject.org", ("ip", "keyword")),
    _dork_spec(4113, "check_ooni_explorer_censorship", "network_telemetry", "explorer.ooni.org", ("domain", "ip", "asn")),
    _dork_spec(4114, "check_ripe_atlas_public_probes", "network_telemetry", "atlas.ripe.net", ("ip", "asn")),
    _dork_spec(4115, "check_cloudflare_radar_domain", "network_telemetry", "radar.cloudflare.com", ("domain", "ip", "asn")),
    _dork_spec(4116, "check_talos_spam_reputation", "threat_feed", "talosintelligence.com/reputation_center", ("ip", "domain")),
    _dork_spec(4117, "check_mxtoolbox_blacklist_dork", "blocklist", "mxtoolbox.com", ("ip", "domain")),
    _dork_spec(4118, "check_spamhaus_lookup_dork", "blocklist", "check.spamhaus.org", ("ip", "domain")),
    _dork_spec(4119, "check_cve_org_mitre_web", "vulnerability", "cve.org/CVERecord", _CVE_ONLY),
    _dork_spec(4120, "check_nist_nvd_web_detail", "vulnerability", "nvd.nist.gov/vuln/detail", _CVE_ONLY),
)


def _make_check_function(spec: dict[str, Any]) -> Callable[[str], dict[str, Any]]:
    name = spec["name"]
    category = spec["category"]
    kind = spec["kind"]
    mod_id = spec["id"]

    if kind == "json":
        url_tpl = spec["url"]
        results_path = spec.get("results_path", ())
        method = spec.get("method", "GET")
        post_form_key = spec.get("post_form_key")
        post_json_key = spec.get("post_json_key")
        filter_key = spec.get("filter_key")

        def _check(target_value: str) -> dict[str, Any]:
            return _probe_json_api(
                name,
                category,
                target_value,
                url_tpl,
                results_path=results_path,
                method=method,
                post_form_key=post_form_key,
                post_json_key=post_json_key,
                filter_key=filter_key,
            )

    elif kind == "osv_post":
        ecosystem = spec.get("ecosystem", "")

        def _check(target_value: str) -> dict[str, Any]:
            return _probe_osv_post(name, category, target_value, ecosystem=ecosystem)

    elif kind == "hibp_range":

        def _check(target_value: str) -> dict[str, Any]:
            return _probe_hibp_range(name, category, target_value)

    elif kind == "feed":
        feed_url = spec["url"]
        cidr_mode = bool(spec.get("cidr_mode", False))

        def _check(target_value: str) -> dict[str, Any]:
            return _probe_text_feed(name, category, target_value, feed_url, cidr_mode=cidr_mode)

    elif kind == "html":
        url_tpl = spec["url"]
        positive = spec.get("positive", ())
        not_found = spec.get("not_found", ())

        def _check(target_value: str) -> dict[str, Any]:
            return _probe_html_endpoint(
                name,
                category,
                target_value,
                url_tpl,
                not_found_markers=not_found,
                positive_markers=positive,
            )

    else:
        domain = spec["domain"]
        extra = spec.get("extra", "")

        def _check(target_value: str) -> dict[str, Any]:
            return _probe_dork(name, category, target_value, domain, extra_terms=extra)

    _check.__name__ = name
    _check.__qualname__ = name
    _check.__doc__ = f"Module {mod_id} ({category}): query {name} for target_value."
    return _check


BATCH_3821_4120_MODULES: dict[str, Callable[[str], dict[str, Any]]] = {}
_SPEC_BY_NAME: dict[str, dict[str, Any]] = {}

for _spec in MODULE_SPECS:
    _fn = _make_check_function(_spec)
    _mod_name = _spec["name"]
    BATCH_3821_4120_MODULES[_mod_name] = _fn
    _SPEC_BY_NAME[_mod_name] = _spec
    globals()[_mod_name] = _fn

BATCH_FUNCTIONS: dict[str, Callable[[str], dict[str, Any]]] = BATCH_3821_4120_MODULES


def run_batch_3821_4120(
    target_type: str,
    target_value: str,
    limit: int = 12,
) -> list[dict[str, Any]]:
    """Run eligible checks within the original batch limit, excluding search and link probes."""
    norm_type = (target_type or "").strip().lower()
    val = _clean_query(target_value)
    if not val or norm_type not in _SUPPORTED_TYPES:
        return []

    matching_specs = [
        s for s in MODULE_SPECS if norm_type in s.get("target_types", ())
    ]
    matching_specs.sort(key=lambda s: (s.get("priority", 9), s["id"]))

    if limit and limit > 0:
        matching_specs = matching_specs[:limit]

    results: list[dict[str, Any]] = []
    from core.finding_quality import eligible_spec

    matching_specs = [spec for spec in matching_specs if eligible_spec(spec)]
    if not matching_specs:
        return []
    with ThreadPoolExecutor(max_workers=6) as executor:
        futures = {
            executor.submit(BATCH_3821_4120_MODULES[s["name"]], val): s["name"]
            for s in matching_specs
        }
        for fut in as_completed(futures):
            mod_name = futures[fut]
            spec = _SPEC_BY_NAME[mod_name]
            try:
                res = fut.result()
                if isinstance(res, dict):
                    results.append(res)
            except Exception as exc:  # pragma: no cover
                results.append(
                    make_result(
                        mod_name,
                        spec["category"],
                        val,
                        found=False,
                        error=f"Unhandled error: {exc}",
                    )
                )
    return results
