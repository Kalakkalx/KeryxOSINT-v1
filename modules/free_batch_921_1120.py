"""Modules 921-1120: Europe & UK Public Records, Corporate Registries, Gazettes, Land/Court & Genealogy.

Zero-API-key, 100% free OSINT modules using a declarative specification table and
shared HTTP/JSON/HTML/dork probe helpers.
"""

from __future__ import annotations

import html
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable
from urllib.parse import quote, quote_plus, unquote, urlparse

try:
    from modules.free_batch_01 import make_result, safe_get, safe_json, safe_post
except ImportError:
    from free_batch_01 import make_result, safe_get, safe_json, safe_post

try:
    from modules.free_batch_321_370 import _dork_ddg_bing
except ImportError:
    try:
        from free_batch_321_370 import _dork_ddg_bing
    except ImportError:
        def _dork_ddg_bing(query: str, limit: int = 10) -> tuple[list[dict[str, str]], list[str]]:
            """Fallback search dork helper using DuckDuckGo HTML."""
            hits: list[dict[str, str]] = []
            errs: list[str] = []
            resp, err, _ = safe_post(
                "https://html.duckduckgo.com/html/",
                form_data={"q": query},
                headers={"Referer": "https://html.duckduckgo.com/"},
                timeout=8,
            )
            if err or resp is None:
                return [], [err or "DuckDuckGo request failed"]
            if resp.status_code in (403, 429):
                return [], [f"DuckDuckGo HTTP {resp.status_code}"]
            if resp.status_code != 200:
                return [], [f"DuckDuckGo HTTP {resp.status_code}"]
            for m in re.finditer(
                r'<a[^>]+class="result__a"[^>]+href="([^"]+)"[^>]*>(.*?)</a>',
                resp.text,
                re.I | re.S,
            ):
                u = html.unescape(m.group(1)).strip()
                if "uddg=" in u:
                    um = re.search(r"uddg=([^&]+)", u)
                    if um:
                        u = unquote(um.group(1))
                if not u.startswith(("http://", "https://")):
                    continue
                host = (urlparse(u).netloc or "").lower()
                if not host or "duckduckgo.com" in host:
                    continue
                title = re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", m.group(2)))).strip()[:160]
                hits.append({"title": title or host, "url": u, "snippet": "", "engine": "ddg"})
                if len(hits) >= limit:
                    break
            return hits, errs


SUPPORTED_TARGET_TYPES = ("surname", "person", "company", "keyword", "username")
_DEFAULT_TYPES = ("surname", "person", "company", "keyword")
_COMPANY_TYPES = ("company", "keyword")
_PERSON_TYPES = ("surname", "person", "keyword", "username")


def _extract_nested(payload: Any, path: str | None) -> Any:
    """Extract a nested value from a JSON dict using a dotted path."""
    if not path:
        return payload
    cur = payload
    for part in path.split("."):
        if isinstance(cur, dict):
            cur = cur.get(part)
        elif isinstance(cur, list) and part.isdigit():
            idx = int(part)
            cur = cur[idx] if 0 <= idx < len(cur) else None
        else:
            return None
    return cur


def _format_template(obj: Any, raw_q: str) -> Any:
    """Recursively substitute {q} and {q_url} inside strings, dicts, and lists."""
    q_url = quote_plus(raw_q)
    q_path = quote(raw_q, safe="")
    if isinstance(obj, str):
        return obj.replace("{q_url}", q_url).replace("{q_path}", q_path).replace("{q}", raw_q)
    if isinstance(obj, dict):
        return {k: _format_template(v, raw_q) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_format_template(v, raw_q) for v in obj]
    return obj


def _summarize_item(item: Any) -> Any:
    """Return a compact, JSON-safe summary of an API record."""
    if isinstance(item, dict):
        out: dict[str, Any] = {}
        for k, v in list(item.items())[:12]:
            if isinstance(v, (str, int, float, bool)) or v is None:
                out[k] = v[:200] if isinstance(v, str) else v
            elif isinstance(v, dict):
                out[k] = {sk: sv for sk, sv in list(v.items())[:5] if isinstance(sv, (str, int, float, bool))}
            elif isinstance(v, list):
                out[k] = v[:3]
        return out
    return item


def _probe_json_api(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    """Query a public JSON API endpoint and return a normalized KeryxOSINT result."""
    module_name = spec["name"]
    category = spec["category"]
    q = (target_value or "").strip()
    if not q:
        return make_result(module_name, category, target_value, found=False, error="Empty target value")

    digit_only = spec.get("digits_only", False)
    if digit_only and not re.fullmatch(r"\d{4,15}", q):
        return make_result(
            module_name,
            category,
            q,
            found=False,
            url=spec.get("home_url"),
            data={"note": "Requires numeric registry identifier"},
        )

    url = _format_template(spec["url"], q)
    method = spec.get("method", "GET").upper()
    params = _format_template(spec.get("params"), q) if spec.get("params") else None
    json_body = _format_template(spec.get("json_body"), q) if spec.get("json_body") else None
    headers = {"Accept": "application/json"}
    if spec.get("headers"):
        headers.update(spec["headers"])

    if method == "POST":
        resp, err, _ = safe_post(url, params=params, json_body=json_body, headers=headers, timeout=10)
    else:
        resp, err, _ = safe_get(url, params=params, headers=headers, timeout=10)

    display_url = spec.get("display_url")
    display_url = _format_template(display_url, q) if display_url else url

    if err or resp is None:
        return make_result(module_name, category, q, found=False, url=display_url, error=err or "Request failed")
    if resp.status_code == 404:
        return make_result(module_name, category, q, found=False, url=display_url)
    if resp.status_code in (401, 403, 429):
        return make_result(
            module_name,
            category,
            q,
            found=False,
            url=display_url,
            error=f"HTTP {resp.status_code} (rate-limited or access restricted)",
        )
    if resp.status_code >= 400:
        return make_result(
            module_name,
            category,
            q,
            found=False,
            url=display_url,
            error=f"HTTP {resp.status_code}",
        )

    payload, j_err = safe_json(resp)
    if j_err or payload is None:
        return make_result(module_name, category, q, found=False, url=display_url, error=j_err or "Invalid JSON")

    result_key = spec.get("result_key")
    items = _extract_nested(payload, result_key) if result_key else payload

    if isinstance(items, dict):
        if items.get("error") or items.get("errors"):
            return make_result(
                module_name,
                category,
                q,
                found=False,
                url=display_url,
                error=str(items.get("error") or items.get("errors"))[:160],
            )
        non_empty = bool(items)
        return make_result(
            module_name,
            category,
            q,
            found=non_empty,
            url=display_url,
            data={"record": _summarize_item(items)} if non_empty else {},
        )

    if isinstance(items, list) and len(items) > 0:
        summarized = [_summarize_item(x) for x in items[:10]]
        total = None
        for tk in ("total", "total_results", "pocetCelkem", "totalCount", "count", "Total"):
            if isinstance(payload, dict) and isinstance(payload.get(tk), int):
                total = payload[tk]
                break
        data: dict[str, Any] = {"count": total if total is not None else len(items), "results": summarized}
        return make_result(module_name, category, q, found=True, url=display_url, data=data)

    return make_result(module_name, category, q, found=False, url=display_url)


def _probe_html_endpoint(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    """Query a public HTML/XML/Atom endpoint and check for real entity matches."""
    module_name = spec["name"]
    category = spec["category"]
    q = (target_value or "").strip()
    if not q:
        return make_result(module_name, category, target_value, found=False, error="Empty target value")

    url = _format_template(spec["url"], q)
    resp, err, _ = safe_get(url, headers={"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"}, timeout=10)
    if err or resp is None:
        return make_result(module_name, category, q, found=False, url=url, error=err or "Request failed")
    if resp.status_code == 404:
        return make_result(module_name, category, q, found=False, url=url)
    if resp.status_code in (401, 403, 429):
        return make_result(module_name, category, q, found=False, url=url, error=f"HTTP {resp.status_code}")
    if resp.status_code >= 400:
        return make_result(module_name, category, q, found=False, url=url, error=f"HTTP {resp.status_code}")

    body = resp.text or ""
    low = body.lower()
    if any(m in low for m in ("captcha", "verify you are human", "cf-turnstile", "access denied")):
        return make_result(module_name, category, q, found=False, url=url, error="Anti-bot or access gate")
    if any(m in low for m in ("no results found", "0 results", "aucun résultat", "keine treffer", "nessun risultato")):
        return make_result(module_name, category, q, found=False, url=url)

    pattern = spec.get("match_regex")
    matches: list[str] = []
    if pattern:
        matches = [re.sub(r"<[^>]+>", " ", m).strip()[:160] for m in re.findall(pattern, body, re.I | re.S)[:10]]
    token = q.split()[0].lower()
    if matches and (token in low or len(token) < 3):
        return make_result(
            module_name,
            category,
            q,
            found=True,
            url=url,
            data={"count": len(matches), "matches": matches},
        )
    return make_result(module_name, category, q, found=False, url=url)


def _probe_dork(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    """Run a scoped site/keyword dork via DuckDuckGo & Bing without CAPTCHA bypass."""
    module_name = spec["name"]
    category = spec["category"]
    q = (target_value or "").strip()
    if not q:
        return make_result(module_name, category, target_value, found=False, error="Empty target value")

    safe_q = q.replace('"', "").strip()
    query = spec["dork"].replace("{q}", safe_q)
    hits, errs = _dork_ddg_bing(query, limit=8)
    if hits:
        return make_result(
            module_name,
            category,
            q,
            found=True,
            url=hits[0]["url"],
            data={
                "region": spec["region"],
                "source": spec["label"],
                "query": query,
                "count": len(hits),
                "results": hits,
            },
        )
    return make_result(
        module_name,
        category,
        q,
        found=False,
        url=spec.get("home_url"),
        error="; ".join(errs) if errs else None,
    )


def _run_spec(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    """Dispatch a module specification to the appropriate probe helper."""
    try:
        kind = spec["kind"]
        if kind == "json_api":
            return _probe_json_api(spec, target_value)
        if kind == "html":
            return _probe_html_endpoint(spec, target_value)
        return _probe_dork(spec, target_value)
    except Exception as exc:
        return make_result(
            spec["name"],
            spec["category"],
            target_value,
            found=False,
            url=spec.get("home_url"),
            error=f"Unexpected error: {exc}",
        )


def _dork_spec(
    mod_id: int,
    name: str,
    region: str,
    category: str,
    label: str,
    dork: str,
    home_url: str,
    target_types: tuple[str, ...] = _DEFAULT_TYPES,
) -> dict[str, Any]:
    """Create a declarative dork module specification."""
    return {
        "id": mod_id,
        "name": name,
        "region": region,
        "category": category,
        "label": label,
        "kind": "dork",
        "priority": 3,
        "dork": dork,
        "home_url": home_url,
        "target_types": target_types,
    }


def _api_spec(
    mod_id: int,
    name: str,
    region: str,
    category: str,
    label: str,
    url: str,
    *,
    method: str = "GET",
    params: dict[str, Any] | None = None,
    json_body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    result_key: str | None = None,
    display_url: str | None = None,
    home_url: str | None = None,
    digits_only: bool = False,
    target_types: tuple[str, ...] = _DEFAULT_TYPES,
) -> dict[str, Any]:
    """Create a declarative JSON API module specification."""
    return {
        "id": mod_id,
        "name": name,
        "region": region,
        "category": category,
        "label": label,
        "kind": "json_api",
        "priority": 1,
        "url": url,
        "method": method,
        "params": params,
        "json_body": json_body,
        "headers": headers,
        "result_key": result_key,
        "display_url": display_url,
        "home_url": home_url or url,
        "digits_only": digits_only,
        "target_types": target_types,
    }


def _html_spec(
    mod_id: int,
    name: str,
    region: str,
    category: str,
    label: str,
    url: str,
    match_regex: str,
    home_url: str | None = None,
    target_types: tuple[str, ...] = _DEFAULT_TYPES,
) -> dict[str, Any]:
    """Create a declarative HTML/XML endpoint module specification."""
    return {
        "id": mod_id,
        "name": name,
        "region": region,
        "category": category,
        "label": label,
        "kind": "html",
        "priority": 2,
        "url": url,
        "match_regex": match_regex,
        "home_url": home_url or url,
        "target_types": target_types,
    }


# ---------------------------------------------------------------------------
# 200 Declarative Module Specifications (Modules 921 - 1120)
# ---------------------------------------------------------------------------

MODULE_SPECS: tuple[dict[str, Any], ...] = (
    # ==================== UK & IRELAND (921 - 956) ====================
    _html_spec(
        921, "uk_companies_house_web", "UK & Ireland", "uk_corporate",
        "UK Companies House Search",
        "https://find-and-update.company-information.service.gov.uk/search?q={q_url}",
        r'<a[^>]+href="/company/[^"]+"[^>]*>(.*?)</a>',
        "https://find-and-update.company-information.service.gov.uk/",
    ),
    _dork_spec(
        922, "uk_companies_house_officers", "UK & Ireland", "uk_corporate",
        "UK Companies House Officers",
        'site:find-and-update.company-information.service.gov.uk/officers "{q}"',
        "https://find-and-update.company-information.service.gov.uk/",
        _PERSON_TYPES,
    ),
    _dork_spec(
        923, "uk_charity_commission", "UK & Ireland", "uk_charity",
        "Charity Commission England & Wales",
        'site:register-of-charities.charitycommission.gov.uk "{q}"',
        "https://register-of-charities.charitycommission.gov.uk/",
    ),
    _dork_spec(
        924, "uk_the_gazette_notices", "UK & Ireland", "uk_gazette",
        "The Gazette Official Public Record",
        'site:thegazette.co.uk/notice "{q}"',
        "https://www.thegazette.co.uk/",
    ),
    _dork_spec(
        925, "uk_the_gazette_insolvency", "UK & Ireland", "uk_gazette",
        "The Gazette Insolvency Notices",
        'site:thegazette.co.uk/insolvency "{q}"',
        "https://www.thegazette.co.uk/insolvency",
    ),
    _dork_spec(
        926, "uk_the_gazette_wills_probate", "UK & Ireland", "uk_genealogy",
        "The Gazette Deceased Estates & Probate",
        'site:thegazette.co.uk "{q}" ("deceased" OR "probate" OR "trustee act")',
        "https://www.thegazette.co.uk/wills-and-probate",
        _PERSON_TYPES,
    ),
    _dork_spec(
        927, "uk_land_registry_records", "UK & Ireland", "uk_land",
        "HM Land Registry",
        'site:gov.uk ("HM Land Registry" OR site:landregistry.data.gov.uk) "{q}"',
        "https://www.gov.uk/government/organisations/land-registry",
    ),
    _dork_spec(
        928, "uk_bailii_caselaw", "UK & Ireland", "uk_court",
        "BAILII UK & Irish Case Law",
        'site:bailii.org "{q}"',
        "https://www.bailii.org/",
    ),
    _api_spec(
        929, "uk_national_archives_api", "UK & Ireland", "uk_archives",
        "The National Archives UK Discovery API",
        "https://discovery.nationalarchives.gov.uk/API/search/v1/records",
        params={"sps.searchQuery": "{q}", "sps.resultsPageSize": 10},
        result_key="records",
        display_url="https://discovery.nationalarchives.gov.uk/results/r?_q={q_url}",
        home_url="https://discovery.nationalarchives.gov.uk/",
    ),
    _dork_spec(
        930, "uk_freebmd_genealogy", "UK & Ireland", "uk_genealogy",
        "FreeBMD UK Civil Registration",
        'site:freebmd.org.uk "{q}"',
        "https://www.freebmd.org.uk/",
        _PERSON_TYPES,
    ),
    _dork_spec(
        931, "uk_freereg_parish", "UK & Ireland", "uk_genealogy",
        "FreeREG UK Parish Registers",
        'site:freereg.org.uk "{q}"',
        "https://www.freereg.org.uk/",
        _PERSON_TYPES,
    ),
    _dork_spec(
        932, "uk_freecen_census", "UK & Ireland", "uk_genealogy",
        "FreeCEN UK Census Records",
        'site:freecen.org.uk "{q}"',
        "https://www.freecen.org.uk/",
        _PERSON_TYPES,
    ),
    _dork_spec(
        933, "uk_192_people_dork", "UK & Ireland", "uk_directory",
        "192.com UK People & Electoral Roll",
        'site:192.com "{q}"',
        "https://www.192.com/",
        _PERSON_TYPES,
    ),
    _dork_spec(
        934, "uk_electoral_roll_dork", "UK & Ireland", "uk_directory",
        "UK Electoral Roll & Voter Records",
        '("electoral roll" OR "electoral register") site:uk "{q}"',
        "https://www.gov.uk/electoral-register",
        _PERSON_TYPES,
    ),
    _dork_spec(
        935, "uk_probate_search", "UK & Ireland", "uk_genealogy",
        "UK Probate Search Service",
        'site:probatesearch.service.gov.uk "{q}"',
        "https://probatesearch.service.gov.uk/",
        _PERSON_TYPES,
    ),
    _dork_spec(
        936, "uk_fca_register", "UK & Ireland", "uk_regulatory",
        "UK FCA Financial Services Register",
        'site:register.fca.org.uk "{q}"',
        "https://register.fca.org.uk/",
    ),
    _dork_spec(
        937, "uk_ipo_trademarks", "UK & Ireland", "uk_ip",
        "UK Intellectual Property Office",
        'site:trademarks.ipo.gov.uk "{q}"',
        "https://trademarks.ipo.gov.uk/",
    ),
    _html_spec(
        938, "uk_legislation_gov", "UK & Ireland", "uk_court",
        "legislation.gov.uk",
        "https://www.legislation.gov.uk/all/data.feed?title={q_url}",
        r"<title>(.*?)</title>",
        "https://www.legislation.gov.uk/",
    ),
    _dork_spec(
        939, "uk_london_gazette", "UK & Ireland", "uk_gazette",
        "The London Gazette",
        'site:thegazette.co.uk/London "{q}"',
        "https://www.thegazette.co.uk/London",
    ),
    _dork_spec(
        940, "uk_edinburgh_gazette", "UK & Ireland", "uk_gazette",
        "The Edinburgh Gazette",
        'site:thegazette.co.uk/Edinburgh "{q}"',
        "https://www.thegazette.co.uk/Edinburgh",
    ),
    _dork_spec(
        941, "uk_belfast_gazette", "UK & Ireland", "uk_gazette",
        "The Belfast Gazette",
        'site:thegazette.co.uk/Belfast "{q}"',
        "https://www.thegazette.co.uk/Belfast",
    ),
    _dork_spec(
        942, "uk_oscr_scottish_charities", "UK & Ireland", "uk_charity",
        "OSCR Scottish Charity Regulator",
        'site:oscr.org.uk "{q}"',
        "https://www.oscr.org.uk/",
    ),
    _dork_spec(
        943, "uk_ccni_ni_charities", "UK & Ireland", "uk_charity",
        "Charity Commission Northern Ireland",
        'site:charitycommissionni.org.uk "{q}"',
        "https://www.charitycommissionni.org.uk/",
    ),
    _dork_spec(
        944, "uk_endole_companies", "UK & Ireland", "uk_corporate",
        "Endole UK Company Insights",
        'site:suite.endole.co.uk "{q}"',
        "https://suite.endole.co.uk/",
    ),
    _dork_spec(
        945, "uk_pomanda_companies", "UK & Ireland", "uk_corporate",
        "Pomanda UK Business Registry",
        'site:pomanda.com "{q}"',
        "https://www.pomanda.com/",
    ),
    _dork_spec(
        946, "uk_companycheck", "UK & Ireland", "uk_corporate",
        "CompanyCheck UK",
        'site:companycheck.co.uk "{q}"',
        "https://companycheck.co.uk/",
    ),
    _api_spec(
        947, "uk_parliament_hansard_api", "UK & Ireland", "uk_public_records",
        "UK Parliament Hansard API",
        "https://hansard-api.parliament.uk/search.json",
        params={"searchTerm": "{q}", "take": 10},
        result_key="Results",
        display_url="https://hansard.parliament.uk/search?searchTerm={q_url}",
        home_url="https://hansard.parliament.uk/",
    ),
    _api_spec(
        948, "uk_contracts_finder_api", "UK & Ireland", "uk_procurement",
        "UK Contracts Finder OCDS API",
        "https://www.contractsfinder.service.gov.uk/Published/Notices/OCDS/Search",
        params={"text": "{q}", "size": 10},
        result_key="releases",
        display_url="https://www.contractsfinder.service.gov.uk/Search/Results?Keywords={q_url}",
        home_url="https://www.contractsfinder.service.gov.uk/",
        target_types=_COMPANY_TYPES,
    ),
    _dork_spec(
        949, "ie_cro_companies", "UK & Ireland", "ie_corporate",
        "Ireland Companies Registration Office (CRO)",
        '(site:core.cro.ie OR site:cro.ie) "{q}"',
        "https://www.cro.ie/",
    ),
    _dork_spec(
        950, "ie_solocheck_companies", "UK & Ireland", "ie_corporate",
        "SoloCheck Ireland",
        'site:solocheck.ie "{q}"',
        "https://www.solocheck.ie/",
    ),
    _dork_spec(
        951, "ie_vision_net_companies", "UK & Ireland", "ie_corporate",
        "Vision-Net Ireland",
        'site:vision-net.ie "{q}"',
        "https://www.vision-net.ie/",
    ),
    _dork_spec(
        952, "ie_irish_genealogy", "UK & Ireland", "ie_genealogy",
        "IrishGenealogy.ie Civil & Church Records",
        'site:irishgenealogy.ie "{q}"',
        "https://www.irishgenealogy.ie/",
        _PERSON_TYPES,
    ),
    _dork_spec(
        953, "ie_national_archives_census", "UK & Ireland", "ie_genealogy",
        "National Archives of Ireland Census",
        'site:census.nationalarchives.ie "{q}"',
        "https://www.census.nationalarchives.ie/",
        _PERSON_TYPES,
    ),
    _dork_spec(
        954, "ie_courts_judgments", "UK & Ireland", "ie_court",
        "Courts Service of Ireland",
        'site:courts.ie "{q}"',
        "https://www.courts.ie/",
    ),
    _dork_spec(
        955, "ie_iris_oifigiuil_gazette", "UK & Ireland", "ie_gazette",
        "Iris Oifigiuil (Irish Official Gazette)",
        'site:irisoifigiuil.ie "{q}"',
        "https://www.irisoifigiuil.ie/",
    ),
    _dork_spec(
        956, "ie_charities_regulator", "UK & Ireland", "ie_charity",
        "Charities Regulator Ireland",
        'site:charitiesregulator.ie "{q}"',
        "https://www.charitiesregulator.ie/",
    ),

    # ==================== FRANCE (957 - 984) ====================
    _api_spec(
        957, "fr_annuaire_entreprises_api", "France", "fr_corporate",
        "Annuaire des Entreprises (API Gouv)",
        "https://recherche-entreprises.api.gouv.fr/search",
        params={"q": "{q}", "per_page": 10},
        result_key="results",
        display_url="https://annuaire-entreprises.data.gouv.fr/rechercher?terme={q_url}",
        home_url="https://annuaire-entreprises.data.gouv.fr/",
    ),
    _api_spec(
        958, "fr_bodacc_annonces_api", "France", "fr_gazette",
        "BODACC Annonces Commerciales API",
        "https://bodacc-datadila.opendatasoft.com/api/explore/v2.1/catalog/datasets/annonces-commerciales/records",
        params={"where": 'search(commercant, "{q}")', "limit": 10},
        result_key="results",
        display_url="https://www.bodacc.fr/pages/annonces-commerciales-recherche/?q={q_url}",
        home_url="https://www.bodacc.fr/",
    ),
    _dork_spec(
        959, "fr_pappers_entreprises", "France", "fr_corporate",
        "Pappers France Companies",
        'site:pappers.fr/entreprise "{q}"',
        "https://www.pappers.fr/",
        _COMPANY_TYPES,
    ),
    _dork_spec(
        960, "fr_pappers_dirigeants", "France", "fr_corporate",
        "Pappers France Directors",
        'site:pappers.fr/dirigeant "{q}"',
        "https://www.pappers.fr/",
        _PERSON_TYPES,
    ),
    _dork_spec(
        961, "fr_infogreffe_registre", "France", "fr_corporate",
        "Infogreffe Registre du Commerce",
        'site:infogreffe.fr "{q}"',
        "https://www.infogreffe.fr/",
    ),
    _dork_spec(
        962, "fr_societe_com", "France", "fr_corporate",
        "Societe.com",
        'site:societe.com "{q}"',
        "https://www.societe.com/",
    ),
    _dork_spec(
        963, "fr_verif_com", "France", "fr_corporate",
        "Verif.com",
        'site:verif.com "{q}"',
        "https://www.verif.com/",
    ),
    _dork_spec(
        964, "fr_manageo", "France", "fr_corporate",
        "Manageo.fr",
        'site:manageo.fr "{q}"',
        "https://www.manageo.fr/",
    ),
    _dork_spec(
        965, "fr_geneanet_genealogy", "France", "fr_genealogy",
        "Geneanet Genealogy",
        'site:geneanet.org "{q}"',
        "https://www.geneanet.org/",
        _PERSON_TYPES,
    ),
    _dork_spec(
        966, "fr_filae_genealogy", "France", "fr_genealogy",
        "Filae French Civil & Parish Archives",
        'site:filae.com "{q}"',
        "https://www.filae.com/",
        _PERSON_TYPES,
    ),
    _api_spec(
        967, "fr_matchid_deces_api", "France", "fr_genealogy",
        "MatchID INSEE Fichier des Deces API",
        "https://deces.matchid.io/deces/api/v1/search",
        params={"q": "{q}", "size": 10},
        result_key="response.persons",
        display_url="https://deces.matchid.io/search?q={q_url}",
        home_url="https://deces.matchid.io/",
        target_types=_PERSON_TYPES,
    ),
    _dork_spec(
        968, "fr_legifrance", "France", "fr_court",
        "Legifrance Legislation & Jurisprudence",
        'site:legifrance.gouv.fr "{q}"',
        "https://www.legifrance.gouv.fr/",
    ),
    _dork_spec(
        969, "fr_journal_officiel", "France", "fr_gazette",
        "Journal Officiel de la Republique Francaise",
        'site:journal-officiel.gouv.fr "{q}"',
        "https://www.journal-officiel.gouv.fr/",
    ),
    _dork_spec(
        970, "fr_jorfsearch", "France", "fr_gazette",
        "JORFSearch Nominations & Decrees",
        'site:jorfsearch.steinertriples.ch "{q}"',
        "https://jorfsearch.steinertriples.ch/",
        _PERSON_TYPES,
    ),
    _api_spec(
        971, "fr_data_gouv_api", "France", "fr_public_records",
        "data.gouv.fr Open Data API",
        "https://www.data.gouv.fr/api/1/datasets/",
        params={"q": "{q}", "page_size": 10},
        result_key="data",
        display_url="https://www.data.gouv.fr/fr/datasets/?q={q_url}",
        home_url="https://www.data.gouv.fr/",
    ),
    _dork_spec(
        972, "fr_inpi_marques", "France", "fr_ip",
        "INPI France Trademarks & Patents",
        'site:data.inpi.fr "{q}"',
        "https://data.inpi.fr/",
    ),
    _api_spec(
        973, "fr_boamp_marches_api", "France", "fr_procurement",
        "BOAMP Public Procurement API",
        "https://boamp-datadila.opendatasoft.com/api/explore/v2.1/catalog/datasets/boamp/records",
        params={"where": 'search(objet, "{q}")', "limit": 10},
        result_key="results",
        display_url="https://www.boamp.fr/pages/recherche/?q={q_url}",
        home_url="https://www.boamp.fr/",
        target_types=_COMPANY_TYPES,
    ),
    _dork_spec(
        974, "fr_amf_sanctions", "France", "fr_regulatory",
        "AMF Autorite des Marches Financiers",
        'site:amf-france.org "{q}"',
        "https://www.amf-france.org/",
    ),
    _dork_spec(
        975, "fr_orias_intermediaires", "France", "fr_regulatory",
        "ORIAS Financial Intermediaries",
        'site:orias.fr "{q}"',
        "https://www.orias.fr/",
    ),
    _dork_spec(
        976, "fr_rna_associations", "France", "fr_charity",
        "France Associations (Net1901 / JOAFE)",
        '(site:net1901.org OR site:journal-officiel.gouv.fr/pages/associations) "{q}"',
        "https://www.journal-officiel.gouv.fr/pages/associations/",
    ),
    _dork_spec(
        977, "fr_pagesjaunes", "France", "fr_directory",
        "PagesJaunes France",
        'site:pagesjaunes.fr "{q}"',
        "https://www.pagesjaunes.fr/",
    ),
    _dork_spec(
        978, "fr_copainsdavant", "France", "fr_directory",
        "Copains d'avant France",
        'site:copainsdavant.linternaute.com "{q}"',
        "https://copainsdavant.linternaute.com/",
        _PERSON_TYPES,
    ),
    _dork_spec(
        979, "fr_doctrine_caselaw", "France", "fr_court",
        "Doctrine.fr French Case Law",
        'site:doctrine.fr "{q}"',
        "https://www.doctrine.fr/",
    ),
    _dork_spec(
        980, "fr_cour_de_cassation", "France", "fr_court",
        "Cour de Cassation Judilibre",
        'site:courdecassation.fr "{q}"',
        "https://www.courdecassation.fr/",
    ),
    _dork_spec(
        981, "fr_hatvp_declarations", "France", "fr_public_records",
        "HATVP Public Integrity Declarations",
        'site:hatvp.fr "{q}"',
        "https://www.hatvp.fr/",
        _PERSON_TYPES,
    ),
    _dork_spec(
        982, "fr_archives_nationales", "France", "fr_archives",
        "Archives Nationales France (SIV)",
        'site:siv.archives-nationales.culture.gouv.fr "{q}"',
        "https://www.siv.archives-nationales.culture.gouv.fr/",
    ),
    _dork_spec(
        983, "fr_memoire_des_hommes", "France", "fr_genealogy",
        "Memoire des Hommes Military Archives",
        'site:memoiredeshommes.sga.defense.gouv.fr "{q}"',
        "https://www.memoiredeshommes.sga.defense.gouv.fr/",
        _PERSON_TYPES,
    ),
    _dork_spec(
        984, "fr_cadastre_dvf", "France", "fr_land",
        "France DVF Property Transactions & Cadastre",
        '(site:app.dvf.etalab.gouv.fr OR site:cadastre.gouv.fr) "{q}"',
        "https://app.dvf.etalab.gouv.fr/",
    ),

    # ==================== GERMANY, AUSTRIA & SWITZERLAND (985 - 1016) ====================
    _dork_spec(
        985, "de_handelsregister", "DACH", "de_corporate",
        "Handelsregister Germany",
        'site:handelsregister.de "{q}"',
        "https://www.handelsregister.de/",
    ),
    _dork_spec(
        986, "de_unternehmensregister", "DACH", "de_corporate",
        "Unternehmensregister Germany",
        'site:unternehmensregister.de "{q}"',
        "https://www.unternehmensregister.de/",
    ),
    _dork_spec(
        987, "de_bundesanzeiger", "DACH", "de_gazette",
        "Bundesanzeiger (Federal Gazette)",
        'site:bundesanzeiger.de "{q}"',
        "https://www.bundesanzeiger.de/",
    ),
    _dork_spec(
        988, "de_northdata", "DACH", "de_corporate",
        "NorthData European Company Intelligence",
        '(site:northdata.de OR site:northdata.com) "{q}"',
        "https://www.northdata.com/",
    ),
    _dork_spec(
        989, "de_offeneregister", "DACH", "de_corporate",
        "OffeneRegister.de",
        'site:offeneregister.de "{q}"',
        "https://offeneregister.de/",
    ),
    _dork_spec(
        990, "de_insolvenzbekanntmachungen", "DACH", "de_gazette",
        "Insolvenzbekanntmachungen Germany",
        'site:insolvenzbekanntmachungen.de "{q}"',
        "https://www.insolvenzbekanntmachungen.de/",
    ),
    _dork_spec(
        991, "de_openjur_caselaw", "DACH", "de_court",
        "openJur German Case Law",
        'site:openjur.de "{q}"',
        "https://openjur.de/",
    ),
    _dork_spec(
        992, "de_rechtsprechung_im_internet", "DACH", "de_court",
        "Rechtsprechung im Internet",
        'site:rechtsprechung-im-internet.de "{q}"',
        "https://www.rechtsprechung-im-internet.de/",
    ),
    _dork_spec(
        993, "de_dpma_register", "DACH", "de_ip",
        "DPMA German Patent & Trademark Office",
        'site:register.dpma.de "{q}"',
        "https://register.dpma.de/",
    ),
    _dork_spec(
        994, "de_bafin_register", "DACH", "de_regulatory",
        "BaFin Company & Enforcement Register",
        '(site:portal.mvp.bafin.de OR site:bafin.de) "{q}"',
        "https://www.bafin.de/",
    ),
    _dork_spec(
        995, "de_das_oertliche", "DACH", "de_directory",
        "Das Oertliche German Directory",
        'site:dasoertliche.de "{q}"',
        "https://www.dasoertliche.de/",
    ),
    _dork_spec(
        996, "de_dastelefonbuch", "DACH", "de_directory",
        "Das Telefonbuch Germany",
        'site:dastelefonbuch.de "{q}"',
        "https://www.dastelefonbuch.de/",
    ),
    _dork_spec(
        997, "de_genealogy_gedbas", "DACH", "de_genealogy",
        "CompGen GEDBAS German Genealogy",
        '(site:gedbas.genealogy.net OR site:compgen.de) "{q}"',
        "https://gedbas.genealogy.net/",
        _PERSON_TYPES,
    ),
    _dork_spec(
        998, "de_bundesarchiv", "DACH", "de_archives",
        "Bundesarchiv Germany",
        '(site:invenio.bundesarchiv.de OR site:bundesarchiv.de) "{q}"',
        "https://www.bundesarchiv.de/",
    ),
    _dork_spec(
        999, "de_lobbyregister_bundestag", "DACH", "de_public_records",
        "Bundestag Lobbyregister",
        'site:lobbyregister.bundestag.de "{q}"',
        "https://www.lobbyregister.bundestag.de/",
    ),
    _api_spec(
        1000, "de_fragdenstaat_api", "DACH", "de_public_records",
        "FragDenStaat FOIA API",
        "https://fragdenstaat.de/api/v1/request/",
        params={"q": "{q}", "limit": 10},
        result_key="objects",
        display_url="https://fragdenstaat.de/suche/?q={q_url}",
        home_url="https://fragdenstaat.de/",
    ),
    _api_spec(
        1001, "de_abgeordnetenwatch_api", "DACH", "de_public_records",
        "Abgeordnetenwatch Politicians API",
        "https://www.abgeordnetenwatch.de/api/v2/politicians",
        params={"label[cn]": "{q}", "range_end": 10},
        result_key="data",
        display_url="https://www.abgeordnetenwatch.de/suche?combine={q_url}",
        home_url="https://www.abgeordnetenwatch.de/",
        target_types=_PERSON_TYPES,
    ),
    _dork_spec(
        1002, "de_implisense", "DACH", "de_corporate",
        "Implisense German Company Graph",
        'site:implisense.com "{q}"',
        "https://implisense.com/",
        _COMPANY_TYPES,
    ),
    _dork_spec(
        1003, "at_firmenbuch_justiz", "DACH", "at_corporate",
        "Firmenbuch Austria (JustizOnline)",
        '(site:justizonline.gv.at OR site:firmenbuchgrundbuch.at) "{q}"',
        "https://justizonline.gv.at/",
    ),
    _dork_spec(
        1004, "at_firmenabc", "DACH", "at_corporate",
        "FirmenABC Austria",
        'site:firmenabc.at "{q}"',
        "https://www.firmenabc.at/",
    ),
    _dork_spec(
        1005, "at_wirtschaft_at", "DACH", "at_corporate",
        "Wirtschaft.at Company Registry",
        'site:wirtschaft.at "{q}"',
        "https://www.wirtschaft.at/",
    ),
    _dork_spec(
        1006, "at_edikte_insolvency", "DACH", "at_gazette",
        "Justiz Ediktsdatei Austria",
        'site:edikte.justiz.gv.at "{q}"',
        "https://edikte.justiz.gv.at/",
    ),
    _dork_spec(
        1007, "at_ris_bka", "DACH", "at_court",
        "RIS Rechtsinformationssystem Austria",
        'site:ris.bka.gv.at "{q}"',
        "https://www.ris.bka.gv.at/",
    ),
    _dork_spec(
        1008, "at_herold_directory", "DACH", "at_directory",
        "HEROLD Austria Directory",
        'site:herold.at "{q}"',
        "https://www.herold.at/",
    ),
    _api_spec(
        1009, "ch_zefix_api", "DACH", "ch_corporate",
        "Zefix Swiss Central Business Name Index API",
        "https://www.zefix.ch/ZefixREST/api/v1/firm/search.json",
        method="POST",
        json_body={"name": "{q}", "maxEntries": 10, "offset": 0},
        result_key="list",
        display_url="https://www.zefix.ch/en/search/entity/list?name={q_url}",
        home_url="https://www.zefix.ch/",
        target_types=_COMPANY_TYPES,
    ),
    _dork_spec(
        1010, "ch_zefix_dork", "DACH", "ch_corporate",
        "Zefix Switzerland Dork",
        'site:zefix.ch "{q}"',
        "https://www.zefix.ch/",
    ),
    _dork_spec(
        1011, "ch_moneyhouse", "DACH", "ch_corporate",
        "Moneyhouse Switzerland",
        'site:moneyhouse.ch "{q}"',
        "https://www.moneyhouse.ch/",
    ),
    _dork_spec(
        1012, "ch_shab_gazette", "DACH", "ch_gazette",
        "SHAB Swiss Official Gazette of Commerce",
        'site:shab.ch "{q}"',
        "https://www.shab.ch/",
    ),
    _dork_spec(
        1013, "ch_swisslex_caselaw", "DACH", "ch_court",
        "Swisslex Case Law",
        'site:swisslex.ch "{q}"',
        "https://www.swisslex.ch/",
    ),
    _dork_spec(
        1014, "ch_bger_federal_court", "DACH", "ch_court",
        "Swiss Federal Supreme Court (BGer)",
        'site:bger.ch "{q}"',
        "https://www.bger.ch/",
    ),
    _dork_spec(
        1015, "ch_local_ch_directory", "DACH", "ch_directory",
        "local.ch Swiss Directory",
        'site:local.ch "{q}"',
        "https://www.local.ch/",
    ),
    _dork_spec(
        1016, "ch_uid_register", "DACH", "ch_corporate",
        "Swiss UID Enterprise Register",
        'site:uid.admin.ch "{q}"',
        "https://www.uid.admin.ch/",
    ),

    # ==================== SPAIN, PORTUGAL & ITALY (1017 - 1048) ====================
    _dork_spec(
        1017, "es_borme_gazette", "Southern Europe", "es_gazette",
        "BORME Boletin Oficial del Registro Mercantil",
        'site:boe.es/borme "{q}"',
        "https://www.boe.es/diario_borme/",
    ),
    _dork_spec(
        1018, "es_boe_legislation", "Southern Europe", "es_gazette",
        "BOE Boletin Oficial del Estado",
        'site:boe.es "{q}"',
        "https://www.boe.es/",
    ),
    _dork_spec(
        1019, "es_infocif", "Southern Europe", "es_corporate",
        "InfoCIF Spain",
        'site:infocif.es "{q}"',
        "https://www.infocif.es/",
    ),
    _dork_spec(
        1020, "es_einforma", "Southern Europe", "es_corporate",
        "eInforma Spain",
        'site:einforma.com "{q}"',
        "https://www.einforma.com/",
    ),
    _dork_spec(
        1021, "es_axesor", "Southern Europe", "es_corporate",
        "Axesor Spain",
        'site:axesor.es "{q}"',
        "https://www.axesor.es/",
    ),
    _dork_spec(
        1022, "es_empresia_directors", "Southern Europe", "es_corporate",
        "Empresia Spain Directors",
        'site:empresia.es "{q}"',
        "https://www.empresia.es/",
    ),
    _dork_spec(
        1023, "es_registradores", "Southern Europe", "es_corporate",
        "Colegio de Registradores Spain",
        'site:registradores.org "{q}"',
        "https://www.registradores.org/",
    ),
    _dork_spec(
        1024, "es_poderjudicial_cendoj", "Southern Europe", "es_court",
        "CENDOJ Spanish Judicial Jurisprudence",
        'site:poderjudicial.es "{q}"',
        "https://www.poderjudicial.es/",
    ),
    _dork_spec(
        1025, "es_pares_archivos", "Southern Europe", "es_genealogy",
        "PARES Portal de Archivos Espanoles",
        'site:pares.mcu.es "{q}"',
        "https://pares.mcu.es/",
        _PERSON_TYPES,
    ),
    _dork_spec(
        1026, "es_paginasblancas", "Southern Europe", "es_directory",
        "PaginasBlancas Spain",
        'site:paginasblancas.es "{q}"',
        "https://www.paginasblancas.es/",
        _PERSON_TYPES,
    ),
    _dork_spec(
        1027, "pt_portal_justica", "Southern Europe", "pt_gazette",
        "Portal da Justica Publicacoes Societarias",
        'site:publicacoes.mj.pt "{q}"',
        "https://publicacoes.mj.pt/",
    ),
    _dork_spec(
        1028, "pt_racius", "Southern Europe", "pt_corporate",
        "Racius Portugal",
        'site:racius.com "{q}"',
        "https://www.racius.com/",
    ),
    _dork_spec(
        1029, "pt_einforma_pt", "Southern Europe", "pt_corporate",
        "eInforma Portugal",
        'site:einforma.pt "{q}"',
        "https://www.einforma.pt/",
    ),
    _dork_spec(
        1030, "pt_dre_gazette", "Southern Europe", "pt_gazette",
        "Diario da Republica Portugal",
        'site:diariodarepublica.pt "{q}"',
        "https://diariodarepublica.pt/",
    ),
    _dork_spec(
        1031, "pt_dgsi_caselaw", "Southern Europe", "pt_court",
        "DGSI Portuguese Court Decisions",
        'site:dgsi.pt "{q}"',
        "https://www.dgsi.pt/",
    ),
    _dork_spec(
        1032, "pt_tombo_genealogy", "Southern Europe", "pt_genealogy",
        "Tombo.pt Portuguese Parish Records",
        'site:tombo.pt "{q}"',
        "https://tombo.pt/",
        _PERSON_TYPES,
    ),
    _dork_spec(
        1033, "pt_arquivo_nacional", "Southern Europe", "pt_archives",
        "Arquivo Nacional da Torre do Tombo",
        'site:digitarq.arquivos.pt "{q}"',
        "https://digitarq.arquivos.pt/",
    ),
    _dork_spec(
        1034, "pt_base_gov_contracts", "Southern Europe", "pt_procurement",
        "BASE Portal dos Contratos Publicos",
        'site:base.gov.pt "{q}"',
        "https://www.base.gov.pt/",
        _COMPANY_TYPES,
    ),
    _dork_spec(
        1035, "it_registro_imprese", "Southern Europe", "it_corporate",
        "Registro Imprese Italy",
        'site:registroimprese.it "{q}"',
        "https://www.registroimprese.it/",
    ),
    _dork_spec(
        1036, "it_ufficiocamerale", "Southern Europe", "it_corporate",
        "UfficioCamerale Italy",
        'site:ufficiocamerale.it "{q}"',
        "https://www.ufficiocamerale.it/",
    ),
    _dork_spec(
        1037, "it_fatturatoitalia", "Southern Europe", "it_corporate",
        "FatturatoItalia",
        'site:fatturatoitalia.it "{q}"',
        "https://www.fatturatoitalia.it/",
        _COMPANY_TYPES,
    ),
    _dork_spec(
        1038, "it_reportaziende", "Southern Europe", "it_corporate",
        "ReportAziende Italy",
        'site:reportaziende.it "{q}"',
        "https://www.reportaziende.it/",
        _COMPANY_TYPES,
    ),
    _dork_spec(
        1039, "it_gazzetta_ufficiale", "Southern Europe", "it_gazette",
        "Gazzetta Ufficiale della Repubblica Italiana",
        'site:gazzettaufficiale.it "{q}"',
        "https://www.gazzettaufficiale.it/",
    ),
    _dork_spec(
        1040, "it_antenati_genealogy", "Southern Europe", "it_genealogy",
        "Portale Antenati Italian Civil Archives",
        'site:antenati.cultura.gov.it "{q}"',
        "https://antenati.cultura.gov.it/",
        _PERSON_TYPES,
    ),
    _dork_spec(
        1041, "it_paginebianche", "Southern Europe", "it_directory",
        "PagineBianche Italy",
        'site:paginebianche.it "{q}"',
        "https://www.paginebianche.it/",
        _PERSON_TYPES,
    ),
    _dork_spec(
        1042, "it_paginegialle", "Southern Europe", "it_directory",
        "PagineGialle Italy",
        'site:paginegialle.it "{q}"',
        "https://www.paginegialle.it/",
        _COMPANY_TYPES,
    ),
    _dork_spec(
        1043, "it_normattiva", "Southern Europe", "it_court",
        "Normattiva Italian Legislation",
        'site:normattiva.it "{q}"',
        "https://www.normattiva.it/",
    ),
    _dork_spec(
        1044, "it_italgiure_cassazione", "Southern Europe", "it_court",
        "Italgiure Corte di Cassazione",
        'site:italgiure.giustizia.it "{q}"',
        "https://www.italgiure.giustizia.it/",
    ),
    _dork_spec(
        1045, "it_catasto_immobili", "Southern Europe", "it_land",
        "Agenzia delle Entrate Catasto",
        'site:agenziaentrate.gov.it "catasto" "{q}"',
        "https://www.agenziaentrate.gov.it/",
    ),
    _dork_spec(
        1046, "it_anac_anticorruzione", "Southern Europe", "it_procurement",
        "ANAC Open Data Contracts Italy",
        'site:dati.anticorruzione.it "{q}"',
        "https://dati.anticorruzione.it/",
        _COMPANY_TYPES,
    ),
    _dork_spec(
        1047, "it_cognomix_surnames", "Southern Europe", "it_genealogy",
        "Cognomix Italian Surname Distribution",
        'site:cognomix.it "{q}"',
        "https://www.cognomix.it/",
        ("surname", "person"),
    ),
    _dork_spec(
        1048, "es_ine_apellidos", "Southern Europe", "es_genealogy",
        "INE Spain Surname Statistics",
        'site:ine.es ("apellido" OR "frecuencia") "{q}"',
        "https://www.ine.es/",
        ("surname", "person"),
    ),

    # ==================== BENELUX & NORDICS (1049 - 1084) ====================
    _dork_spec(
        1049, "nl_kvk_register", "Benelux & Nordics", "nl_corporate",
        "KVK Netherlands Chamber of Commerce",
        'site:kvk.nl "{q}"',
        "https://www.kvk.nl/",
    ),
    _dork_spec(
        1050, "nl_openkvk", "Benelux & Nordics", "nl_corporate",
        "OpenKvK Netherlands",
        'site:openkvk.nl "{q}"',
        "https://openkvk.nl/",
    ),
    _dork_spec(
        1051, "nl_drimble_companies", "Benelux & Nordics", "nl_corporate",
        "Drimble Netherlands Companies",
        'site:drimble.nl/bedrijf "{q}"',
        "https://drimble.nl/",
    ),
    _dork_spec(
        1052, "nl_oozo_companies", "Benelux & Nordics", "nl_corporate",
        "Oozo.nl Business Registry",
        'site:oozo.nl "{q}"',
        "https://www.oozo.nl/",
    ),
    _dork_spec(
        1053, "nl_wiewaswie_genealogy", "Benelux & Nordics", "nl_genealogy",
        "WieWasWie Dutch Genealogy",
        'site:wiewaswie.nl "{q}"',
        "https://www.wiewaswie.nl/",
        _PERSON_TYPES,
    ),
    _api_spec(
        1054, "nl_openarchieven_api", "Benelux & Nordics", "nl_genealogy",
        "OpenArchieven Netherlands/Belgium Genealogy API",
        "https://api.openarch.nl/1.0/records/search.json",
        params={"name": "{q}", "number_show": 10},
        result_key="response.docs",
        display_url="https://www.openarchieven.nl/search.php?name={q_url}",
        home_url="https://www.openarchieven.nl/",
        target_types=_PERSON_TYPES,
    ),
    _dork_spec(
        1055, "nl_rechtspraak_caselaw", "Benelux & Nordics", "nl_court",
        "Rechtspraak.nl Dutch Jurisprudence",
        'site:uitspraken.rechtspraak.nl "{q}"',
        "https://uitspraken.rechtspraak.nl/",
    ),
    _dork_spec(
        1056, "nl_officielebekendmakingen", "Benelux & Nordics", "nl_gazette",
        "Officiele Bekendmakingen Netherlands",
        'site:officielebekendmakingen.nl "{q}"',
        "https://www.officielebekendmakingen.nl/",
    ),
    _dork_spec(
        1057, "nl_kadaster", "Benelux & Nordics", "nl_land",
        "Kadaster Netherlands Land Registry",
        'site:kadaster.nl "{q}"',
        "https://www.kadaster.nl/",
    ),
    _dork_spec(
        1058, "be_kbo_bce_economie", "Benelux & Nordics", "be_corporate",
        "KBO / BCE Belgian Crossroads Bank for Enterprises",
        'site:kbopub.economie.fgov.be "{q}"',
        "https://kbopub.economie.fgov.be/",
    ),
    _dork_spec(
        1059, "be_moniteur_belge", "Benelux & Nordics", "be_gazette",
        "Moniteur Belge / Belgisch Staatsblad",
        'site:ejustice.just.fgov.be "{q}"',
        "https://www.ejustice.just.fgov.be/",
    ),
    _dork_spec(
        1060, "be_companyweb", "Benelux & Nordics", "be_corporate",
        "Companyweb Belgium",
        'site:companyweb.be "{q}"',
        "https://www.companyweb.be/",
    ),
    _dork_spec(
        1061, "be_trendstop", "Benelux & Nordics", "be_corporate",
        "TrendsTop Belgium",
        'site:trendstop.knack.be "{q}"',
        "https://trendstop.knack.be/",
    ),
    _dork_spec(
        1062, "be_nbb_central_balance", "Benelux & Nordics", "be_corporate",
        "National Bank of Belgium Central Balance Sheet Office",
        'site:consult.cbso.nbb.be "{q}"',
        "https://consult.cbso.nbb.be/",
    ),
    _dork_spec(
        1063, "be_rijksarchief", "Benelux & Nordics", "be_genealogy",
        "State Archives in Belgium (Genealogy)",
        'site:arch.be "{q}"',
        "https://www.arch.be/",
        _PERSON_TYPES,
    ),
    _dork_spec(
        1064, "lu_lbr_rcsl", "Benelux & Nordics", "lu_corporate",
        "Luxembourg Business Registers (LBR / RCS)",
        'site:lbr.lu "{q}"',
        "https://www.lbr.lu/",
    ),
    _dork_spec(
        1065, "lu_legilux_gazette", "Benelux & Nordics", "lu_gazette",
        "Legilux Official Journal of Luxembourg",
        'site:legilux.public.lu "{q}"',
        "https://legilux.public.lu/",
    ),
    _dork_spec(
        1066, "se_bolagsverket", "Benelux & Nordics", "se_corporate",
        "Bolagsverket Swedish Companies Registration",
        'site:bolagsverket.se "{q}"',
        "https://bolagsverket.se/",
    ),
    _dork_spec(
        1067, "se_allabolag", "Benelux & Nordics", "se_corporate",
        "Allabolag Sweden",
        'site:allabolag.se "{q}"',
        "https://www.allabolag.se/",
    ),
    _dork_spec(
        1068, "se_ratsit", "Benelux & Nordics", "se_directory",
        "Ratsit Sweden Public Records",
        'site:ratsit.se "{q}"',
        "https://www.ratsit.se/",
    ),
    _dork_spec(
        1069, "se_merinfo", "Benelux & Nordics", "se_directory",
        "Merinfo Sweden",
        'site:merinfo.se "{q}"',
        "https://www.merinfo.se/",
    ),
    _dork_spec(
        1070, "se_hitta_directory", "Benelux & Nordics", "se_directory",
        "Hitta.se Sweden",
        'site:hitta.se "{q}"',
        "https://www.hitta.se/",
    ),
    _dork_spec(
        1071, "se_eniro_directory", "Benelux & Nordics", "se_directory",
        "Eniro.se Sweden",
        'site:eniro.se "{q}"',
        "https://www.eniro.se/",
    ),
    _dork_spec(
        1072, "se_poit_gazette", "Benelux & Nordics", "se_gazette",
        "Post- och Inrikes Tidningar (POIT)",
        'site:poit.bolagsverket.se "{q}"',
        "https://poit.bolagsverket.se/",
    ),
    _api_spec(
        1073, "no_brreg_enhetsregisteret_api", "Benelux & Nordics", "no_corporate",
        "Bronnoysundregistrene Enhetsregisteret API",
        "https://data.brreg.no/enhetsregisteret/api/enheter",
        params={"navn": "{q}", "size": 10},
        result_key="_embedded.enheter",
        display_url="https://virksomhet.brreg.no/nb/oppslag/enheter?navn={q_url}",
        home_url="https://data.brreg.no/",
        target_types=_COMPANY_TYPES,
    ),
    _dork_spec(
        1074, "no_brreg_kunngjoringer", "Benelux & Nordics", "no_gazette",
        "Bronnoysundregistrene Official Announcements",
        'site:w2.brreg.no/kunngjoring "{q}"',
        "https://w2.brreg.no/kunngjoring/",
    ),
    _dork_spec(
        1075, "no_proff", "Benelux & Nordics", "no_corporate",
        "Proff.no Norway",
        'site:proff.no "{q}"',
        "https://www.proff.no/",
    ),
    _dork_spec(
        1076, "no_digitalarkivet", "Benelux & Nordics", "no_genealogy",
        "Digitalarkivet National Archives of Norway",
        'site:digitalarkivet.no "{q}"',
        "https://www.digitalarkivet.no/",
        _PERSON_TYPES,
    ),
    _dork_spec(
        1077, "no_lovdata_caselaw", "Benelux & Nordics", "no_court",
        "Lovdata Norway Legislation & Rulings",
        'site:lovdata.no "{q}"',
        "https://lovdata.no/",
    ),
    _api_spec(
        1078, "dk_cvrapi_json", "Benelux & Nordics", "dk_corporate",
        "CVR API Denmark",
        "https://cvrapi.dk/api",
        params={"search": "{q}", "country": "dk"},
        headers={"User-Agent": "KeryxOSINT/1.0"},
        display_url="https://datacvr.virk.dk/soegeresultater?fritekst={q_url}",
        home_url="https://cvrapi.dk/",
        target_types=_COMPANY_TYPES,
    ),
    _dork_spec(
        1079, "dk_datacvr_virk", "Benelux & Nordics", "dk_corporate",
        "DataCVR Virk.dk Denmark",
        'site:datacvr.virk.dk "{q}"',
        "https://datacvr.virk.dk/",
    ),
    _dork_spec(
        1080, "dk_proff", "Benelux & Nordics", "dk_corporate",
        "Proff.dk Denmark",
        'site:proff.dk "{q}"',
        "https://www.proff.dk/",
    ),
    _dork_spec(
        1081, "dk_statstidende_gazette", "Benelux & Nordics", "dk_gazette",
        "Statstidende Danish Official Gazette",
        'site:statstidende.dk "{q}"',
        "https://www.statstidende.dk/",
    ),
    _api_spec(
        1082, "fi_prh_ytj_api", "Benelux & Nordics", "fi_corporate",
        "Finnish Patent & Registration Office (PRH / YTJ) API",
        "https://avoindata.prh.fi/bis/v1",
        params={"name": "{q}", "maxResults": 10},
        result_key="results",
        display_url="https://tietopalvelu.ytj.fi/yrityshaku.aspx?hakusana={q_url}",
        home_url="https://avoindata.prh.fi/",
        target_types=_COMPANY_TYPES,
    ),
    _dork_spec(
        1083, "fi_finder", "Benelux & Nordics", "fi_corporate",
        "Finder.fi Finland",
        'site:finder.fi "{q}"',
        "https://www.finder.fi/",
    ),
    _dork_spec(
        1084, "is_skatturinn_rsk", "Benelux & Nordics", "is_corporate",
        "Skatturinn Iceland Company Registry",
        'site:skatturinn.is "{q}"',
        "https://www.skatturinn.is/",
    ),

    # ==================== CENTRAL/EASTERN EUROPE & BALTICS (1085 - 1120) ====================
    _api_spec(
        1085, "pl_krs_ms_gov_api", "CEE & Baltics", "pl_corporate",
        "Poland KRS Ministry of Justice API (by KRS number)",
        "https://api-krs.ms.gov.pl/api/krs/OdpisAktualny/{q_path}",
        params={"rejestr": "P", "format": "json"},
        result_key="odpis",
        display_url="https://ekrs.ms.gov.pl/web/wyszukiwarka-krs/strona-glowna/",
        home_url="https://api-krs.ms.gov.pl/",
        digits_only=True,
        target_types=_COMPANY_TYPES,
    ),
    _dork_spec(
        1086, "pl_krs_rejestr_io", "CEE & Baltics", "pl_corporate",
        "Rejestr.io Poland KRS",
        'site:rejestr.io "{q}"',
        "https://rejestr.io/",
    ),
    _dork_spec(
        1087, "pl_ceidg_registry", "CEE & Baltics", "pl_corporate",
        "CEIDG Poland Sole Proprietors",
        '(site:aplikacja.ceidg.gov.pl OR site:ceidg.gov.pl) "{q}"',
        "https://aplikacja.ceidg.gov.pl/",
    ),
    _dork_spec(
        1088, "pl_monitor_sadowy_msig", "CEE & Baltics", "pl_gazette",
        "Monitor Sadowy i Gospodarczy (MSiG)",
        '(site:imsig.pl OR site:ems.ms.gov.pl) "{q}"',
        "https://www.imsig.pl/",
    ),
    _dork_spec(
        1089, "pl_geneteka_genealogy", "CEE & Baltics", "pl_genealogy",
        "Geneteka Polish Genealogical Society",
        'site:geneteka.genealodzy.pl "{q}"',
        "https://geneteka.genealodzy.pl/",
        _PERSON_TYPES,
    ),
    _dork_spec(
        1090, "pl_szukajwarchiwach", "CEE & Baltics", "pl_archives",
        "Szukaj w Archiwach Poland",
        'site:szukajwarchiwach.gov.pl "{q}"',
        "https://www.szukajwarchiwach.gov.pl/",
    ),
    _api_spec(
        1091, "cz_ares_api", "CEE & Baltics", "cz_corporate",
        "Czechia ARES Economic Subjects API",
        "https://ares.gov.cz/ekonomicke-subjekty-v-be/rest/ekonomicke-subjekty/vyhledat",
        method="POST",
        json_body={"obchodniJmeno": "{q}", "start": 0, "pocet": 10},
        result_key="ekonomickeSubjekty",
        display_url="https://ares.gov.cz/ekonomicke-subjekty?obchodniJmeno={q_url}",
        home_url="https://ares.gov.cz/",
        target_types=_COMPANY_TYPES,
    ),
    _dork_spec(
        1092, "cz_justice_or", "CEE & Baltics", "cz_corporate",
        "Czech Commercial Register (or.justice.cz)",
        'site:or.justice.cz "{q}"',
        "https://or.justice.cz/",
    ),
    _dork_spec(
        1093, "cz_hlidac_statu", "CEE & Baltics", "cz_public_records",
        "Hlidac Statu Czech Public Contracts & Persons",
        'site:hlidacstatu.cz "{q}"',
        "https://www.hlidacstatu.cz/",
    ),
    _dork_spec(
        1094, "cz_kurzy_rejstrik", "CEE & Baltics", "cz_corporate",
        "Kurzy.cz Czech Company Register",
        'site:rejstrik-firem.kurzy.cz "{q}"',
        "https://rejstrik-firem.kurzy.cz/",
    ),
    _dork_spec(
        1095, "sk_orsr_register", "CEE & Baltics", "sk_corporate",
        "ORSR Slovakia Business Register",
        'site:orsr.sk "{q}"',
        "https://www.orsr.sk/",
    ),
    _dork_spec(
        1096, "sk_finstat", "CEE & Baltics", "sk_corporate",
        "FinStat Slovakia",
        'site:finstat.sk "{q}"',
        "https://finstat.sk/",
    ),
    _dork_spec(
        1097, "sk_obchodny_vestnik", "CEE & Baltics", "sk_gazette",
        "Slovakia Ministry of Justice / Obchodny Vestnik",
        'site:justice.gov.sk "{q}"',
        "https://www.justice.gov.sk/",
    ),
    _dork_spec(
        1098, "hu_e_cegjegyzek", "CEE & Baltics", "hu_corporate",
        "Hungary e-Cegjegyzek Company Registry",
        'site:e-cegjegyzek.hu "{q}"',
        "https://www.e-cegjegyzek.hu/",
    ),
    _dork_spec(
        1099, "hu_opten", "CEE & Baltics", "hu_corporate",
        "Opten Hungary",
        'site:opten.hu "{q}"',
        "https://www.opten.hu/",
    ),
    _dork_spec(
        1100, "hu_nemzeti_cegtar", "CEE & Baltics", "hu_corporate",
        "Nemzeti Cegtar Hungary",
        'site:nemzeticegtar.hu "{q}"',
        "https://www.nemzeticegtar.hu/",
    ),
    _dork_spec(
        1101, "hu_macse_genealogy", "CEE & Baltics", "hu_genealogy",
        "MACSE / Hungaricana Hungarian Genealogy",
        '(site:macse.hu OR site:hungaricana.hu) "{q}"',
        "https://www.hungaricana.hu/",
        _PERSON_TYPES,
    ),
    _api_spec(
        1102, "ee_ariregister_api", "CEE & Baltics", "ee_corporate",
        "Estonia e-Business Register (Ariregister) API",
        "https://ariregister.rik.ee/est/api/autocomplete",
        params={"q": "{q}"},
        result_key="data",
        display_url="https://ariregister.rik.ee/eng/company_search?name={q_url}",
        home_url="https://ariregister.rik.ee/",
        target_types=_COMPANY_TYPES,
    ),
    _dork_spec(
        1103, "ee_teatmik", "CEE & Baltics", "ee_corporate",
        "Teatmik.ee Estonia",
        'site:teatmik.ee "{q}"',
        "https://www.teatmik.ee/",
    ),
    _dork_spec(
        1104, "lv_lursoft", "CEE & Baltics", "lv_corporate",
        "Lursoft Latvia",
        'site:company.lursoft.lv "{q}"',
        "https://company.lursoft.lv/",
    ),
    _dork_spec(
        1105, "lv_firmas_lv", "CEE & Baltics", "lv_corporate",
        "Firmas.lv Latvia",
        'site:firmas.lv "{q}"',
        "https://www.firmas.lv/",
    ),
    _dork_spec(
        1106, "lv_ur_gov_lv", "CEE & Baltics", "lv_corporate",
        "Register of Enterprises Latvia (UR)",
        'site:info.ur.gov.lv "{q}"',
        "https://info.ur.gov.lv/",
    ),
    _dork_spec(
        1107, "lt_registru_centras", "CEE & Baltics", "lt_corporate",
        "Lithuania Centre of Registers",
        'site:registrucentras.lt "{q}"',
        "https://www.registrucentras.lt/",
    ),
    _dork_spec(
        1108, "lt_rekvizitai_vz", "CEE & Baltics", "lt_corporate",
        "Rekvizitai.vz.lt Lithuania",
        'site:rekvizitai.vz.lt "{q}"',
        "https://rekvizitai.vz.lt/",
    ),
    _dork_spec(
        1109, "ro_onrc_recom", "CEE & Baltics", "ro_corporate",
        "ONRC Romania Trade Register",
        '(site:onrc.ro OR site:recom.onrc.ro) "{q}"',
        "https://www.onrc.ro/",
    ),
    _dork_spec(
        1110, "ro_listafirme", "CEE & Baltics", "ro_corporate",
        "ListaFirme Romania",
        'site:listafirme.ro "{q}"',
        "https://www.listafirme.ro/",
    ),
    _dork_spec(
        1111, "ro_termene_ro", "CEE & Baltics", "ro_corporate",
        "Termene.ro Romania",
        'site:termene.ro "{q}"',
        "https://termene.ro/",
    ),
    _dork_spec(
        1112, "ro_portal_just", "CEE & Baltics", "ro_court",
        "Portalul Instantelor de Judecata Romania",
        'site:portal.just.ro "{q}"',
        "https://portal.just.ro/",
    ),
    _dork_spec(
        1113, "bg_registry_agency", "CEE & Baltics", "bg_corporate",
        "Bulgaria Commercial Register (TR / Papagal)",
        '(site:portal.registryagency.bg OR site:papagal.bg) "{q}"',
        "https://portal.registryagency.bg/",
    ),
    _dork_spec(
        1114, "hr_sudreg_pravosudje", "CEE & Baltics", "hr_corporate",
        "Croatia Court Register (Sudski Registar)",
        'site:sudreg.pravosudje.hr "{q}"',
        "https://sudreg.pravosudje.hr/",
    ),
    _dork_spec(
        1115, "si_ajpes_register", "CEE & Baltics", "si_corporate",
        "AJPES Slovenia Business Register",
        'site:ajpes.si "{q}"',
        "https://www.ajpes.si/",
    ),
    _dork_spec(
        1116, "gr_gemi_registry", "CEE & Baltics", "gr_corporate",
        "GEMI Greece General Commercial Registry",
        '(site:publicity.businessportal.gr OR site:businessregistry.gr) "{q}"',
        "https://publicity.businessportal.gr/",
    ),
    _api_spec(
        1117, "gr_diavgeia_api", "CEE & Baltics", "gr_public_records",
        "Diavgeia Greece Transparency Open Data API",
        "https://diavgeia.gov.gr/opendata/search.json",
        params={"q": "{q}", "size": 10},
        result_key="decisions",
        display_url="https://diavgeia.gov.gr/search?query={q_url}",
        home_url="https://diavgeia.gov.gr/",
    ),
    _dork_spec(
        1118, "cy_drcor_registry", "CEE & Baltics", "cy_corporate",
        "Cyprus Department of Registrar of Companies (DRCOR)",
        'site:efiling.drcor.mcit.gov.cy "{q}"',
        "https://efiling.drcor.mcit.gov.cy/",
    ),
    _dork_spec(
        1119, "mt_mbr_registry", "CEE & Baltics", "mt_corporate",
        "Malta Business Registry (MBR)",
        'site:registry.mbr.mt "{q}"',
        "https://registry.mbr.mt/",
    ),
    _dork_spec(
        1120, "eu_ted_tenders", "CEE & Baltics", "eu_procurement",
        "EU TED Tenders Electronic Daily",
        'site:ted.europa.eu "{q}"',
        "https://ted.europa.eu/",
    ),
)


def _make_check_fn(spec: dict[str, Any]) -> Callable[[str], dict[str, Any]]:
    """Build a named OSINT check function bound to a single module spec."""
    def _check(target_value: str) -> dict[str, Any]:
        return _run_spec(spec, target_value)

    _check.__name__ = f"check_{spec['name']}"
    _check.__doc__ = f"Module {spec['id']}: {spec['label']} ({spec['region']})."
    return _check


BATCH_921_1120_MODULES: dict[str, Callable[[str], dict[str, Any]]] = {}
for _spec in MODULE_SPECS:
    _fn = _make_check_fn(_spec)
    _fn_name = _fn.__name__
    globals()[_fn_name] = _fn
    BATCH_921_1120_MODULES[_fn_name] = _fn

BATCH_FUNCTIONS = BATCH_921_1120_MODULES


def run_batch_921_1120(
    target_type: str,
    target_value: str,
    limit: int = 12,
) -> list[dict[str, Any]]:
    """Run eligible checks within the original batch limit, excluding search and link probes."""
    t_type = (target_type or "keyword").strip().lower()
    t_val = (target_value or "").strip()
    if not t_val:
        return []

    if t_type == "all":
        matching = list(MODULE_SPECS)
    else:
        matching = [s for s in MODULE_SPECS if t_type in s["target_types"]]

    if not matching:
        return []

    matching.sort(key=lambda s: (s["priority"], s["id"]))
    selected = matching[:limit] if limit and limit > 0 else matching

    results: list[dict[str, Any]] = []
    from core.finding_quality import eligible_spec

    selected = [spec for spec in selected if eligible_spec(spec)]
    if not selected:
        return []
    with ThreadPoolExecutor(max_workers=6) as pool:
        future_map = {
            pool.submit(BATCH_921_1120_MODULES[f"check_{s['name']}"], t_val): s["id"]
            for s in selected
        }
        ordered: list[tuple[int, dict[str, Any]]] = []
        for fut in as_completed(future_map):
            mod_id = future_map[fut]
            try:
                ordered.append((mod_id, fut.result()))
            except Exception as exc:
                ordered.append(
                    (
                        mod_id,
                        make_result(
                            f"module_{mod_id}",
                            "europe_uk_public_records",
                            t_val,
                            found=False,
                            error=f"Execution error: {exc}",
                        ),
                    )
                )
        ordered.sort(key=lambda item: item[0])
        results = [item[1] for item in ordered]

    return results
