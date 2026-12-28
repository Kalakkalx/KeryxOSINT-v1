"""Modules 3521-3820: Global Municipal, County, Court, Property, Voter & Vital Public Records.

300 distinct, privacy-respecting, zero-API-key OSINT modules covering:
- Modules 3521-3615: US County Assessor, Recorder, Clerk & Tax Roll public portals
- Modules 3616-3690: US State Appellate, Supreme, Federal District & Bankruptcy court dockets
- Modules 3691-3765: UK, Canada, Australia, EU & Commonwealth municipal, land, probate,
  insolvency & official gazette portals
- Modules 3766-3820: Global civil registry, vital-records index & public legislative /
  parliamentary hearing records

All 300 modules return the MODULE_CONTRACT.md schema:
  {"module": str, "category": str, "found": bool, "identifier": str,
   "url": str | None, "data": dict, "error": str | None}
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import html
import re
from typing import Any, Callable
from urllib.parse import quote, quote_plus, unquote, urlparse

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
            """Fallback search dork helper using DuckDuckGo HTML."""
            hits: list[dict[str, str]] = []
            resp, err, _ = safe_post(
                "https://html.duckduckgo.com/html/",
                form_data={"q": query},
                headers={"Referer": "https://html.duckduckgo.com/"},
                timeout=8,
            )
            if err or resp is None:
                return [], [err or "DuckDuckGo request failed"]
            if resp.status_code != 200:
                return [], [f"DuckDuckGo HTTP {resp.status_code}"]
            for match in re.finditer(
                r'<a[^>]+class="result__a"[^>]+href="([^"]+)"[^>]*>(.*?)</a>',
                resp.text or "",
                re.IGNORECASE | re.DOTALL,
            ):
                u = html.unescape(match.group(1)).strip()
                if "uddg=" in u:
                    um = re.search(r"uddg=([^&]+)", u)
                    if um:
                        u = unquote(um.group(1))
                if not u.startswith(("http://", "https://")):
                    continue
                host = (urlparse(u).netloc or "").lower()
                if not host or "duckduckgo.com" in host:
                    continue
                title = re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", match.group(2)))).strip()[:160]
                hits.append({"title": title or host, "url": u, "snippet": "", "engine": "ddg"})
                if len(hits) >= limit:
                    break
            return hits, []


SUPPORTED_TARGET_TYPES = frozenset({"surname", "person", "company", "location", "keyword"})
_ALL_TARGETS: tuple[str, ...] = ("surname", "person", "company", "location", "keyword")
_PERSON_CORP_LOC: tuple[str, ...] = ("surname", "person", "company", "location", "keyword")
_PERSON_CORP: tuple[str, ...] = ("surname", "person", "company", "keyword")
_PERSON_LOC: tuple[str, ...] = ("surname", "person", "location", "keyword")

_BOT_OR_EMPTY_MARKERS: tuple[str, ...] = (
    "cf-turnstile",
    "g-recaptcha",
    "hcaptcha",
    "verify you are human",
    "attention required! | cloudflare",
    "just a moment...",
    "no results found",
    "0 results",
    "no records found",
    "nothing found",
    "did not match any documents",
)


def _clean_query(value: str) -> str:
    return re.sub(r"\s+", " ", (value or "").strip())


def _extract_path(payload: Any, path: str) -> Any:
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


def _probe_json_api(spec: dict[str, Any], query: str) -> dict[str, Any]:
    """Query a free public JSON API and return a normalized MODULE_CONTRACT result."""
    module_name = spec["module"]
    category = spec["category"]
    q = _clean_query(query)
    if not q:
        return make_result(module_name, category, query, found=False, error="Empty query")

    encoded = quote_plus(q)
    encoded_path = quote(q, safe="")
    url = (
        spec["endpoint"]
        .replace("{q_url}", encoded)
        .replace("{q_path}", encoded_path)
        .replace("{q}", encoded)
    )
    headers = dict(spec.get("headers") or {})
    headers.setdefault("Accept", "application/json")

    method = spec.get("method", "GET").upper()
    if method == "POST":
        body_tpl = spec.get("post_body")
        payload = body_tpl(q) if callable(body_tpl) else {"query": q}
        resp, err, _ = safe_post(url, json=payload, headers=headers, timeout=8)
    else:
        resp, err, _ = safe_get(url, headers=headers, timeout=8)

    if err or resp is None:
        return make_result(module_name, category, q, found=False, url=url, error=err or "Request failed")
    if resp.status_code in (403, 429):
        return make_result(
            module_name,
            category,
            q,
            found=False,
            url=url,
            error=f"HTTP {resp.status_code} rate-limited/blocked",
        )
    if resp.status_code >= 400:
        return make_result(module_name, category, q, found=False, url=url, error=f"HTTP {resp.status_code}")

    data = safe_json(resp)
    if data is None:
        return make_result(module_name, category, q, found=False, url=url, error="Invalid JSON response")

    list_path = spec.get("list_path", "")
    items = _extract_path(data, list_path) if list_path else data
    if isinstance(items, dict):
        items = [items] if items else []
    if not isinstance(items, list):
        items = []

    cleaned_items: list[dict[str, Any]] = []
    for item in items[:8]:
        if isinstance(item, dict):
            summary = {
                k: v
                for k, v in list(item.items())[:8]
                if isinstance(v, (str, int, float, bool)) and str(v).strip()
            }
            if summary:
                cleaned_items.append(summary)

    found = len(cleaned_items) > 0
    return make_result(
        module_name,
        category,
        q,
        found=found,
        url=url if found else None,
        data={
            "id": spec["id"],
            "source": spec["label"],
            "count": len(items),
            "records": cleaned_items,
        }
        if found
        else {},
        error=None,
    )


def _probe_html_endpoint(spec: dict[str, Any], query: str) -> dict[str, Any]:
    """Fetch a public HTML search page and verify real entity hits without CAPTCHA bypass."""
    module_name = spec["module"]
    category = spec["category"]
    q = _clean_query(query)
    if not q:
        return make_result(module_name, category, query, found=False, error="Empty query")

    url = spec["endpoint"].replace("{q}", quote_plus(q)).replace("{q_path}", quote(q, safe=""))
    resp, err, _ = safe_get(url, timeout=8)
    if err or resp is None:
        return make_result(module_name, category, q, found=False, url=url, error=err or "Request failed")
    if resp.status_code in (403, 429):
        return make_result(module_name, category, q, found=False, url=url, error=f"HTTP {resp.status_code}")
    if resp.status_code >= 400:
        return make_result(module_name, category, q, found=False, url=url, error=f"HTTP {resp.status_code}")

    body = resp.text or ""
    low = body.lower()
    if any(marker in low for marker in _BOT_OR_EMPTY_MARKERS):
        return make_result(module_name, category, q, found=False, url=url)

    pattern = spec.get("hit_regex")
    matches: list[str] = []
    if pattern:
        for m in re.findall(pattern, body, re.IGNORECASE | re.DOTALL)[:6]:
            text = m if isinstance(m, str) else " ".join(m)
            clean = re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", text))).strip()
            if clean and clean.lower() not in (x.lower() for x in matches):
                matches.append(clean[:180])

    found = len(matches) > 0
    return make_result(
        module_name,
        category,
        q,
        found=found,
        url=url if found else None,
        data={
            "id": spec["id"],
            "source": spec["label"],
            "count": len(matches),
            "matches": matches,
        }
        if found
        else {},
        error=None,
    )


def _probe_dork(spec: dict[str, Any], query: str) -> dict[str, Any]:
    """Run a scoped DuckDuckGo/Bing site dork and return a normalized MODULE_CONTRACT result."""
    module_name = spec["module"]
    category = spec["category"]
    q = _clean_query(query)
    if not q:
        return make_result(module_name, category, query, found=False, error="Empty query")

    dork_query = spec["dork_template"].replace("{q}", q)
    hits, errs = _dork_ddg_bing(dork_query, limit=6)
    found = len(hits) > 0
    return make_result(
        module_name,
        category,
        q,
        found=found,
        url=hits[0]["url"] if found else None,
        data={
            "id": spec["id"],
            "source": spec["label"],
            "query": dork_query,
            "count": len(hits),
            "hits": hits,
        }
        if found
        else {},
        error="; ".join(errs) if (not found and errs) else None,
    )


def _run_spec(spec: dict[str, Any], query: str) -> dict[str, Any]:
    try:
        kind = spec["kind"]
        if kind == "json":
            return _probe_json_api(spec, query)
        if kind == "html":
            return _probe_html_endpoint(spec, query)
        return _probe_dork(spec, query)
    except Exception as exc:  # pragma: no cover - defensive boundary
        return make_result(spec["module"], spec["category"], query, found=False, error=str(exc))


def _json_spec(
    mod_id: int,
    module: str,
    label: str,
    category: str,
    endpoint: str,
    list_path: str = "",
    targets: tuple[str, ...] = _ALL_TARGETS,
    method: str = "GET",
    post_body: Callable[[str], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "id": mod_id,
        "module": module,
        "label": label,
        "category": category,
        "kind": "json",
        "endpoint": endpoint,
        "list_path": list_path,
        "targets": targets,
        "method": method,
        "post_body": post_body,
        "priority": 1,
    }


def _html_spec(
    mod_id: int,
    module: str,
    label: str,
    category: str,
    endpoint: str,
    hit_regex: str,
    targets: tuple[str, ...] = _ALL_TARGETS,
) -> dict[str, Any]:
    return {
        "id": mod_id,
        "module": module,
        "label": label,
        "category": category,
        "kind": "html",
        "endpoint": endpoint,
        "hit_regex": hit_regex,
        "targets": targets,
        "priority": 2,
    }


def _dork(
    mod_id: int,
    module: str,
    label: str,
    category: str,
    dork_template: str,
    targets: tuple[str, ...] = _ALL_TARGETS,
    priority: int = 3,
) -> dict[str, Any]:
    return {
        "id": mod_id,
        "module": module,
        "label": label,
        "category": category,
        "kind": "dork",
        "dork_template": dork_template,
        "targets": targets,
        "priority": priority,
    }


MODULE_SPECS: tuple[dict[str, Any], ...] = (
    # =========================================================================
    # PILLAR 1 (3521-3615): US County Assessor, Recorder, Clerk & Tax Roll (95)
    # =========================================================================
    # Direct Socrata / Open-Data Property & Municipal JSON APIs (15)
    _json_spec(
        3521, "nyc_acris_real_property", "NYC ACRIS Real Property Master",
        "us_county_property",
        "https://data.cityofnewyork.us/resource/bnx9-e6tj.json?$q={q}&$limit=6",
        targets=_PERSON_CORP_LOC,
    ),
    _json_spec(
        3522, "nyc_pluto_tax_lots", "NYC PLUTO Tax Lot & Zoning",
        "us_county_property",
        "https://data.cityofnewyork.us/resource/64uk-42ks.json?$q={q}&$limit=6",
        targets=_PERSON_CORP_LOC,
    ),
    _json_spec(
        3523, "nyc_dob_job_filings", "NYC DOB Building Job Filings",
        "us_county_property",
        "https://data.cityofnewyork.us/resource/ic3t-wcy2.json?$q={q}&$limit=6",
        targets=_PERSON_CORP_LOC,
    ),
    _json_spec(
        3524, "cook_county_assessor_sales", "Cook County IL Assessor Property Sales",
        "us_county_property",
        "https://datacatalog.cookcountyil.gov/resource/w22r-2d5h.json?$q={q}&$limit=6",
        targets=_PERSON_CORP_LOC,
    ),
    _json_spec(
        3525, "la_county_open_data_parcels", "Los Angeles County Open Data",
        "us_county_property",
        "https://data.lacounty.gov/resource/9trm-uz8i.json?$q={q}&$limit=6",
        targets=_PERSON_CORP_LOC,
    ),
    _json_spec(
        3526, "sf_assessor_property_rolls", "San Francisco Assessor Secured Property",
        "us_county_property",
        "https://data.sfgov.org/resource/wv5m-vpq2.json?$q={q}&$limit=6",
        targets=_PERSON_CORP_LOC,
    ),
    _json_spec(
        3527, "chicago_building_permits", "Chicago Municipal Building Permits",
        "us_county_property",
        "https://data.cityofchicago.org/resource/ydr8-5enu.json?$q={q}&$limit=6",
        targets=_PERSON_CORP_LOC,
    ),
    _json_spec(
        3528, "king_county_parcels_api", "King County WA Open Data Catalog",
        "us_county_property",
        "https://data.kingcounty.gov/api/catalog/v1?q={q}&limit=6",
        list_path="results",
        targets=_PERSON_CORP_LOC,
    ),
    _json_spec(
        3529, "seattle_building_permits", "Seattle Municipal Building Permits",
        "us_county_property",
        "https://data.seattle.gov/resource/76t5-zqzr.json?$q={q}&$limit=6",
        targets=_PERSON_CORP_LOC,
    ),
    _json_spec(
        3530, "austin_travis_permits", "Austin & Travis County TX Permits",
        "us_county_property",
        "https://data.austintexas.gov/resource/3syk-w9eu.json?$q={q}&$limit=6",
        targets=_PERSON_CORP_LOC,
    ),
    _json_spec(
        3531, "boston_property_assessment", "Boston Municipal Property Assessment",
        "us_county_property",
        "https://data.boston.gov/api/3/action/datastore_search?resource_id=a9eb19ad-da79-4f7b-9e3b-6b13e66f82c6&q={q}&limit=6",
        list_path="result.records",
        targets=_PERSON_CORP_LOC,
    ),
    _json_spec(
        3532, "montgomery_county_md_tax", "Montgomery County MD Real Property",
        "us_county_property",
        "https://data.montgomerycountymd.gov/resource/458w-v5i6.json?$q={q}&$limit=6",
        targets=_PERSON_CORP_LOC,
    ),
    _json_spec(
        3533, "dc_real_property_cama", "Washington DC Real Property Open Data",
        "us_county_property",
        "https://opendata.dc.gov/api/v3/datasets?q={q}&page[size]=6",
        list_path="data",
        targets=_PERSON_CORP_LOC,
    ),
    _json_spec(
        3534, "philadelphia_opa_properties", "Philadelphia OPA Property & Tax Roll",
        "us_county_property",
        "https://phl.carto.com/api/v2/sql?q=SELECT%20parcel_number,location,owner_1,owner_2,market_value%20FROM%20opa_properties_public%20WHERE%20owner_1%20ILIKE%20%27%25{q}%25%27%20OR%20location%20ILIKE%20%27%25{q}%25%27%20LIMIT%206",
        list_path="rows",
        targets=_PERSON_CORP_LOC,
    ),
    _json_spec(
        3535, "new_orleans_assessor_permits", "New Orleans & Orleans Parish Permits",
        "us_county_property",
        "https://data.nola.gov/resource/rcm3-fn58.json?$q={q}&$limit=6",
        targets=_PERSON_CORP_LOC,
    ),
    # Major US County Assessor, Recorder, Clerk & Tax Roll Portals (80)
    _dork(3536, "ca_la_county_assessor", "Los Angeles County CA Assessor Portal", "us_county_property", 'site:assessor.lacounty.gov "{q}"'),
    _dork(3537, "ca_la_county_recorder", "Los Angeles County CA Registrar-Recorder", "us_county_property", 'site:lavote.gov "{q}"'),
    _dork(3538, "ca_san_diego_assessor", "San Diego County CA Assessor/Recorder/Clerk", "us_county_property", 'site:sdarcc.com "{q}"'),
    _dork(3539, "ca_orange_county_clerk", "Orange County CA Clerk-Recorder", "us_county_property", 'site:ocrecorder.com "{q}"'),
    _dork(3540, "ca_riverside_assessor", "Riverside County CA Assessor-County Clerk", "us_county_property", 'site:asrclkrec.com "{q}"'),
    _dork(3541, "ca_san_bernardino_assessor", "San Bernardino County CA Assessor-Recorder", "us_county_property", 'site:arc.sbcounty.gov "{q}"'),
    _dork(3542, "ca_santa_clara_assessor", "Santa Clara County CA Assessor", "us_county_property", 'site:sccassessor.org "{q}"'),
    _dork(3543, "ca_alameda_assessor", "Alameda County CA Assessor & Recorder", "us_county_property", 'site:acgov.org "{q}" ("assessor" OR "recorder" OR "parcel")'),
    _dork(3544, "ca_sacramento_assessor", "Sacramento County CA Assessor", "us_county_property", 'site:assessor.saccounty.gov "{q}"'),
    _dork(3545, "ca_contra_costa_recorder", "Contra Costa County CA Clerk-Recorder", "us_county_property", 'site:contracostavote.gov "{q}" OR site:ccclerkrec.us "{q}"'),
    _dork(3546, "tx_harris_hcad", "Harris County TX Appraisal District (HCAD)", "us_county_property", 'site:hcad.org "{q}"'),
    _dork(3547, "tx_harris_county_clerk", "Harris County TX Clerk Public Records", "us_county_property", 'site:cclerk.hctx.net "{q}"'),
    _dork(3548, "tx_dallas_dcad", "Dallas County TX Appraisal District (DCAD)", "us_county_property", 'site:dallascad.org "{q}"'),
    _dork(3549, "tx_tarrant_tad", "Tarrant County TX Appraisal District (TAD)", "us_county_property", 'site:tad.org "{q}"'),
    _dork(3550, "tx_bexar_bcad", "Bexar County TX Appraisal District (BCAD)", "us_county_property", 'site:bcad.org "{q}"'),
    _dork(3551, "tx_travis_tcad", "Travis County TX Appraisal District (TCAD)", "us_county_property", 'site:traviscad.org "{q}"'),
    _dork(3552, "tx_collin_cad", "Collin County TX Appraisal District", "us_county_property", 'site:collincad.org "{q}"'),
    _dork(3553, "tx_denton_cad", "Denton County TX Appraisal District", "us_county_property", 'site:dentoncad.com "{q}"'),
    _dork(3554, "fl_miami_dade_pa", "Miami-Dade County FL Property Appraiser", "us_county_property", 'site:miamidade.gov "{q}" ("property" OR "folio" OR "clerk")'),
    _dork(3555, "fl_miami_dade_clerk", "Miami-Dade FL Clerk of the Court & Comptroller", "us_county_property", 'site:miami-dadeclerk.com "{q}"'),
    _dork(3556, "fl_broward_bcpa", "Broward County FL Property Appraiser (BCPA)", "us_county_property", 'site:bcpa.net "{q}"'),
    _dork(3557, "fl_palm_beach_papa", "Palm Beach County FL Property Appraiser", "us_county_property", 'site:pbcgov.org "{q}" ("property" OR "clerk" OR "tax")'),
    _dork(3558, "fl_hillsborough_hcpa", "Hillsborough County FL Property Appraiser", "us_county_property", 'site:hcpafl.org "{q}"'),
    _dork(3559, "fl_orange_ocpafl", "Orange County FL Property Appraiser", "us_county_property", 'site:ocpafl.org "{q}"'),
    _dork(3560, "fl_pinellas_pcpao", "Pinellas County FL Property Appraiser", "us_county_property", 'site:pcpao.gov "{q}"'),
    _dork(3561, "fl_duval_pa", "Duval County / Jacksonville FL Property Appraiser", "us_county_property", 'site:coj.net "{q}" ("property" OR "assessor" OR "tax")'),
    _dork(3562, "az_maricopa_assessor", "Maricopa County AZ Assessor", "us_county_property", 'site:mcassessor.maricopa.gov "{q}"'),
    _dork(3563, "az_maricopa_recorder", "Maricopa County AZ Recorder", "us_county_property", 'site:recorder.maricopa.gov "{q}"'),
    _dork(3564, "az_pima_assessor", "Pima County AZ Assessor", "us_county_property", 'site:asr.pima.gov "{q}"'),
    _dork(3565, "nv_clark_assessor", "Clark County NV Assessor", "us_county_property", 'site:clarkcountynv.gov "{q}" ("assessor" OR "recorder" OR "parcel")'),
    _dork(3566, "nv_washoe_assessor", "Washoe County NV Assessor", "us_county_property", 'site:washoecounty.gov "{q}" ("assessor" OR "recorder")'),
    _dork(3567, "wa_king_assessor", "King County WA Assessor eRealProperty", "us_county_property", 'site:blue.kingcounty.com "{q}" OR site:kingcounty.gov "{q}" "assessor"'),
    _dork(3568, "wa_pierce_assessor", "Pierce County WA Assessor-Treasurer", "us_county_property", 'site:piercecountywa.gov "{q}" ("assessor" OR "parcel")'),
    _dork(3569, "wa_snohomish_assessor", "Snohomish County WA Assessor", "us_county_property", 'site:snohomishcountywa.gov "{q}" ("assessor" OR "auditor")'),
    _dork(3570, "or_multnomah_dart", "Multnomah County OR Assessment & Taxation", "us_county_property", 'site:multco.us "{q}" ("assessment" OR "recording" OR "property")'),
    _dork(3571, "or_washington_assessor", "Washington County OR Assessment & Taxation", "us_county_property", 'site:washingtoncountyor.gov "{q}" ("assessment" OR "tax")'),
    _dork(3572, "co_denver_assessor", "Denver County CO Assessor & Clerk", "us_county_property", 'site:denvergov.org "{q}" ("property" OR "assessor" OR "clerk")'),
    _dork(3573, "co_arapahoe_assessor", "Arapahoe County CO Assessor", "us_county_property", 'site:arapahoegov.com "{q}" ("assessor" OR "parcel")'),
    _dork(3574, "co_el_paso_assessor", "El Paso County CO Assessor", "us_county_property", 'site:property.spatialest.com/co/elpaso "{q}" OR site:assessor.elpasoco.com "{q}"'),
    _dork(3575, "ut_salt_lake_assessor", "Salt Lake County UT Assessor & Recorder", "us_county_property", 'site:slco.org "{q}" ("assessor" OR "recorder" OR "tax")'),
    _dork(3576, "il_cook_clerk_recorder", "Cook County IL Clerk & Deeds Recorder", "us_county_property", 'site:cookcountyclerkil.gov "{q}"'),
    _dork(3577, "il_dupage_assessor", "DuPage County IL Assessment & Recorder", "us_county_property", 'site:dupagecounty.gov "{q}" ("assessor" OR "recorder")'),
    _dork(3578, "il_lake_county_assessor", "Lake County IL Assessor & Recorder", "us_county_property", 'site:lakecountyil.gov "{q}" ("assessor" OR "recorder")'),
    _dork(3579, "mi_wayne_treasurer_deeds", "Wayne County MI Register of Deeds & Treasurer", "us_county_property", 'site:waynecounty.com "{q}" ("deeds" OR "treasurer" OR "parcel")'),
    _dork(3580, "mi_oakland_property", "Oakland County MI Equalization & Register of Deeds", "us_county_property", 'site:oakgov.com "{q}" ("deeds" OR "property" OR "tax")'),
    _dork(3581, "oh_cuyahoga_fiscal", "Cuyahoga County OH Fiscal Officer & Property", "us_county_property", 'site:cuyahogacounty.gov "{q}" ("property" OR "fiscal" OR "recorder")'),
    _dork(3582, "oh_franklin_auditor", "Franklin County OH Auditor", "us_county_property", 'site:franklincountyauditor.com "{q}"'),
    _dork(3583, "oh_hamilton_auditor", "Hamilton County OH Auditor", "us_county_property", 'site:hamiltoncountyauditor.org "{q}"'),
    _dork(3584, "pa_allegheny_real_estate", "Allegheny County PA Real Estate Portal", "us_county_property", 'site:alleghenycounty.us "{q}" ("assessment" OR "real estate" OR "deed")'),
    _dork(3585, "pa_montgomery_property", "Montgomery County PA Board of Assessment", "us_county_property", 'site:montgomerycountypa.gov "{q}" ("assessment" OR "recorder")'),
    _dork(3586, "ny_nassau_land_records", "Nassau County NY Land Records & Clerk", "us_county_property", 'site:nassaucountyny.gov "{q}" ("clerk" OR "assessment" OR "land")'),
    _dork(3587, "ny_suffolk_clerk", "Suffolk County NY Clerk & Real Property", "us_county_property", 'site:suffolkcountyny.gov "{q}" ("clerk" OR "property")'),
    _dork(3588, "ny_westchester_clerk", "Westchester County NY Clerk & Land Records", "us_county_property", 'site:westchesterclerk.com "{q}"'),
    _dork(3589, "ny_erie_clerk", "Erie County NY Clerk & Real Property", "us_county_property", 'site:erie.gov "{q}" ("clerk" OR "property" OR "deed")'),
    _dork(3590, "nj_bergen_clerk", "Bergen County NJ Clerk Land Records", "us_county_property", 'site:bergencountyclerk.org "{q}"'),
    _dork(3591, "nj_monmouth_oprs", "Monmouth County NJ Open Public Records (OPRS)", "us_county_property", 'site:oprs.co.monmouth.nj.us "{q}"'),
    _dork(3592, "nj_tax_records_njactb", "New Jersey Association of County Tax Boards", "us_county_property", 'site:njactb.org "{q}"'),
    _dork(3593, "ma_masslandrecords", "Massachusetts Registry of Deeds (MassLandRecords)", "us_county_property", 'site:masslandrecords.com "{q}"'),
    _dork(3594, "ma_middlesex_south_deeds", "Middlesex South MA Registry of Deeds", "us_county_property", 'site:middlesexsouthregistry.com "{q}"'),
    _dork(3595, "ct_land_records_portal", "Connecticut Town Clerk & Land Records", "us_county_property", 'site:portal.ct.gov "{q}" ("land records" OR "town clerk")'),
    _dork(3596, "md_sdat_real_property", "Maryland SDAT Real Property Search", "us_county_property", 'site:sdat.dat.maryland.gov "{q}"'),
    _dork(3597, "md_land_records_mdlandrec", "Maryland Land Records (MDLandRec)", "us_county_property", 'site:mdlandrec.net "{q}"'),
    _dork(3598, "va_fairfax_tax_admin", "Fairfax County VA Department of Tax Administration", "us_county_property", 'site:fairfaxcounty.gov "{q}" ("real estate" OR "tax" OR "parcel")'),
    _dork(3599, "va_loudoun_assessment", "Loudoun County VA Real Estate Assessment", "us_county_property", 'site:loudoun.gov "{q}" ("assessment" OR "parcel")'),
    _dork(3600, "nc_mecklenburg_polaris", "Mecklenburg County NC Tax & Register of Deeds", "us_county_property", 'site:mecknc.gov "{q}" ("tax" OR "deeds" OR "parcel")'),
    _dork(3601, "nc_wake_revenue", "Wake County NC Real Estate & Register of Deeds", "us_county_property", 'site:wake.gov "{q}" ("real estate" OR "deeds")'),
    _dork(3602, "sc_charleston_assessor", "Charleston County SC Assessor & Register of Deeds", "us_county_property", 'site:charlestoncounty.org "{q}" ("assessor" OR "deeds")'),
    _dork(3603, "ga_fulton_assessor", "Fulton County GA Board of Assessors", "us_county_property", 'site:fultonassessor.org "{q}"'),
    _dork(3604, "ga_dekalb_tax_assessor", "DeKalb County GA Property Appraisal & Tax", "us_county_property", 'site:dekalbcountyga.gov "{q}" ("appraisal" OR "tax")'),
    _dork(3605, "ga_gsccca_deeds", "Georgia Superior Court Clerks Authority (GSCCCA)", "us_county_property", 'site:gsccca.org "{q}"'),
    _dork(3606, "tn_davidson_assessor", "Davidson County / Nashville TN Assessor", "us_county_property", 'site:padctn.org "{q}"'),
    _dork(3607, "tn_shelby_assessor", "Shelby County TN Assessor of Property", "us_county_property", 'site:assessormelvinburgess.com "{q}" OR site:shelbycountytn.gov "{q}" "assessor"'),
    _dork(3608, "in_marion_assessor", "Marion County IN Assessor & Recorder", "us_county_property", 'site:indy.gov "{q}" ("assessor" OR "recorder" OR "parcel")'),
    _dork(3609, "wi_milwaukee_treasurer", "Milwaukee County WI Register of Deeds & Tax", "us_county_property", 'site:county.milwaukee.gov "{q}" ("deeds" OR "treasurer")'),
    _dork(3610, "mn_hennepin_property", "Hennepin County MN Property Tax & Recorder", "us_county_property", 'site:hennepin.us "{q}" ("property" OR "recorder")'),
    _dork(3611, "mo_st_louis_assessor", "St. Louis County MO Assessor & Revenue", "us_county_property", 'site:stlouiscountymo.gov "{q}" ("assessor" OR "property")'),
    _dork(3612, "mo_jackson_assessor", "Jackson County MO Assessment & Recorder", "us_county_property", 'site:jacksongov.org "{q}" ("assessment" OR "deeds")'),
    _dork(3613, "ok_oklahoma_assessor", "Oklahoma County OK Assessor", "us_county_property", 'site:oklahomacounty.org "{q}" ("assessor" OR "clerk")'),
    _dork(3614, "hi_honolulu_qpublic", "Honolulu HI Real Property Assessment", "us_county_property", 'site:realpropertyhonolulu.com "{q}"'),
    _dork(3615, "ak_anchorage_muni_tax", "Municipality of Anchorage AK Property Appraisal", "us_county_property", 'site:muni.org "{q}" ("property" OR "appraisal")'),

    # =========================================================================
    # PILLAR 2 (3616-3690): US Appellate, Supreme, Federal & Bankruptcy Courts (75)
    # =========================================================================
    # Direct Federal & Legal JSON APIs (10)
    _json_spec(
        3616, "courtlistener_recap_dockets", "CourtListener RECAP Federal Dockets API",
        "us_federal_courts",
        "https://www.courtlistener.com/api/rest/v4/search/?q={q}&type=r",
        list_path="results",
        targets=_PERSON_CORP,
    ),
    _json_spec(
        3617, "courtlistener_opinions_api", "CourtListener Appellate & Supreme Opinions",
        "us_federal_courts",
        "https://www.courtlistener.com/api/rest/v4/search/?q={q}&type=o",
        list_path="results",
        targets=_PERSON_CORP,
    ),
    _json_spec(
        3618, "courtlistener_oral_arguments", "CourtListener Oral Argument Audio",
        "us_federal_courts",
        "https://www.courtlistener.com/api/rest/v4/search/?q={q}&type=oa",
        list_path="results",
        targets=_PERSON_CORP,
    ),
    _json_spec(
        3619, "courtlistener_judges_people", "CourtListener Federal Judges & People",
        "us_federal_courts",
        "https://www.courtlistener.com/api/rest/v4/search/?q={q}&type=p",
        list_path="results",
        targets=("surname", "person", "keyword"),
    ),
    _json_spec(
        3620, "courtlistener_recap_documents", "CourtListener RECAP Court Filings",
        "us_federal_courts",
        "https://www.courtlistener.com/api/rest/v4/search/?q={q}&type=rd",
        list_path="results",
        targets=_PERSON_CORP,
    ),
    _json_spec(
        3621, "govinfo_us_courts_search", "GovInfo US Courts Opinions API",
        "us_federal_courts",
        "https://www.govinfo.gov/wssearch/rb/uscourts?query={q}",
        list_path="results",
        targets=_PERSON_CORP,
    ),
    _json_spec(
        3622, "oyez_scotus_cases_api", "Oyez US Supreme Court Cases",
        "us_federal_courts",
        "https://api.oyez.org/cases?filter=name:{q}&per_page=6",
        targets=_PERSON_CORP,
    ),
    _json_spec(
        3623, "case_law_access_harvard", "Harvard Caselaw Access Project Search",
        "us_federal_courts",
        "https://api.case.law/v1/cases/?search={q}&page_size=6",
        list_path="results",
        targets=_PERSON_CORP,
    ),
    _json_spec(
        3624, "recap_bankruptcy_dockets", "RECAP Federal Bankruptcy Dockets",
        "us_bankruptcy_courts",
        "https://www.courtlistener.com/api/rest/v4/search/?q={q}&type=r&court=nyeb+nysb+deb+cacb+txsb+ilnb+flsb",
        list_path="results",
        targets=_PERSON_CORP,
    ),
    _json_spec(
        3625, "federal_register_notices_api", "US Federal Register Judicial & Agency Notices",
        "us_federal_courts",
        "https://www.federalregister.gov/api/v1/documents.json?conditions[term]={q}&per_page=6",
        list_path="results",
        targets=_PERSON_CORP,
    ),
    # US Supreme, Circuit Appellate, District & Bankruptcy Portals (20)
    _dork(3626, "scotus_official_docket", "US Supreme Court Official Dockets", "us_federal_courts", 'site:supremecourt.gov "{q}"'),
    _dork(3627, "scotusblog_dockets", "SCOTUSblog Supreme Court Dockets", "us_federal_courts", 'site:scotusblog.com "{q}"'),
    _dork(3628, "ca1_first_circuit", "US Court of Appeals 1st Circuit", "us_federal_courts", 'site:ca1.uscourts.gov "{q}"'),
    _dork(3629, "ca2_second_circuit", "US Court of Appeals 2nd Circuit", "us_federal_courts", 'site:ca2.uscourts.gov "{q}"'),
    _dork(3630, "ca3_third_circuit", "US Court of Appeals 3rd Circuit", "us_federal_courts", 'site:ca3.uscourts.gov "{q}"'),
    _dork(3631, "ca4_fourth_circuit", "US Court of Appeals 4th Circuit", "us_federal_courts", 'site:ca4.uscourts.gov "{q}"'),
    _dork(3632, "ca5_fifth_circuit", "US Court of Appeals 5th Circuit", "us_federal_courts", 'site:ca5.uscourts.gov "{q}"'),
    _dork(3633, "ca6_sixth_circuit", "US Court of Appeals 6th Circuit", "us_federal_courts", 'site:ca6.uscourts.gov "{q}"'),
    _dork(3634, "ca7_seventh_circuit", "US Court of Appeals 7th Circuit", "us_federal_courts", 'site:ca7.uscourts.gov "{q}"'),
    _dork(3635, "ca8_eighth_circuit", "US Court of Appeals 8th Circuit", "us_federal_courts", 'site:ca8.uscourts.gov "{q}"'),
    _dork(3636, "ca9_ninth_circuit", "US Court of Appeals 9th Circuit", "us_federal_courts", 'site:ca9.uscourts.gov "{q}"'),
    _dork(3637, "ca10_tenth_circuit", "US Court of Appeals 10th Circuit", "us_federal_courts", 'site:ca10.uscourts.gov "{q}"'),
    _dork(3638, "ca11_eleventh_circuit", "US Court of Appeals 11th Circuit", "us_federal_courts", 'site:ca11.uscourts.gov "{q}"'),
    _dork(3639, "cadc_dc_circuit", "US Court of Appeals DC Circuit", "us_federal_courts", 'site:cadc.uscourts.gov "{q}"'),
    _dork(3640, "cafc_federal_circuit", "US Court of Appeals Federal Circuit", "us_federal_courts", 'site:cafc.uscourts.gov "{q}"'),
    _dork(3641, "ustaxcourt_dockets", "US Tax Court Public Dockets", "us_federal_courts", 'site:ustaxcourt.gov "{q}"'),
    _dork(3642, "uscfc_federal_claims", "US Court of Federal Claims", "us_federal_courts", 'site:uscfc.uscourts.gov "{q}"'),
    _dork(3643, "jpml_multidistrict", "US Judicial Panel on Multidistrict Litigation", "us_federal_courts", 'site:jpml.uscourts.gov "{q}"'),
    _dork(3644, "deb_delaware_bankruptcy", "US Bankruptcy Court District of Delaware", "us_bankruptcy_courts", 'site:deb.uscourts.gov "{q}"'),
    _dork(3645, "nysb_sdny_bankruptcy", "US Bankruptcy Court SDNY", "us_bankruptcy_courts", 'site:nysb.uscourts.gov "{q}"'),
    # US State Appellate & Supreme Court Dockets (45)
    _dork(3646, "al_appellate_courts", "Alabama Appellate & Supreme Courts", "us_state_courts", 'site:judicial.alabama.gov "{q}"'),
    _dork(3647, "ak_appellate_courts", "Alaska Appellate & Supreme Courts", "us_state_courts", 'site:courts.alaska.gov "{q}"'),
    _dork(3648, "az_supreme_appellate", "Arizona Supreme & Appellate Courts", "us_state_courts", 'site:azcourts.gov "{q}"'),
    _dork(3649, "ar_judiciary_opinions", "Arkansas Supreme & Appellate Courts", "us_state_courts", 'site:arcourts.gov "{q}"'),
    _dork(3650, "ca_appellate_dockets", "California Appellate & Supreme Court Dockets", "us_state_courts", 'site:appellatecases.courtinfo.ca.gov "{q}" OR site:courts.ca.gov "{q}"'),
    _dork(3651, "co_judicial_dockets", "Colorado Supreme & Appellate Courts", "us_state_courts", 'site:courts.state.co.us "{q}"'),
    _dork(3652, "ct_judicial_dockets", "Connecticut Appellate & Supreme Courts", "us_state_courts", 'site:jud.ct.gov "{q}"'),
    _dork(3653, "de_chancery_supreme", "Delaware Court of Chancery & Supreme Court", "us_state_courts", 'site:courts.delaware.gov "{q}"'),
    _dork(3654, "fl_supreme_appellate", "Florida Supreme & District Courts of Appeal", "us_state_courts", 'site:floridasupremecourt.org "{q}" OR site:flcourts.gov "{q}"'),
    _dork(3655, "ga_supreme_appeals", "Georgia Supreme Court & Court of Appeals", "us_state_courts", 'site:gasupreme.us "{q}" OR site:gaappeals.us "{q}"'),
    _dork(3656, "hi_judiciary_opinions", "Hawaii Supreme & Intermediate Appellate", "us_state_courts", 'site:courts.state.hi.us "{q}"'),
    _dork(3657, "id_supreme_appeals", "Idaho Supreme Court & Court of Appeals", "us_state_courts", 'site:isc.idaho.gov "{q}"'),
    _dork(3658, "il_illinois_courts", "Illinois Supreme & Appellate Courts", "us_state_courts", 'site:illinoiscourts.gov "{q}"'),
    _dork(3659, "in_mycase_appellate", "Indiana Supreme & Appellate Courts", "us_state_courts", 'site:in.gov/courts "{q}" OR site:public.courts.in.gov "{q}"'),
    _dork(3660, "ia_judicial_branch", "Iowa Supreme & Appellate Courts", "us_state_courts", 'site:iowacourts.gov "{q}"'),
    _dork(3661, "ks_kscourts_appellate", "Kansas Supreme & Appellate Courts", "us_state_courts", 'site:kscourts.org "{q}"'),
    _dork(3662, "ky_court_of_justice", "Kentucky Supreme & Appellate Courts", "us_state_courts", 'site:kycourts.gov "{q}"'),
    _dork(3663, "la_lasc_supreme", "Louisiana Supreme & Appellate Courts", "us_state_courts", 'site:lasc.org "{q}"'),
    _dork(3664, "me_courts_opinions", "Maine Supreme Judicial Court", "us_state_courts", 'site:courts.maine.gov "{q}"'),
    _dork(3665, "md_courts_appellate", "Maryland Supreme & Appellate Courts", "us_state_courts", 'site:mdcourts.gov "{q}"'),
    _dork(3666, "ma_sjc_appeals", "Massachusetts SJC & Appeals Court", "us_state_courts", 'site:mass.gov/orgs/supreme-judicial-court "{q}" OR site:ma-appellatecourts.org "{q}"'),
    _dork(3667, "mi_courts_appellate", "Michigan Supreme & Court of Appeals", "us_state_courts", 'site:courts.michigan.gov "{q}"'),
    _dork(3668, "mn_mncourts_appellate", "Minnesota Supreme & Appellate Courts", "us_state_courts", 'site:mncourts.gov "{q}"'),
    _dork(3669, "ms_courts_appellate", "Mississippi Supreme & Appellate Courts", "us_state_courts", 'site:courts.ms.gov "{q}"'),
    _dork(3670, "mo_courts_appellate", "Missouri Supreme & Appellate Courts", "us_state_courts", 'site:courts.mo.gov "{q}"'),
    _dork(3671, "mt_courts_supreme", "Montana Supreme Court Dockets", "us_state_courts", 'site:courts.mt.gov "{q}"'),
    _dork(3672, "ne_supremecourt", "Nebraska Supreme & Appellate Courts", "us_state_courts", 'site:supremecourt.nebraska.gov "{q}"'),
    _dork(3673, "nv_nvcourts_appellate", "Nevada Supreme & Court of Appeals", "us_state_courts", 'site:nvcourts.gov "{q}"'),
    _dork(3674, "nh_courts_supreme", "New Hampshire Supreme Court", "us_state_courts", 'site:courts.nh.gov "{q}"'),
    _dork(3675, "nj_njcourts_appellate", "New Jersey Supreme & Appellate Division", "us_state_courts", 'site:njcourts.gov "{q}"'),
    _dork(3676, "nm_nmcourts_appellate", "New Mexico Supreme & Court of Appeals", "us_state_courts", 'site:nmcourts.gov "{q}"'),
    _dork(3677, "ny_nycourts_appellate", "New York Court of Appeals & Appellate Div", "us_state_courts", 'site:nycourts.gov "{q}"'),
    _dork(3678, "nc_nccourts_appellate", "North Carolina Supreme & Appellate Courts", "us_state_courts", 'site:nccourts.gov "{q}"'),
    _dork(3679, "nd_ndcourts_supreme", "North Dakota Supreme Court", "us_state_courts", 'site:ndcourts.gov "{q}"'),
    _dork(3680, "oh_supremecourt", "Ohio Supreme Court & Courts of Appeals", "us_state_courts", 'site:supremecourt.ohio.gov "{q}"'),
    _dork(3681, "ok_oscn_appellate", "Oklahoma OSCN Supreme & Appellate Dockets", "us_state_courts", 'site:oscn.net "{q}"'),
    _dork(3682, "or_ojd_appellate", "Oregon Supreme & Court of Appeals", "us_state_courts", 'site:courts.oregon.gov "{q}"'),
    _dork(3683, "pa_pacourts_appellate", "Pennsylvania Supreme, Superior & Commonwealth", "us_state_courts", 'site:pacourts.us "{q}"'),
    _dork(3684, "ri_courts_supreme", "Rhode Island Supreme Court", "us_state_courts", 'site:courts.ri.gov "{q}"'),
    _dork(3685, "sc_sccourts_appellate", "South Carolina Supreme & Court of Appeals", "us_state_courts", 'site:sccourts.org "{q}"'),
    _dork(3686, "tn_tncourts_appellate", "Tennessee Supreme & Appellate Courts", "us_state_courts", 'site:tncourts.gov "{q}"'),
    _dork(3687, "tx_txcourts_appellate", "Texas Supreme Court & Courts of Appeals", "us_state_courts", 'site:txcourts.gov "{q}"'),
    _dork(3688, "ut_utcourts_appellate", "Utah Supreme & Court of Appeals", "us_state_courts", 'site:utcourts.gov "{q}"'),
    _dork(3689, "va_vacourts_appellate", "Virginia Supreme & Court of Appeals", "us_state_courts", 'site:vacourts.gov "{q}"'),
    _dork(3690, "wa_courts_appellate", "Washington Supreme & Court of Appeals", "us_state_courts", 'site:courts.wa.gov "{q}"'),

    # =========================================================================
    # PILLAR 3 (3691-3765): UK, CA, AU, EU & Commonwealth Municipal/Land/Probate (75)
    # =========================================================================
    # Direct JSON APIs (10)
    _json_spec(
        3691, "uk_land_registry_price_paid", "UK HM Land Registry Price Paid Open Data",
        "uk_land_property",
        "https://landregistry.data.gov.uk/data/ppi/transaction-record.json?_pageSize=6&propertyAddress.street={q}",
        list_path="result.items",
        targets=("location", "keyword"),
    ),
    _json_spec(
        3692, "uk_the_gazette_insolvency", "The Gazette (UK) Official Insolvency & Probate",
        "uk_gazette_insolvency",
        "https://www.thegazette.co.uk/all-notices/notice/data.json?text={q}",
        list_path="entry",
        targets=_PERSON_CORP,
    ),
    _json_spec(
        3693, "uk_legislation_gov_api", "UK Legislation.gov.uk Open Data",
        "uk_public_records",
        "https://www.legislation.gov.uk/search?title={q}&results-count=6",
        targets=_PERSON_CORP,
    ),
    _json_spec(
        3694, "ca_open_gov_ckan", "Canada Open Government Municipal & Federal Datasets",
        "canada_public_records",
        "https://open.canada.ca/data/en/api/3/action/package_search?q={q}&rows=6",
        list_path="result.results",
        targets=_ALL_TARGETS,
    ),
    _json_spec(
        3695, "au_data_gov_ckan", "Australia data.gov.au Municipal & State Datasets",
        "australia_public_records",
        "https://data.gov.au/data/api/3/action/package_search?q={q}&rows=6",
        list_path="result.results",
        targets=_ALL_TARGETS,
    ),
    _json_spec(
        3696, "eu_data_europa_search", "EU Official Open Data Portal (data.europa.eu)",
        "eu_public_records",
        "https://data.europa.eu/api/hub/search/search?q={q}&limit=6",
        list_path="result.results",
        targets=_ALL_TARGETS,
    ),
    _json_spec(
        3697, "uk_data_gov_ckan", "UK data.gov.uk Local Authority & Land Datasets",
        "uk_public_records",
        "https://data.gov.uk/api/action/package_search?q={q}&rows=6",
        list_path="result.results",
        targets=_ALL_TARGETS,
    ),
    _json_spec(
        3698, "ie_data_gov_ckan", "Ireland data.gov.ie Municipal & Property Data",
        "eu_public_records",
        "https://data.gov.ie/api/3/action/package_search?q={q}&rows=6",
        list_path="result.results",
        targets=_ALL_TARGETS,
    ),
    _json_spec(
        3699, "nz_data_govt_ckan", "New Zealand data.govt.nz Local & Gazette Data",
        "commonwealth_public_records",
        "https://catalogue.data.govt.nz/api/3/action/package_search?q={q}&rows=6",
        list_path="result.results",
        targets=_ALL_TARGETS,
    ),
    _json_spec(
        3700, "sg_data_gov_ckan", "Singapore data.gov.sg Municipal & Registry Data",
        "commonwealth_public_records",
        "https://api-production.data.gov.sg/v2/public/api/datasets?page=1&size=6&search={q}",
        list_path="data.datasets",
        targets=_ALL_TARGETS,
    ),
    # UK Municipal, Land, Probate, Insolvency & Gazette (20)
    _dork(3701, "uk_probate_find_will", "UK HMCTS Find a Will & Probate Search", "uk_probate_insolvency", 'site:probatesearch.service.gov.uk "{q}"'),
    _dork(3702, "uk_insolvency_register", "UK Individual Insolvency Register", "uk_probate_insolvency", 'site:insolvencydirect.bis.gov.uk "{q}"'),
    _dork(3703, "uk_bailii_courts", "UK & Ireland BAILII Case Law & Tribunals", "uk_courts", 'site:bailii.org "{q}"'),
    _dork(3704, "uk_caselaw_national_archives", "UK National Archives Find Case Law", "uk_courts", 'site:caselaw.nationalarchives.gov.uk "{q}"'),
    _dork(3705, "uk_london_gazette_notices", "London Gazette Official Notices", "uk_gazette_insolvency", 'site:thegazette.co.uk/London "{q}"'),
    _dork(3706, "uk_edinburgh_gazette", "Edinburgh Gazette Official Notices", "uk_gazette_insolvency", 'site:thegazette.co.uk/Edinburgh "{q}"'),
    _dork(3707, "uk_belfast_gazette", "Belfast Gazette Official Notices", "uk_gazette_insolvency", 'site:thegazette.co.uk/Belfast "{q}"'),
    _dork(3708, "uk_ros_scotland_land", "Registers of Scotland Land & Property", "uk_land_property", 'site:ros.gov.uk "{q}"'),
    _dork(3709, "uk_nidirect_land_property", "Northern Ireland Land & Property Services", "uk_land_property", 'site:nidirect.gov.uk "{q}" ("land" OR "probate" OR "rates")'),
    _dork(3710, "uk_london_councils_planning", "Greater London Authority & Borough Planning", "uk_municipal", 'site:london.gov.uk "{q}"'),
    _dork(3711, "uk_manchester_council", "Manchester City Council Public Records", "uk_municipal", 'site:manchester.gov.uk "{q}"'),
    _dork(3712, "uk_birmingham_council", "Birmingham City Council Public Records", "uk_municipal", 'site:birmingham.gov.uk "{q}"'),
    _dork(3713, "uk_leeds_council", "Leeds City Council Planning & Licences", "uk_municipal", 'site:leeds.gov.uk "{q}"'),
    _dork(3714, "uk_glasgow_council", "Glasgow City Council Public Registers", "uk_municipal", 'site:glasgow.gov.uk "{q}"'),
    _dork(3715, "uk_edinburgh_council", "City of Edinburgh Council Planning & Minutes", "uk_municipal", 'site:edinburgh.gov.uk "{q}"'),
    _dork(3716, "uk_westminster_planning", "Westminster City Council Planning & Licensing", "uk_municipal", 'site:westminster.gov.uk "{q}"'),
    _dork(3717, "uk_voa_business_rates", "UK Valuation Office Agency Business Rates", "uk_land_property", 'site:tax.service.gov.uk/business-rates-find "{q}"'),
    _dork(3718, "uk_charity_commission_ew", "Charity Commission England & Wales", "uk_public_records", 'site:register-of-charities.charitycommission.gov.uk "{q}"'),
    _dork(3719, "uk_oscr_scottish_charities", "Scottish Charity Regulator (OSCR)", "uk_public_records", 'site:oscr.org.uk "{q}"'),
    _dork(3720, "uk_electoral_commission_reg", "UK Electoral Commission Registers", "uk_voter_records", 'site:electoralcommission.org.uk "{q}"'),
    # Canada Municipal, Land, Probate, Insolvency & Gazette (15)
    _dork(3721, "ca_canlii_courts", "CanLII Canadian Legal Information Institute", "canada_courts", 'site:canlii.org "{q}"'),
    _dork(3722, "ca_gazette_official", "Canada Gazette Official Government Notices", "canada_gazette", 'site:gazette.gc.ca "{q}"'),
    _dork(3723, "ca_osb_insolvency", "Canada Office of the Superintendent of Bankruptcy", "canada_insolvency", 'site:ised-isde.canada.ca "{q}" ("bankruptcy" OR "insolvency")'),
    _dork(3724, "ca_scc_supreme_court", "Supreme Court of Canada Case Information", "canada_courts", 'site:scc-csc.ca "{q}"'),
    _dork(3725, "ca_ontario_gazette", "Ontario Gazette & Provincial Notices", "canada_gazette", 'site:ontario.ca "{q}" ("gazette" OR "land" OR "probate")'),
    _dork(3726, "ca_toronto_municipal", "City of Toronto Municipal & Property Records", "canada_municipal", 'site:toronto.ca "{q}"'),
    _dork(3727, "ca_vancouver_municipal", "City of Vancouver Municipal & Permits", "canada_municipal", 'site:vancouver.ca "{q}"'),
    _dork(3728, "ca_montreal_municipal", "Ville de Montréal Municipal & Property Roll", "canada_municipal", 'site:montreal.ca "{q}"'),
    _dork(3729, "ca_calgary_property", "City of Calgary Property Assessment & Permits", "canada_municipal", 'site:calgary.ca "{q}"'),
    _dork(3730, "ca_bc_assessment_ltsa", "British Columbia Assessment & Land Title (LTSA)", "canada_land_property", 'site:bcassessment.ca "{q}" OR site:ltsa.ca "{q}"'),
    _dork(3731, "ca_quebec_rdprm_registre", "Quebec Gazette Officielle & Registre Foncier", "canada_gazette", 'site:publicationsduquebec.gouv.qc.ca "{q}"'),
    _dork(3732, "ca_alberta_kings_printer", "Alberta King's Printer & Gazette", "canada_gazette", 'site:kings-printer.alberta.ca "{q}"'),
    _dork(3733, "ca_nova_scotia_gazette", "Nova Scotia Royal Gazette & Property", "canada_gazette", 'site:novascotia.ca "{q}" ("gazette" OR "property")'),
    _dork(3734, "ca_elections_canada", "Elections Canada Political Contributions & Entities", "canada_voter_records", 'site:elections.ca "{q}"'),
    _dork(3735, "ca_lobbying_commissioner", "Canada Office of the Commissioner of Lobbying", "canada_public_records", 'site:lobbycanada.gc.ca "{q}"'),
    # Australia & New Zealand Municipal, Land, Probate, Insolvency & Gazette (15)
    _dork(3736, "au_austlii_courts", "AustLII Australasian Legal Information", "australia_courts", 'site:austlii.edu.au "{q}"'),
    _dork(3737, "au_federal_register_leg", "Australia Federal Register of Legislation", "australia_gazette", 'site:legislation.gov.au "{q}"'),
    _dork(3738, "au_asic_insolvency_notices", "ASIC Published Insolvency & Corporate Notices", "australia_insolvency", 'site:publishednotices.asic.gov.au "{q}"'),
    _dork(3739, "au_afsa_bankruptcy", "Australian Financial Security Authority (AFSA)", "australia_insolvency", 'site:afsa.gov.au "{q}"'),
    _dork(3740, "au_nsw_caselaw_probate", "NSW Caselaw & Supreme Court Probate Notices", "australia_courts", 'site:caselaw.nsw.gov.au "{q}"'),
    _dork(3741, "au_nsw_gazette_land", "NSW Government Gazette & Valuer General", "australia_gazette", 'site:gazette.legislation.nsw.gov.au "{q}"'),
    _dork(3742, "au_vic_gazette_land", "Victoria Government Gazette & Landata", "australia_gazette", 'site:gazette.vic.gov.au "{q}"'),
    _dork(3743, "au_qld_gazette_courts", "Queensland Government Gazette & Courts", "australia_gazette", 'site:publications.qld.gov.au "{q}"'),
    _dork(3744, "au_wa_gazette_landgate", "Western Australia Gazette & Landgate", "australia_gazette", 'site:legislation.wa.gov.au "{q}"'),
    _dork(3745, "au_sa_gazette_courts", "South Australia Government Gazette", "australia_gazette", 'site:governmentgazette.sa.gov.au "{q}"'),
    _dork(3746, "au_sydney_municipal", "City of Sydney Development & Council Records", "australia_municipal", 'site:cityofsydney.nsw.gov.au "{q}"'),
    _dork(3747, "au_melbourne_municipal", "City of Melbourne Planning & Property", "australia_municipal", 'site:melbourne.vic.gov.au "{q}"'),
    _dork(3748, "nz_gazette_official", "New Zealand Gazette Official Notices", "commonwealth_gazette", 'site:gazette.govt.nz "{q}"'),
    _dork(3749, "nz_linz_land_titles", "Land Information New Zealand (LINZ)", "commonwealth_land_property", 'site:linz.govt.nz "{q}"'),
    _dork(3750, "nz_insolvency_trustee", "New Zealand Insolvency & Trustee Service", "commonwealth_insolvency", 'site:insolvency.govt.nz "{q}"'),
    # EU & Commonwealth Municipal, Land, Probate, Insolvency & Gazette (15)
    _dork(3751, "eu_eur_lex_oj", "EU EUR-Lex Official Journal of the European Union", "eu_gazette", 'site:eur-lex.europa.eu "{q}"'),
    _dork(3752, "eu_ejustice_insolvency", "EU e-Justice Insolvency & Land Registers", "eu_insolvency", 'site:e-justice.europa.eu "{q}"'),
    _dork(3753, "ie_iris_oifigiuil", "Ireland Iris Oifigiúil Official Gazette", "eu_gazette", 'site:irisoifigiuil.ie "{q}"'),
    _dork(3754, "ie_courts_probate", "Ireland Courts Service & Probate Office", "eu_courts", 'site:courts.ie "{q}"'),
    _dork(3755, "fr_bodacc_insolvency", "France BODACC Commercial & Insolvency Notices", "eu_insolvency", 'site:bodacc.fr "{q}"'),
    _dork(3756, "fr_legifrance_gazette", "France Légifrance Journal Officiel", "eu_gazette", 'site:legifrance.gouv.fr "{q}"'),
    _dork(3757, "de_insolvenzbekanntmachungen", "Germany Insolvency Announcements Portal", "eu_insolvency", 'site:insolvenzbekanntmachungen.de "{q}"'),
    _dork(3758, "de_bundesanzeiger", "Germany Bundesanzeiger Federal Gazette", "eu_gazette", 'site:bundesanzeiger.de "{q}"'),
    _dork(3759, "es_boe_gazette", "Spain BOE Boletín Oficial del Estado", "eu_gazette", 'site:boe.es "{q}"'),
    _dork(3760, "it_gazzetta_ufficiale", "Italy Gazzetta Ufficiale", "eu_gazette", 'site:gazzettaufficiale.it "{q}"'),
    _dork(3761, "nl_rechtspraak_insolvency", "Netherlands Rechtspraak & Insolvency Register", "eu_courts", 'site:rechtspraak.nl "{q}"'),
    _dork(3762, "sg_egazette_official", "Singapore Government e-Gazette", "commonwealth_gazette", 'site:egazette.gov.sg "{q}"'),
    _dork(3763, "hk_gld_gazette", "Hong Kong Government Gazette", "commonwealth_gazette", 'site:gld.gov.hk/egazette "{q}"'),
    _dork(3764, "in_egazette_india", "India e-Gazette of India Official Notices", "commonwealth_gazette", 'site:egazette.gov.in "{q}"'),
    _dork(3765, "za_gov_gazette_saflii", "South Africa Government Gazette & SAFLII", "commonwealth_gazette", 'site:saflii.org "{q}" OR site:gpwonline.co.za "{q}"'),

    # =========================================================================
    # PILLAR 4 (3766-3820): Global Civil Registry, Vital Records & Legislative (55)
    # =========================================================================
    # Direct JSON APIs (10)
    _json_spec(
        3766, "govinfo_congress_hearings", "US GovInfo Congressional Hearings API",
        "us_legislative_hearings",
        "https://www.govinfo.gov/wssearch/rb/chrg?query={q}",
        list_path="results",
        targets=_ALL_TARGETS,
    ),
    _json_spec(
        3767, "uk_parliament_bills_api", "UK Parliament Bills & Legislative API",
        "uk_legislative_hearings",
        "https://bills-api.parliament.uk/api/v1/Bills?SearchTerm={q}&Take=6",
        list_path="items",
        targets=_ALL_TARGETS,
    ),
    _json_spec(
        3768, "uk_parliament_hansard_api", "UK Parliament Hansard Debates API",
        "uk_legislative_hearings",
        "https://hansard-api.parliament.uk/search.json?searchTerm={q}&take=6",
        list_path="Results",
        targets=_ALL_TARGETS,
    ),
    _json_spec(
        3769, "ca_openparliament_hansard", "Canada OpenParliament Debates & Bills API",
        "canada_legislative_hearings",
        "https://api.openparliament.ca/search/?q={q}&format=json",
        list_path="results",
        targets=_ALL_TARGETS,
    ),
    _json_spec(
        3770, "nara_archives_catalog_api", "US National Archives (NARA) Vital & Civil Catalog",
        "vital_civil_records",
        "https://catalog.archives.gov/api/v2/records/search?q={q}&limit=6",
        list_path="body.hits.hits",
        targets=_ALL_TARGETS,
    ),
    _json_spec(
        3771, "loc_chronicling_america_vital", "Library of Congress Historic Civil & Vital Notices",
        "vital_civil_records",
        "https://chroniclingamerica.loc.gov/search/pages/results/?andtext={q}&format=json&rows=6",
        list_path="items",
        targets=_ALL_TARGETS,
    ),
    _json_spec(
        3772, "archive_org_civil_vital", "Internet Archive Civil, Voter & Vital Indexes",
        "vital_civil_records",
        "https://archive.org/advancedsearch.php?q={q}+AND+collection:(genealogy+OR+us_census+OR+governmentpublications)&rows=6&output=json",
        list_path="response.docs",
        targets=_ALL_TARGETS,
    ),
    _json_spec(
        3773, "wikidata_civil_parliamentary", "Wikidata Civil Registry & Parliamentary Figures",
        "global_legislative_hearings",
        "https://www.wikidata.org/w/api.php?action=wbsearchentities&search={q}&language=en&format=json&limit=6",
        list_path="search",
        targets=_ALL_TARGETS,
    ),
    _json_spec(
        3774, "eu_parliament_opendata", "European Parliament Open Data Search",
        "eu_legislative_hearings",
        "https://data.europarl.europa.eu/api/v2/documents?search-term={q}&format=application%2Fld%2Bjson&limit=6",
        list_path="data",
        targets=_ALL_TARGETS,
    ),
    _json_spec(
        3775, "us_federal_register_hearings", "US Federal Register Public Hearings & Meetings",
        "us_legislative_hearings",
        "https://www.federalregister.gov/api/v1/documents.json?conditions[term]={q}&conditions[type][]=NOTICE&per_page=6",
        list_path="results",
        targets=_ALL_TARGETS,
    ),
    # Global Civil Registry & Vital-Records Index Portals (25)
    _dork(3776, "us_familysearch_vital_index", "FamilySearch Global Vital & Civil Records Index", "vital_civil_records", 'site:familysearch.org "{q}"'),
    _dork(3777, "us_usgenweb_vital_archives", "USGenWeb County Vital & Census Archives", "vital_civil_records", 'site:usgenweb.org "{q}"'),
    _dork(3778, "us_findagrave_vital_index", "Find A Grave Vital & Cemetery Index", "vital_civil_records", 'site:findagrave.com "{q}"'),
    _dork(3779, "us_billiongraves_index", "BillionGraves Global Burial & Vital Index", "vital_civil_records", 'site:billiongraves.com "{q}"'),
    _dork(3780, "uk_freebmd_vital_index", "UK FreeBMD Birth, Marriage & Death Index", "vital_civil_records", 'site:freebmd.org.uk "{q}"'),
    _dork(3781, "uk_gro_civil_registration", "UK General Register Office (GRO) Civil Index", "vital_civil_records", 'site:gro.gov.uk "{q}"'),
    _dork(3782, "uk_scotlandspeople_vital", "ScotlandsPeople Statutory Vital & Census", "vital_civil_records", 'site:scotlandspeople.gov.uk "{q}"'),
    _dork(3783, "ie_irishgenealogy_civil", "IrishGenealogy.ie Civil Birth/Marriage/Death", "vital_civil_records", 'site:irishgenealogy.ie "{q}"'),
    _dork(3784, "ca_bac_lac_civil_census", "Library and Archives Canada Census & Vital", "vital_civil_records", 'site:recherche-collection-search.bac-lac.gc.ca "{q}"'),
    _dork(3785, "au_nsw_bdm_index", "NSW Registry of Births Deaths & Marriages Index", "vital_civil_records", 'site:familyhistory.bdm.nsw.gov.au "{q}"'),
    _dork(3786, "au_vic_bdm_index", "Victoria BDM Historical Vital Index", "vital_civil_records", 'site:my.rio.bdm.vic.gov.au "{q}"'),
    _dork(3787, "au_qld_bdm_index", "Queensland BDM Historical Vital Index", "vital_civil_records", 'site:familyhistory.bdm.qld.gov.au "{q}"'),
    _dork(3788, "nz_bdm_historical_index", "New Zealand BDM Historical Vital Index", "vital_civil_records", 'site:bdmhistoricalrecords.dia.govt.nz "{q}"'),
    _dork(3789, "us_ca_vital_reclaim", "California Birth & Death Public Index (Reclaim)", "vital_civil_records", 'site:californiabirthindex.org "{q}"'),
    _dork(3790, "us_tx_dshs_vital_index", "Texas DSHS Vital Statistics Indexes", "vital_civil_records", 'site:dshs.texas.gov "{q}" ("vital" OR "birth" OR "marriage" OR "death")'),
    _dork(3791, "us_ny_vital_archives", "New York State Archives Vital & Civil Index", "vital_civil_records", 'site:archives.nysed.gov "{q}"'),
    _dork(3792, "us_wa_digital_archives", "Washington State Digital Archives Vital & Voter", "vital_civil_records", 'site:digitalarchives.wa.gov "{q}"'),
    _dork(3793, "us_mo_digital_heritage", "Missouri Secretary of State Death & Vital Index", "vital_civil_records", 'site:s1.sos.mo.gov "{q}"'),
    _dork(3794, "us_oh_historical_vital", "Ohio History Connection Death & Vital Index", "vital_civil_records", 'site:ohiohistory.org "{q}" ("death" OR "vital" OR "certificate")'),
    _dork(3795, "us_az_genealogy_vital", "Arizona DHS Genealogy Birth & Death Certificates", "vital_civil_records", 'site:genealogy.az.gov "{q}"'),
    _dork(3796, "us_ut_archives_vital", "Utah State Archives Death & Marriage Index", "vital_civil_records", 'site:archives.utah.gov "{q}"'),
    _dork(3797, "us_pa_archives_vital", "Pennsylvania State Archives Vital Indexes", "vital_civil_records", 'site:phmc.pa.gov "{q}" ("death" OR "birth" OR "vital")'),
    _dork(3798, "us_nc_vital_voter_ncsbe", "North Carolina State Board of Elections Public Data", "us_voter_records", 'site:ncsbe.gov "{q}"'),
    _dork(3799, "us_fl_dos_voter_records", "Florida Division of Elections Public Records", "us_voter_records", 'site:dos.fl.gov/elections "{q}"'),
    _dork(3800, "us_oh_sos_voter_files", "Ohio Secretary of State Voter & Campaign Files", "us_voter_records", 'site:ohiosos.gov "{q}"'),
    # Global Public Legislative & Parliamentary Hearing Records (20)
    _dork(3801, "us_congress_gov_hearings", "US Congress.gov Hearings, Bills & Committee Reports", "us_legislative_hearings", 'site:congress.gov "{q}"'),
    _dork(3802, "us_senate_committee_hearings", "US Senate Committee Hearings & Transcripts", "us_legislative_hearings", 'site:senate.gov "{q}" ("hearing" OR "testimony")'),
    _dork(3803, "us_house_committee_hearings", "US House Committee Hearings & Witness Lists", "us_legislative_hearings", 'site:house.gov "{q}" ("hearing" OR "testimony")'),
    _dork(3804, "us_cspan_congressional", "C-SPAN Congressional Hearings & Testimony", "us_legislative_hearings", 'site:c-span.org "{q}"'),
    _dork(3805, "us_ny_senate_hearings", "New York State Senate Public Hearings & Bills", "us_legislative_hearings", 'site:nysenate.gov "{q}"'),
    _dork(3806, "us_ca_leginfo_hearings", "California Legislature Bills & Committee Analyses", "us_legislative_hearings", 'site:leginfo.legislature.ca.gov "{q}"'),
    _dork(3807, "us_tx_capitol_hearings", "Texas Legislature Committee Hearings & Witnesses", "us_legislative_hearings", 'site:capitol.texas.gov "{q}"'),
    _dork(3808, "uk_parliament_committees", "UK Parliament Select Committee Evidence & Hearings", "uk_legislative_hearings", 'site:committees.parliament.uk "{q}"'),
    _dork(3809, "uk_scottish_parliament", "Scottish Parliament Official Report & Committees", "uk_legislative_hearings", 'site:parliament.scot "{q}"'),
    _dork(3810, "uk_senedd_wales_hearings", "Senedd Cymru / Welsh Parliament Proceedings", "uk_legislative_hearings", 'site:senedd.wales "{q}"'),
    _dork(3811, "ca_parl_gc_committees", "Parliament of Canada Committee Evidence (ourcommons)", "canada_legislative_hearings", 'site:ourcommons.ca "{q}"'),
    _dork(3812, "ca_senate_sencanada", "Senate of Canada Committee Hearings", "canada_legislative_hearings", 'site:sencanada.ca "{q}"'),
    _dork(3813, "au_aph_parlinfo_hearings", "Parliament of Australia ParlInfo & Senate Estimates", "australia_legislative_hearings", 'site:aph.gov.au "{q}"'),
    _dork(3814, "nz_parliament_hansard", "New Zealand Parliament Hansard & Select Committees", "commonwealth_legislative", 'site:parliament.nz "{q}"'),
    _dork(3815, "ie_oireachtas_debates", "Ireland Oireachtas Parliamentary Debates & Committees", "eu_legislative_hearings", 'site:oireachtas.ie "{q}"'),
    _dork(3816, "eu_europarl_hearings", "European Parliament Committee Hearings & Plenary", "eu_legislative_hearings", 'site:europarl.europa.eu "{q}"'),
    _dork(3817, "fr_assemblee_nationale", "France Assemblée Nationale Hearings & Reports", "eu_legislative_hearings", 'site:assemblee-nationale.fr "{q}"'),
    _dork(3818, "de_bundestag_dip", "Germany Bundestag DIP Parliamentary Records", "eu_legislative_hearings", 'site:bundestag.de "{q}"'),
    _dork(3819, "in_sansad_parliament", "India Sansad / Lok Sabha & Rajya Sabha Debates", "commonwealth_legislative", 'site:sansad.in "{q}"'),
    _dork(3820, "un_digital_library_hearings", "United Nations Digital Library & Assembly Records", "global_legislative_hearings", 'site:digitallibrary.un.org "{q}"'),
)


def _make_check_fn(spec: dict[str, Any]) -> Callable[[str], dict[str, Any]]:
    """Build a named OSINT check function bound to a single module spec."""
    def _check(target_value: str) -> dict[str, Any]:
        return _run_spec(spec, target_value)

    _check.__name__ = f"check_{spec['module']}"
    _check.__doc__ = f"Module {spec['id']}: {spec['label']} ({spec['category']})."
    return _check


BATCH_3521_3820_MODULES: dict[str, Callable[[str], dict[str, Any]]] = {}
_SPEC_BY_NAME: dict[str, dict[str, Any]] = {}

for _spec in MODULE_SPECS:
    _fn = _make_check_fn(_spec)
    _fn_name = _fn.__name__
    globals()[_fn_name] = _fn
    BATCH_3521_3820_MODULES[_fn_name] = _fn
    _SPEC_BY_NAME[_fn_name] = _spec

BATCH_FUNCTIONS = BATCH_3521_3820_MODULES


def run_batch_3521_3820(
    target_type: str,
    target_value: str,
    limit: int = 12,
) -> list[dict[str, Any]]:
    """Run eligible checks within the original batch limit, excluding search and link probes."""
    ttype = (target_type or "").strip().lower()
    value = _clean_query(target_value)
    if not value:
        return []

    if ttype == "all":
        applicable = list(MODULE_SPECS)
    elif ttype in SUPPORTED_TARGET_TYPES:
        applicable = [spec for spec in MODULE_SPECS if ttype in spec["targets"]]
    else:
        return []

    if not applicable:
        return []

    applicable.sort(key=lambda s: (s["priority"], s["id"]))
    selected = applicable[: max(1, int(limit))] if limit and limit > 0 else applicable

    results: list[tuple[int, dict[str, Any]]] = []
    from core.finding_quality import eligible_spec

    selected = [spec for spec in selected if eligible_spec(spec)]
    if not selected:
        return []
    with ThreadPoolExecutor(max_workers=6) as pool:
        futures = {
            pool.submit(BATCH_3521_3820_MODULES[f"check_{spec['module']}"], value): spec
            for spec in selected
        }
        for fut in as_completed(futures):
            spec = futures[fut]
            try:
                results.append((spec["id"], fut.result()))
            except Exception as exc:  # pragma: no cover
                results.append(
                    (
                        spec["id"],
                        make_result(
                            spec["module"],
                            spec["category"],
                            value,
                            found=False,
                            error=str(exc),
                        ),
                    )
                )
    results.sort(key=lambda item: item[0])
    return [item[1] for item in results]
