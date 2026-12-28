"""Modules 721-920: Americas Public Records, Genealogy, Courts, Voter/Property & Corporate Registries.

Covers US Federal APIs & Dorks, all 50 US State Corporate/Court/License/Lobbying portals,
US Genealogy & Military Archives, Canada, and Latin America & Caribbean registries.
All 200 modules are 100% free, zero-API-key checks returning the MODULE_CONTRACT.md schema:
  {"module": str, "category": str, "found": bool, "identifier": str,
   "url": str | None, "data": dict, "error": str | None}
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import html
import re
from typing import Any, Callable
from urllib.parse import quote, quote_plus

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
            return [], ["_dork_ddg_bing unavailable"]


_SUPPORTED_TARGET_TYPES = frozenset({"surname", "person", "company", "keyword", "username"})

_BOT_OR_EMPTY_MARKERS: tuple[str, ...] = (
    "cf-turnstile",
    "g-recaptcha",
    "hcaptcha",
    "verify you are human",
    "attention required! | cloudflare",
    "no results found",
    "0 results",
    "no records found",
    "nothing found",
)


def _clean_query(value: str) -> str:
    return re.sub(r"\s+", " ", (value or "").strip())


def _extract_path(payload: Any, path: str) -> Any:
    cur = payload
    for part in path.split("."):
        if isinstance(cur, dict):
            cur = cur.get(part)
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

    method = spec.get("method", "GET").upper()
    encoded = quote_plus(q)
    url = spec["endpoint"].replace("{q}", encoded).replace("{q_raw}", quote(q))
    headers = dict(spec.get("headers") or {})
    headers.setdefault("Accept", "application/json")

    if spec.get("numeric_only"):
        digits = re.sub(r"\D", "", q)
        if not digits:
            return _probe_dork(
                {
                    **spec,
                    "dork_template": spec.get("fallback_dork", '"{q}"'),
                },
                q,
            )
        url = spec["endpoint"].replace("{q}", digits)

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
                if isinstance(v, (str, int, float, bool))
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
        data={"source": spec["label"], "count": len(items), "records": cleaned_items} if found else {},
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
        data={"source": spec["label"], "query": dork_query, "count": len(hits), "hits": hits} if found else {},
        error="; ".join(errs) if (not found and errs) else None,
    )


def _probe_html_endpoint(spec: dict[str, Any], query: str) -> dict[str, Any]:
    """Fetch a public HTML search page and verify real entity hits without CAPTCHA bypass."""
    module_name = spec["module"]
    category = spec["category"]
    q = _clean_query(query)
    if not q:
        return make_result(module_name, category, query, found=False, error="Empty query")

    url = spec["endpoint"].replace("{q}", quote_plus(q))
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
            if clean and clean.lower() not in matches:
                matches.append(clean[:180])

    found = len(matches) > 0
    return make_result(
        module_name,
        category,
        q,
        found=found,
        url=url if found else None,
        data={"source": spec["label"], "count": len(matches), "matches": matches} if found else {},
        error=None,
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


def _dork(
    module: str,
    label: str,
    category: str,
    dork_template: str,
    targets: tuple[str, ...] = ("person", "surname", "company", "keyword"),
    priority: int = 2,
) -> dict[str, Any]:
    return {
        "module": module,
        "label": label,
        "category": category,
        "kind": "dork",
        "dork_template": dork_template,
        "targets": targets,
        "priority": priority,
    }


def _json_spec(
    module: str,
    label: str,
    category: str,
    endpoint: str,
    list_path: str,
    targets: tuple[str, ...] = ("person", "surname", "company", "keyword"),
    method: str = "GET",
    post_body: Callable[[str], dict[str, Any]] | None = None,
    headers: dict[str, str] | None = None,
    numeric_only: bool = False,
    fallback_dork: str = '"{q}"',
) -> dict[str, Any]:
    return {
        "module": module,
        "label": label,
        "category": category,
        "kind": "json",
        "endpoint": endpoint,
        "list_path": list_path,
        "targets": targets,
        "method": method,
        "post_body": post_body,
        "headers": headers,
        "numeric_only": numeric_only,
        "fallback_dork": fallback_dork,
        "priority": 1,
    }


def _html_spec(
    module: str,
    label: str,
    category: str,
    endpoint: str,
    hit_regex: str,
    targets: tuple[str, ...] = ("person", "surname", "company", "keyword"),
    priority: int = 2,
) -> dict[str, Any]:
    return {
        "module": module,
        "label": label,
        "category": category,
        "kind": "html",
        "endpoint": endpoint,
        "hit_regex": hit_regex,
        "targets": targets,
        "priority": priority,
    }


# 50 US States for Secretary of State Corporate Registry Modules (751-800)
_US_STATES_SOS: tuple[tuple[str, str, str], ...] = (
    ("al", "Alabama", "sos.alabama.gov"),
    ("ak", "Alaska", "commerce.alaska.gov"),
    ("az", "Arizona", "ecorp.azcc.gov"),
    ("ar", "Arkansas", "sos.arkansas.gov"),
    ("ca", "California", "bizfileonline.sos.ca.gov"),
    ("co", "Colorado", "sos.state.co.us"),
    ("ct", "Connecticut", "service.ct.gov"),
    ("de", "Delaware", "icis.corp.delaware.gov"),
    ("fl", "Florida", "search.sunbiz.org"),
    ("ga", "Georgia", "ecorp.sos.ga.gov"),
    ("hi", "Hawaii", "hbe.ehawaii.gov"),
    ("id", "Idaho", "sosbiz.idaho.gov"),
    ("il", "Illinois", "apps.ilsos.gov"),
    ("in", "Indiana", "bsd.sos.in.gov"),
    ("ia", "Iowa", "sos.iowa.gov"),
    ("ks", "Kansas", "sos.ks.gov"),
    ("ky", "Kentucky", "web.sos.ky.gov"),
    ("la", "Louisiana", "coraweb.sos.la.gov"),
    ("me", "Maine", "icrs.informe.org"),
    ("md", "Maryland", "egov.maryland.gov"),
    ("ma", "Massachusetts", "corp.sec.state.ma.us"),
    ("mi", "Michigan", "cofs.lara.state.mi.us"),
    ("mn", "Minnesota", "mblsportal.sos.state.mn.us"),
    ("ms", "Mississippi", "corp.sos.ms.gov"),
    ("mo", "Missouri", "bsd.sos.mo.gov"),
    ("mt", "Montana", "biz.sosmt.gov"),
    ("ne", "Nebraska", "nebraska.gov"),
    ("nv", "Nevada", "esos.nv.gov"),
    ("nh", "New Hampshire", "quickstart.sos.nh.gov"),
    ("nj", "New Jersey", "njportal.com"),
    ("nm", "New Mexico", "portal.sos.state.nm.us"),
    ("ny", "New York", "apps.dos.ny.gov"),
    ("nc", "North Carolina", "sosnc.gov"),
    ("nd", "North Dakota", "firststop.sos.nd.gov"),
    ("oh", "Ohio", "businesssearch.ohiosos.gov"),
    ("ok", "Oklahoma", "sos.ok.gov"),
    ("or", "Oregon", "egov.sos.state.or.us"),
    ("pa", "Pennsylvania", "file.dos.pa.gov"),
    ("ri", "Rhode Island", "business.sos.ri.gov"),
    ("sc", "South Carolina", "businessfilings.sc.gov"),
    ("sd", "South Dakota", "sosenterprise.sd.gov"),
    ("tn", "Tennessee", "tnbear.tn.gov"),
    ("tx", "Texas", "mycpa.cpa.state.tx.us"),
    ("ut", "Utah", "secure.utah.gov"),
    ("vt", "Vermont", "bizfilings.vermont.gov"),
    ("va", "Virginia", "cis.scc.virginia.gov"),
    ("wa", "Washington", "ccfs.sos.wa.gov"),
    ("wv", "West Virginia", "apps.wv.gov"),
    ("wi", "Wisconsin", "wdfi.org"),
    ("wy", "Wyoming", "wyobiz.wyo.gov"),
)


MODULE_SPECS: tuple[dict[str, Any], ...] = (
    # =========================================================================
    # 721-750: US Federal Public Records & Direct JSON APIs (30 modules)
    # =========================================================================
    _json_spec(
        "us_propublica_nonprofit",
        "ProPublica Nonprofit Explorer",
        "us_federal_records",
        "https://projects.propublica.org/nonprofits/api/v2/search.json?q={q}",
        "organizations",
        targets=("company", "person", "surname", "keyword"),
    ),
    _json_spec(
        "us_fec_candidates",
        "FEC Federal Candidates API",
        "us_federal_records",
        "https://api.open.fec.gov/v1/candidates/search/?q={q}&api_key=DEMO_KEY",
        "results",
        targets=("person", "surname", "keyword"),
    ),
    _json_spec(
        "us_fec_committees",
        "FEC Political Committees API",
        "us_federal_records",
        "https://api.open.fec.gov/v1/committees/?q={q}&api_key=DEMO_KEY",
        "results",
        targets=("company", "person", "keyword"),
    ),
    _json_spec(
        "us_federal_register",
        "US Federal Register API",
        "us_federal_records",
        "https://www.federalregister.gov/api/v1/documents.json?conditions[term]={q}&per_page=5",
        "results",
        targets=("company", "person", "surname", "keyword"),
    ),
    _json_spec(
        "us_courtlistener_opinions",
        "CourtListener Federal & State Case Law",
        "us_courts",
        "https://www.courtlistener.com/api/rest/v3/search/?q={q}",
        "results",
        targets=("person", "surname", "company", "keyword"),
    ),
    _json_spec(
        "us_chronicling_america",
        "Library of Congress Chronicling America",
        "us_archives",
        "https://chroniclingamerica.loc.gov/search/pages/results/?andtext={q}&format=json",
        "items",
        targets=("surname", "person", "company", "keyword"),
    ),
    _json_spec(
        "us_usaspending_awards",
        "USAspending.gov Federal Awards",
        "us_federal_records",
        "https://api.usaspending.gov/api/v2/search/spending_by_award/",
        "results",
        targets=("company", "person", "keyword"),
        method="POST",
        post_body=lambda q: {
            "fields": ["Award ID", "Recipient Name", "Award Amount", "Awarding Agency"],
            "filters": {"keywords": [q], "award_type_codes": ["A", "B", "C", "D"]},
            "limit": 5,
            "page": 1,
        },
    ),
    _json_spec(
        "us_sec_edgar_efts",
        "SEC EDGAR Full-Text Filings",
        "us_corporate",
        "https://efts.sec.gov/LATEST/search-index?q={q}",
        "hits.hits",
        targets=("company", "person", "surname", "keyword"),
        headers={"User-Agent": "KeryxOSINT research@example.org"},
    ),
    _json_spec(
        "us_fda_enforcement",
        "openFDA Enforcement & Recalls",
        "us_federal_records",
        "https://api.fda.gov/food/enforcement.json?search={q}&limit=5",
        "results",
        targets=("company", "keyword"),
    ),
    _json_spec(
        "us_clinicaltrials",
        "ClinicalTrials.gov Study Registry",
        "us_federal_records",
        "https://clinicaltrials.gov/api/v2/studies?query.term={q}&pageSize=5",
        "studies",
        targets=("person", "company", "keyword"),
    ),
    _json_spec(
        "us_loc_collections",
        "Library of Congress Digital Collections",
        "us_archives",
        "https://www.loc.gov/search/?q={q}&fo=json",
        "results",
        targets=("surname", "person", "company", "keyword"),
    ),
    _json_spec(
        "us_fdic_institutions",
        "FDIC BankFind Institutions API",
        "us_corporate",
        "https://banks.data.fdic.gov/api/institutions?search={q}&limit=5",
        "data",
        targets=("company", "keyword"),
    ),
    _json_spec(
        "us_senate_lda_lobbying",
        "US Senate Lobbying Disclosure Act API",
        "us_federal_records",
        "https://lda.senate.gov/api/v1/filings/?search={q}&page_size=5",
        "results",
        targets=("person", "surname", "company", "keyword"),
    ),
    _json_spec(
        "us_epa_echo_facilities",
        "EPA ECHO Environmental Facilities API",
        "us_federal_records",
        "https://echodata.epa.gov/echo/dfr_rest_services.get_facilities?output=JSON&p_fn={q}",
        "Results.Facilities",
        targets=("company", "keyword"),
    ),
    _dork("us_uspto_trademarks", "USPTO Trademark & Patent Filings", "us_corporate", 'site:uspto.gov "{q}"'),
    _dork("us_fcc_uls_licenses", "FCC Universal Licensing System", "us_federal_records", 'site:wireless2.fcc.gov "{q}"'),
    _dork("us_faa_registry", "FAA Aircraft & Airmen Registry", "us_federal_records", 'site:registry.faa.gov "{q}"'),
    _dork("us_sam_gov_entities", "SAM.gov Exclusions & Entities", "us_federal_records", 'site:sam.gov "{q}"'),
    _dork("us_pacer_recap_dockets", "PACER / RECAP Federal Dockets", "us_courts", 'site:courtlistener.com/docket "{q}"'),
    _dork("us_bop_inmates", "Federal Bureau of Prisons Records", "us_courts", 'site:bop.gov "{q}"'),
    _dork("us_house_disclosures", "US House Financial Disclosures", "us_federal_records", 'site:disclosures-clerk.house.gov "{q}"'),
    _dork("us_senate_efd", "US Senate Financial Disclosures", "us_federal_records", 'site:efdsearch.senate.gov "{q}"'),
    _dork("us_dol_osha", "OSHA Workplace Inspections", "us_federal_records", 'site:osha.gov "{q}"'),
    _dork("us_nhtsa_safety", "NHTSA Safety & Recall Filings", "us_federal_records", 'site:nhtsa.gov "{q}"'),
    _dork("us_uscg_vessels", "US Coast Guard Vessel Docs", "us_federal_records", 'site:cgmix.uscg.mil "{q}"'),
    _dork("us_irs_exempt_orgs", "IRS Tax Exempt Organization Search", "us_federal_records", 'site:apps.irs.gov/app/eos "{q}"'),
    _dork("us_ftc_cases", "FTC Enforcement & Cases", "us_courts", 'site:ftc.gov/legal-library "{q}"'),
    _dork("us_doj_press", "US DOJ Press & Indictments", "us_courts", 'site:justice.gov "{q}"'),
    _dork("us_sec_litigation", "SEC Litigation Releases", "us_courts", 'site:sec.gov/litigation "{q}"'),
    _dork("us_cftc_enforcement", "CFTC Enforcement Actions", "us_courts", 'site:cftc.gov/PressRoom "{q}"'),

    # =========================================================================
    # 751-800: All 50 US State Secretary of State Corporate Registries (50 modules)
    # =========================================================================
    *(
        _dork(
            f"us_{abbr}_sos_corp",
            f"{state_name} Secretary of State Corporate Registry",
            "us_state_corporate",
            f'site:{domain} "{{q}}"',
            targets=("company", "person", "surname", "keyword"),
            priority=3,
        )
        for abbr, state_name, domain in _US_STATES_SOS
    ),

    # =========================================================================
    # 801-830: US State Courts, Licenses, Lobbying, Voter & Property (30 modules)
    # =========================================================================
    _dork("us_ca_courts", "California State Courts", "us_courts", 'site:courts.ca.gov "{q}"'),
    _dork("us_ny_ecourts", "New York Unified Court System", "us_courts", 'site:nycourts.gov "{q}"'),
    _dork("us_tx_courts", "Texas Judicial Branch", "us_courts", 'site:txcourts.gov "{q}"'),
    _dork("us_fl_courts", "Florida State Courts", "us_courts", 'site:flcourts.gov "{q}"'),
    _dork("us_il_courts", "Illinois State Courts", "us_courts", 'site:illinoiscourts.gov "{q}"'),
    _dork("us_pa_ujs_courts", "Pennsylvania Unified Judicial System", "us_courts", 'site:pacourts.us "{q}"'),
    _dork("us_oh_courts", "Ohio Supreme & Appellate Courts", "us_courts", 'site:supremecourt.ohio.gov "{q}"'),
    _dork("us_ga_courts", "Georgia Judicial Council", "us_courts", 'site:georgiacourts.gov "{q}"'),
    _dork("us_nc_courts", "North Carolina Judicial Branch", "us_courts", 'site:nccourts.gov "{q}"'),
    _dork("us_nj_courts", "New Jersey Courts", "us_courts", 'site:njcourts.gov "{q}"'),
    _dork("us_va_courts", "Virginia Judicial System", "us_courts", 'site:vacourts.gov "{q}"'),
    _dork("us_wa_courts", "Washington State Courts", "us_courts", 'site:courts.wa.gov "{q}"'),
    _dork("us_ma_courts", "Massachusetts Trial Court", "us_courts", 'site:mass.gov/orgs/trial-court "{q}"'),
    _dork("us_az_courts", "Arizona Judicial Branch", "us_courts", 'site:azcourts.gov "{q}"'),
    _dork("us_co_courts", "Colorado Judicial Branch", "us_courts", 'site:courts.state.co.us "{q}"'),
    _dork("us_mi_courts", "Michigan Courts", "us_courts", 'site:courts.michigan.gov "{q}"'),
    _dork("us_mn_courts", "Minnesota Judicial Branch", "us_courts", 'site:mncourts.gov "{q}"'),
    _dork("us_dc_courts", "District of Columbia Courts", "us_courts", 'site:dccourts.gov "{q}"'),
    _dork("us_ca_dca_license", "California DCA Professional Licenses", "us_licenses", 'site:search.dca.ca.gov "{q}"'),
    _dork("us_ny_op_license", "New York Office of Professions", "us_licenses", 'site:op.nysed.gov "{q}"'),
    _dork("us_tx_tdlr_license", "Texas TDLR Professional Licenses", "us_licenses", 'site:tdlr.texas.gov "{q}"'),
    _dork("us_fl_dbpr_license", "Florida DBPR Professional Licenses", "us_licenses", 'site:myfloridalicense.com "{q}"'),
    _dork("us_il_idfpr_license", "Illinois IDFPR Professional Licenses", "us_licenses", 'site:idfpr.illinois.gov "{q}"'),
    _dork("us_ca_calaccess", "California Cal-Access Lobbying & Campaign", "us_lobbying", 'site:cal-access.sos.ca.gov "{q}"'),
    _dork("us_ny_coelig_lobbying", "New York COELIG Lobbying", "us_lobbying", 'site:ethics.ny.gov "{q}"'),
    _dork("us_tx_ethics", "Texas Ethics Commission Filings", "us_lobbying", 'site:ethics.state.tx.us "{q}"'),
    _dork("us_voterrecords_public", "US Public Voter Registration Archive", "us_voter_property", 'site:voterrecords.com "{q}"'),
    _dork("us_missingmoney_unclaimed", "NAUPA MissingMoney Unclaimed Property", "us_voter_property", 'site:missingmoney.com "{q}"'),
    _dork("us_county_assessor_dork", "US County Assessor & Property Deeds", "us_voter_property", '"{q}" ("county assessor" OR "property appraiser" OR "deed") site:.gov'),
    _dork("us_followthemoney_state", "FollowTheMoney State Campaign Finance", "us_lobbying", 'site:followthemoney.org "{q}"'),

    # =========================================================================
    # 831-860: US Genealogy, Obituaries, Vital & Military Archives (30 modules)
    # =========================================================================
    _json_spec(
        "us_nara_archives_api",
        "NARA National Archives Catalog API",
        "genealogy",
        "https://catalog.archives.gov/api/v2/records/search?q={q}&limit=5",
        "body.hits.hits",
        targets=("surname", "person", "company", "keyword"),
    ),
    _json_spec(
        "us_wikitree_api",
        "WikiTree Genealogy API",
        "genealogy",
        "https://api.wikitree.com/api.php?action=searchPerson&LastName={q}&limit=5&format=json",
        "0.matches",
        targets=("surname", "person"),
    ),
    _dork("gen_familysearch", "FamilySearch Genealogy Records", "genealogy", 'site:familysearch.org "{q}"'),
    _dork("gen_findagrave", "Find A Grave Memorials", "genealogy", 'site:findagrave.com "{q}"'),
    _dork("gen_billiongraves", "BillionGraves Cemetery Records", "genealogy", 'site:billiongraves.com "{q}"'),
    _dork("gen_rootsweb", "RootsWeb Genealogy Archives", "genealogy", 'site:rootsweb.com "{q}"'),
    _dork("gen_usgenweb", "USGenWeb Project Archives", "genealogy", 'site:usgenweb.org "{q}"'),
    _dork("gen_fold3_military", "Fold3 Military & Veterans Archives", "genealogy", 'site:fold3.com "{q}"'),
    _dork("gen_legacy_obits", "Legacy.com Obituaries", "genealogy", 'site:legacy.com "{q}"'),
    _dork("gen_newspapers_com", "Newspapers.com Historical Clips", "genealogy", 'site:newspapers.com "{q}"'),
    _dork("gen_ancestry_public", "Ancestry Public Records & Trees", "genealogy", 'site:ancestry.com "{q}"'),
    _dork("gen_myheritage", "MyHeritage Public Profiles", "genealogy", 'site:myheritage.com "{q}"'),
    _dork("gen_geneanet", "Geneanet Family Trees", "genealogy", 'site:geneanet.org "{q}"'),
    _dork("gen_ellis_island", "Ellis Island Passenger Manifests", "genealogy", 'site:heritage.statueofliberty.org "{q}"'),
    _dork("gen_nps_civil_war", "NPS Civil War Soldiers & Sailors", "genealogy", 'site:nps.gov/civilwar "{q}"'),
    _dork("gen_abmc_burials", "American Battle Monuments Commission", "genealogy", 'site:abmc.gov "{q}"'),
    _dork("gen_va_gravesite", "VA Nationwide Gravesite Locator", "genealogy", 'site:gravelocator.cem.va.gov "{q}"'),
    _dork("gen_ssdi_dork", "Social Security Death Index Archives", "genealogy", '"{q}" "Social Security Death Index"'),
    _dork("gen_genealogybank", "GenealogyBank Historical Obituaries", "genealogy", 'site:genealogybank.com "{q}"'),
    _dork("gen_newspaperarchive", "NewspaperArchive Historical Search", "genealogy", 'site:newspaperarchive.com "{q}"'),
    _dork("gen_elephind", "Elephind Historical Newspapers", "genealogy", 'site:elephind.com "{q}"'),
    _dork("gen_cyndislist", "Cyndi's List Genealogy Index", "genealogy", 'site:cyndislist.com "{q}"'),
    _dork("gen_deadfred", "DeadFred Genealogy Photo Archive", "genealogy", 'site:deadfred.com "{q}"'),
    _dork("gen_interment", "Interment.net Cemetery Transcriptions", "genealogy", 'site:interment.net "{q}"'),
    _dork("gen_ancientfaces", "AncientFaces Family Biographies", "genealogy", 'site:ancientfaces.com "{q}"'),
    _dork("gen_tributearchive", "Tribute Archive Obituaries", "genealogy", 'site:tributearchive.com "{q}"'),
    _dork("gen_echovita", "Echovita Obituaries & Notices", "genealogy", 'site:echovita.com "{q}"'),
    _dork("gen_dignitymemorial", "Dignity Memorial Obituaries", "genealogy", 'site:dignitymemorial.com "{q}"'),
    _dork("gen_werelate", "WeRelate Genealogy Wiki", "genealogy", 'site:werelate.org "{q}"'),
    _dork("gen_geni_profiles", "Geni.com Public Family Trees", "genealogy", 'site:geni.com "{q}"'),

    # =========================================================================
    # 861-880: Canada Public Records, Courts & Registries (20 modules)
    # =========================================================================
    _json_spec(
        "ca_open_canada_api",
        "Open Canada CKAN Datasets API",
        "canada_public_records",
        "https://open.canada.ca/data/api/3/action/package_search?q={q}&rows=5",
        "result.results",
        targets=("company", "person", "surname", "keyword"),
    ),
    _dork("ca_corporations_canada", "Corporations Canada Federal Registry", "canada_corporate", 'site:ised-isde.canada.ca "{q}"'),
    _dork("ca_sedar_plus", "SEDAR+ Canadian Securities Filings", "canada_corporate", 'site:sedarplus.ca "{q}"'),
    _dork("ca_canlii_courts", "CanLII Canadian Legal Decisions", "canada_courts", 'site:canlii.org "{q}"'),
    _dork("ca_ontario_registry", "Ontario Business Registry", "canada_corporate", 'site:ontario.ca "{q}" ("business" OR "corporation")'),
    _dork("ca_bc_registry", "BC Corporate & Business Registry", "canada_corporate", 'site:bcregistry.ca "{q}"'),
    _dork("ca_quebec_req", "Quebec Registraire des entreprises (REQ)", "canada_corporate", 'site:registreentreprises.gouv.qc.ca "{q}"'),
    _dork("ca_alberta_corp", "Alberta Corporate Registry", "canada_corporate", 'site:alberta.ca "{q}" ("corporation" OR "registry")'),
    _dork("ca_nova_scotia_rjsc", "Nova Scotia Registry of Joint Stock Companies", "canada_corporate", 'site:rjsc.novascotia.ca "{q}"'),
    _dork("ca_manitoba_companies", "Manitoba Companies Office", "canada_corporate", 'site:companiesoffice.gov.mb.ca "{q}"'),
    _dork("ca_saskatchewan_isc", "Saskatchewan ISC Corporate Registry", "canada_corporate", 'site:isc.ca "{q}"'),
    _dork("ca_new_brunswick_corp", "New Brunswick Corporate Affairs", "canada_corporate", 'site:pxw2.snb.ca "{q}"'),
    _dork("ca_lobbyists_registry", "Office of the Commissioner of Lobbying Canada", "canada_public_records", 'site:lobbycanada.gc.ca "{q}"'),
    _dork("ca_elections_canada", "Elections Canada Political Contributions", "canada_public_records", 'site:elections.ca "{q}"'),
    _dork("ca_fintrac_penalties", "FINTRAC Administrative Penalties", "canada_public_records", 'site:fintrac-canafe.gc.ca "{q}"'),
    _dork("ca_osfi_entities", "OSFI Regulated Financial Institutions", "canada_corporate", 'site:osfi-bsif.gc.ca "{q}"'),
    _dork("ca_ciro_discipline", "CIRO / IIROC Disciplinary Notices", "canada_courts", 'site:ciro.ca "{q}"'),
    _dork("ca_csa_cease_trade", "CSA National Cease Trade Orders", "canada_courts", 'site:securities-administrators.ca "{q}"'),
    _dork("ca_canada_gazette", "Canada Gazette Official Notices", "canada_public_records", 'site:gazette.gc.ca "{q}"'),
    _dork("ca_bac_lac_archives", "Library and Archives Canada", "canada_public_records", 'site:bac-lac.gc.ca "{q}"'),

    # =========================================================================
    # 881-920: Latin America & Caribbean Registries, Tax & Courts (40 modules)
    # =========================================================================
    # Brazil (6)
    _json_spec(
        "br_brasilapi_cnpj",
        "BrasilAPI CNPJ Corporate Lookup",
        "latam_corporate",
        "https://brasilapi.com.br/api/cnpj/v1/{q}",
        "",
        targets=("company", "keyword"),
        numeric_only=True,
        fallback_dork='"{q}" ("CNPJ" OR "Receita Federal") site:.br',
    ),
    _dork("br_portal_transparencia", "Brazil Portal da Transparência", "latam_public_records", 'site:portaldatransparencia.gov.br "{q}"'),
    _dork("br_jusbrasil_courts", "Jusbrasil Brazilian Court Records", "latam_courts", 'site:jusbrasil.com.br "{q}"'),
    _dork("br_receita_cnpj", "Receita Federal CNPJ Public Data", "latam_corporate", 'site:gov.br/receitafederal "{q}"'),
    _dork("br_jucesp_registry", "JUCESP / Junta Comercial São Paulo", "latam_corporate", 'site:jucesponline.sp.gov.br "{q}"'),
    _dork("br_tse_divulgacand", "TSE DivulgaCand Electoral Records", "latam_public_records", 'site:divulgacandcontas.tse.jus.br "{q}"'),

    # Mexico (6)
    _dork("mx_sat_rfc", "Mexico SAT / RFC Tax & Contributors", "latam_corporate", 'site:sat.gob.mx "{q}"'),
    _dork("mx_sep_profesionistas", "Mexico SEP Registro Nacional de Profesionistas", "latam_public_records", 'site:cedulaprofesional.sep.gob.mx "{q}"'),
    _dork("mx_buholegal_courts", "Buholegal Mexican Judicial Records", "latam_courts", 'site:buholegal.com "{q}"'),
    _dork("mx_cjf_judiciary", "Consejo de la Judicatura Federal (CJF)", "latam_courts", 'site:cjf.gob.mx "{q}"'),
    _dork("mx_transparencia_pnt", "Plataforma Nacional de Transparencia", "latam_public_records", 'site:plataformadetransparencia.org.mx "{q}"'),
    _dork("mx_impi_marcanet", "IMPI Marcanet Trademarks Mexico", "latam_corporate", 'site:impi.gob.mx "{q}"'),

    # Argentina (5)
    _json_spec(
        "ar_datos_gob_api",
        "Argentina Datos Abiertos CKAN API",
        "latam_public_records",
        "https://datos.gob.ar/api/3/action/package_search?q={q}&rows=5",
        "result.results",
        targets=("company", "person", "surname", "keyword"),
    ),
    _dork("ar_boletin_oficial", "Argentina Boletín Oficial", "latam_public_records", 'site:boletinoficial.gob.ar "{q}"'),
    _dork("ar_afip_cuit", "Argentina AFIP / CUIT Tax Registry", "latam_corporate", 'site:afip.gob.ar "{q}"'),
    _dork("ar_pjn_courts", "Argentina Poder Judicial de la Nación", "latam_courts", 'site:pjn.gov.ar "{q}"'),
    _dork("ar_igj_corporate", "Argentina IGJ Corporate Registry", "latam_corporate", 'site:argentina.gob.ar/justicia/igj "{q}"'),

    # Colombia (5)
    _dork("co_rues_corporate", "Colombia RUES Business Registry", "latam_corporate", 'site:rues.org.co "{q}"'),
    _dork("co_secop_procurement", "Colombia SECOP Public Procurement", "latam_public_records", 'site:colombiacompra.gov.co "{q}"'),
    _dork("co_rama_judicial", "Colombia Rama Judicial", "latam_courts", 'site:ramajudicial.gov.co "{q}"'),
    _dork("co_procuraduria", "Colombia Procuraduría General", "latam_courts", 'site:procuraduria.gov.co "{q}"'),
    _dork("co_datos_abiertos", "Colombia Datos Abiertos Portal", "latam_public_records", 'site:datos.gov.co "{q}"'),

    # Chile (4)
    _dork("cl_sii_tax", "Chile SII Servicio de Impuestos Internos", "latam_corporate", 'site:sii.cl "{q}"'),
    _dork("cl_diario_oficial", "Chile Diario Oficial", "latam_public_records", 'site:diariooficial.interior.gob.cl "{q}"'),
    _dork("cl_poder_judicial", "Chile Poder Judicial", "latam_courts", 'site:pjud.cl "{q}"'),
    _dork("cl_mercado_publico", "Chile Mercado Público", "latam_public_records", 'site:mercadopublico.cl "{q}"'),

    # Peru (4)
    _dork("pe_sunat_ruc", "Peru SUNAT Tax & RUC Registry", "latam_corporate", 'site:sunat.gob.pe "{q}"'),
    _dork("pe_infogob_jne", "Peru Infogob Electoral & Political", "latam_public_records", 'site:infogob.jne.gob.pe "{q}"'),
    _dork("pe_osce_proveedores", "Peru OSCE State Suppliers", "latam_public_records", 'site:osce.gob.pe "{q}"'),
    _dork("pe_poder_judicial", "Peru Poder Judicial", "latam_courts", 'site:pj.gob.pe "{q}"'),

    # Central America, Andean & Caribbean / Offshore (10)
    _dork("pa_registro_publico", "Panama Registro Público", "latam_corporate", 'site:registro-publico.gob.pa "{q}"'),
    _dork("pa_panadata", "Panama Panadata Corporate & Gazette", "latam_corporate", 'site:panadata.net "{q}"'),
    _dork("cr_registro_nacional", "Costa Rica Registro Nacional", "latam_corporate", 'site:rnpdigital.com "{q}"'),
    _dork("gt_guatecompras", "Guatemala Guatecompras Procurement", "latam_public_records", 'site:guatecompras.gt "{q}"'),
    _dork("do_onapi_dgii", "Dominican Republic ONAPI & DGII", "latam_corporate", 'site:dgii.gov.do "{q}"'),
    _dork("ec_supercias", "Ecuador Superintendencia de Compañías", "latam_corporate", 'site:supercias.gob.ec "{q}"'),
    _dork("uy_impo_diario", "Uruguay IMPO Diario Oficial", "latam_public_records", 'site:impo.com.uy "{q}"'),
    _dork("vg_bvi_fsc", "British Virgin Islands FSC Registry", "caribbean_offshore", 'site:bvifsc.vg "{q}"'),
    _dork("ky_cayman_cima", "Cayman Islands CIMA & General Registry", "caribbean_offshore", 'site:cima.ky "{q}"'),
    _dork("bm_bermuda_roc", "Bermuda Registrar of Companies", "caribbean_offshore", 'site:gov.bm "{q}" ("registrar" OR "company")'),
)


def _make_check_fn(spec: dict[str, Any]) -> Callable[[str], dict[str, Any]]:
    def _check(target_value: str) -> dict[str, Any]:
        return _run_spec(spec, target_value)

    _check.__name__ = f"check_{spec['module']}"
    _check.__doc__ = f"OSINT check for {spec['label']} ({spec['category']})."
    return _check


BATCH_721_920_MODULES: dict[str, Callable[[str], dict[str, Any]]] = {}
_SPEC_BY_NAME: dict[str, dict[str, Any]] = {}

for _spec in MODULE_SPECS:
    _fn = _make_check_fn(_spec)
    _fn_name = _fn.__name__
    globals()[_fn_name] = _fn
    BATCH_721_920_MODULES[_fn_name] = _fn
    _SPEC_BY_NAME[_fn_name] = _spec

BATCH_FUNCTIONS = BATCH_721_920_MODULES


def run_batch_721_920(target_type: str, target_value: str, limit: int = 12) -> list[dict[str, Any]]:
    """Run eligible checks within the original batch limit, excluding search and link probes."""
    ttype = (target_type or "").strip().lower()
    value = _clean_query(target_value)
    if ttype not in _SUPPORTED_TARGET_TYPES or not value:
        return []

    applicable = [
        spec for spec in MODULE_SPECS
        if ttype in spec["targets"]
    ]
    # Prioritize direct JSON APIs (priority=1) before dork/html sources (priority=2,3)
    applicable.sort(key=lambda s: (s["priority"], s["module"]))
    selected = applicable[: max(1, int(limit))]

    results: list[dict[str, Any]] = []
    from core.finding_quality import eligible_spec

    selected = [spec for spec in selected if eligible_spec(spec)]
    if not selected:
        return []
    with ThreadPoolExecutor(max_workers=6) as pool:
        futures = {
            pool.submit(BATCH_721_920_MODULES[f"check_{spec['module']}"], value): spec["module"]
            for spec in selected
        }
        for fut in as_completed(futures):
            try:
                results.append(fut.result())
            except Exception as exc:  # pragma: no cover
                mod = futures[fut]
                results.append(make_result(mod, "americas_public_records", value, found=False, error=str(exc)))
    return results
