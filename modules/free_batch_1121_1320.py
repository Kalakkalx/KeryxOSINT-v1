"""Modules 1121-1320: Asia-Pacific, South Asia, Middle East & Africa Public Records, Registries & Directories.

All 200 modules are 100% free, zero-API-key checks returning the MODULE_CONTRACT.md schema:
  {"module": str, "category": str, "found": bool, "identifier": str,
   "url": str | None, "data": dict, "error": str | None}
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import html
import re
from typing import Any, Callable
from urllib.parse import quote

try:
    from modules.free_batch_01 import (
        make_result,
        safe_get,
        safe_json,
        safe_post,
    )
except ImportError:  # pragma: no cover
    from free_batch_01 import (  # type: ignore
        make_result,
        safe_get,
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


# =============================================================================
# Shared Probe Helpers
# =============================================================================

_BOT_CHALLENGE_MARKERS = (
    "captcha",
    "cf-browser-verification",
    "verify you are human",
    "access denied",
    "attention required",
    "just a moment",
)

_DEFAULT_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) KeryxOSINT/1.0",
    "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
}


def _clean_query(identifier: str) -> str:
    """Normalize and strip an input query string."""
    return re.sub(r"\s+", " ", (identifier or "").strip())


def _extract_ckan_records(payload: Any) -> list[dict[str, Any]]:
    """Extract non-empty records from CKAN package_search or datastore_search JSON."""
    if not isinstance(payload, dict) or not payload.get("success"):
        return []
    result = payload.get("result")
    if not isinstance(result, dict):
        return []
    items = result.get("results")
    if not isinstance(items, list):
        items = result.get("records")
    if not isinstance(items, list):
        return []
    cleaned: list[dict[str, Any]] = []
    for item in items[:10]:
        if isinstance(item, dict):
            cleaned.append(item)
    return cleaned


def _extract_list_records(payload: Any) -> list[Any]:
    """Extract records from a top-level list or common list-wrapping keys."""
    if isinstance(payload, list):
        return payload[:10]
    if isinstance(payload, dict):
        ckan = _extract_ckan_records(payload)
        if ckan:
            return ckan
        for key in ("results", "records", "items", "list", "laws", "data", "companies", "entities"):
            val = payload.get(key)
            if isinstance(val, list) and val:
                return val[:10]
    return []


def _probe_json_api(
    module: str,
    category: str,
    identifier: str,
    url_template: str,
    *,
    source_name: str,
    extractor: Callable[[Any], list[Any]] | None = None,
    method: str = "GET",
    headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Query a free JSON API endpoint and return found=True only on non-empty records."""
    q = _clean_query(identifier)
    if not q:
        return make_result(module, category, identifier, error="Empty query")

    url = url_template.format(q=quote(q), raw_q=q)
    req_headers = {**_DEFAULT_HEADERS, "Accept": "application/json, text/plain, */*", **(headers or {})}

    try:
        if method.upper() == "POST":
            resp, err, _ = safe_post(url, headers=req_headers, timeout=8)
        else:
            resp, err, _ = safe_get(url, headers=req_headers, timeout=8)
    except Exception as exc:  # pragma: no cover
        return make_result(module, category, q, found=False, url=url, error=str(exc))

    if err or resp is None:
        return make_result(module, category, q, found=False, url=url, error=err or "No response")

    if resp.status_code in (401, 403, 404, 429) or resp.status_code >= 500:
        return make_result(
            module,
            category,
            q,
            found=False,
            url=url,
            data={"source": source_name, "status_code": resp.status_code},
            error=f"HTTP {resp.status_code}",
        )

    payload, json_err = safe_json(resp)
    if json_err or payload is None:
        return make_result(
            module,
            category,
            q,
            found=False,
            url=url,
            data={"source": source_name, "status_code": resp.status_code},
            error=json_err or "Invalid JSON response",
        )

    extract_fn = extractor or _extract_list_records
    records = extract_fn(payload)
    if records:
        return make_result(
            module,
            category,
            q,
            found=True,
            url=url,
            data={"source": source_name, "record_count": len(records), "records": records[:10]},
        )

    return make_result(
        module,
        category,
        q,
        found=False,
        url=url,
        data={"source": source_name, "record_count": 0, "records": []},
    )


def _probe_html_endpoint(
    module: str,
    category: str,
    identifier: str,
    url_template: str,
    *,
    source_name: str,
    match_regex: str,
    not_found_markers: tuple[str, ...] = (),
    headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Fetch a public HTML search endpoint and verify real entity matches."""
    q = _clean_query(identifier)
    if not q:
        return make_result(module, category, identifier, error="Empty query")

    url = url_template.format(q=quote(q), raw_q=q)
    req_headers = {**_DEFAULT_HEADERS, **(headers or {})}

    try:
        resp, err, _ = safe_get(url, headers=req_headers, timeout=8)
    except Exception as exc:  # pragma: no cover
        return make_result(module, category, q, found=False, url=url, error=str(exc))

    if err or resp is None:
        return make_result(module, category, q, found=False, url=url, error=err or "No response")

    if resp.status_code in (403, 404, 429) or resp.status_code >= 500:
        return make_result(
            module,
            category,
            q,
            found=False,
            url=url,
            data={"source": source_name, "status_code": resp.status_code},
            error=f"HTTP {resp.status_code}",
        )

    body = resp.text or ""
    body_lower = body.lower()
    if any(marker in body_lower for marker in _BOT_CHALLENGE_MARKERS):
        return make_result(
            module,
            category,
            q,
            found=False,
            url=url,
            data={"source": source_name, "status_code": resp.status_code},
            error="Bot/CAPTCHA challenge encountered",
        )

    if any(marker.lower() in body_lower for marker in not_found_markers):
        return make_result(
            module,
            category,
            q,
            found=False,
            url=url,
            data={"source": source_name, "match_count": 0, "matches": []},
        )

    raw_matches = re.findall(match_regex, body, re.IGNORECASE | re.DOTALL)
    cleaned_matches: list[str] = []
    seen: set[str] = set()
    for match in raw_matches:
        val = match[0] if isinstance(match, tuple) else match
        text = re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", str(val)))).strip()
        if text and text not in seen:
            seen.add(text)
            cleaned_matches.append(text[:180])
        if len(cleaned_matches) >= 10:
            break

    if cleaned_matches:
        return make_result(
            module,
            category,
            q,
            found=True,
            url=url,
            data={"source": source_name, "match_count": len(cleaned_matches), "matches": cleaned_matches},
        )

    return make_result(
        module,
        category,
        q,
        found=False,
        url=url,
        data={"source": source_name, "match_count": 0, "matches": []},
    )


def _probe_dork(
    module: str,
    category: str,
    identifier: str,
    query_template: str,
    *,
    source_name: str,
) -> dict[str, Any]:
    """Run a targeted DDG/Bing dork and return found=True only when hits exist."""
    q = _clean_query(identifier)
    if not q:
        return make_result(module, category, identifier, error="Empty query")

    query = query_template.format(q=q)
    dork_url = f"https://duckduckgo.com/?q={quote(query)}"
    try:
        hits, errs = _dork_ddg_bing(query, limit=8)
    except Exception as exc:  # pragma: no cover
        return make_result(module, category, q, found=False, url=dork_url, error=str(exc))

    if hits:
        return make_result(
            module,
            category,
            q,
            found=True,
            url=hits[0].get("url") or dork_url,
            data={"source": source_name, "query": query, "hit_count": len(hits), "hits": hits},
        )

    return make_result(
        module,
        category,
        q,
        found=False,
        url=dork_url,
        data={"source": source_name, "query": query, "hit_count": 0, "hits": []},
        error="; ".join(errs) if errs else None,
    )


# =============================================================================
# Declarative Module Specifications (Modules 1121-1320 = 200 Modules)
# =============================================================================

_ALL_ENTITY_TYPES = frozenset({"surname", "person", "company", "keyword", "username"})
_CORP_TYPES = frozenset({"company", "keyword", "person", "surname"})
_PERSON_LEGAL_TYPES = frozenset({"surname", "person", "company", "keyword"})


def _spec(
    fn_name: str,
    module_name: str,
    category: str,
    source_name: str,
    mode: str,
    target: str,
    *,
    target_types: frozenset[str] = _CORP_TYPES,
    match_regex: str = "",
    not_found_markers: tuple[str, ...] = (),
    priority: int | None = None,
) -> dict[str, Any]:
    """Build a normalized declarative module specification entry."""
    default_priority = 1 if mode == "json" else (2 if mode == "html" else 3)
    return {
        "fn_name": fn_name,
        "module_name": module_name,
        "category": category,
        "source_name": source_name,
        "mode": mode,
        "target": target,
        "target_types": target_types,
        "match_regex": match_regex,
        "not_found_markers": not_found_markers,
        "priority": priority if priority is not None else default_priority,
    }


MODULE_SPECS: tuple[dict[str, Any], ...] = (
    # -------------------------------------------------------------------------
    # Group 1: India & South Asia (1121-1190, 70 modules)
    # -------------------------------------------------------------------------
    _spec("check_in_mca_company_dork", "in_mca_company_dork", "corporate_apac", "India MCA Corporate Registry", "dork", 'site:mca.gov.in "{q}"', target_types=_CORP_TYPES),
    _spec("check_in_mca_din_director_dork", "in_mca_din_director_dork", "corporate_apac", "India MCA DIN Director Records", "dork", 'site:mca.gov.in ("DIN" OR "Director") "{q}"', target_types=_PERSON_LEGAL_TYPES),
    _spec("check_in_mca_llp_dork", "in_mca_llp_dork", "corporate_apac", "India MCA LLP Registry", "dork", 'site:mca.gov.in ("LLP" OR "LLPIN") "{q}"', target_types=_CORP_TYPES),
    _spec("check_in_zaubacorp_company", "in_zaubacorp_company", "corporate_apac", "India ZaubaCorp Registry", "html", "https://www.zaubacorp.com/companysearchresults/{q}", target_types=_CORP_TYPES, match_regex=r'href=["\']https://www\.zaubacorp\.com/(?:company|director)/[^"\']+["\'][^>]*>(.*?)</a>', not_found_markers=("we are unable to find", "no company found", "0 results")),
    _spec("check_in_tofler_company_dork", "in_tofler_company_dork", "corporate_apac", "India Tofler Corporate Intelligence", "dork", 'site:tofler.in "{q}"', target_types=_CORP_TYPES),
    _spec("check_in_tracxn_company_dork", "in_tracxn_company_dork", "corporate_apac", "India Tracxn Company Profiles", "dork", 'site:tracxn.com "{q}"', target_types=_ALL_ENTITY_TYPES),
    _spec("check_in_sebi_orders_dork", "in_sebi_orders_dork", "regulatory_apac", "India SEBI Enforcement Orders", "dork", 'site:sebi.gov.in ("order" OR "adjudication" OR "enforcement") "{q}"', target_types=_PERSON_LEGAL_TYPES),
    _spec("check_in_sebi_intermediaries_dork", "in_sebi_intermediaries_dork", "regulatory_apac", "India SEBI Registered Intermediaries", "dork", 'site:sebi.gov.in ("intermediaries" OR "registered") "{q}"', target_types=_CORP_TYPES),
    _spec("check_in_rbi_defaulters_dork", "in_rbi_defaulters_dork", "regulatory_apac", "India RBI Willful Defaulters & Cautions", "dork", 'site:rbi.org.in ("defaulter" OR "caution" OR "penalty") "{q}"', target_types=_PERSON_LEGAL_TYPES),
    _spec("check_in_rbi_nbfc_dork", "in_rbi_nbfc_dork", "regulatory_apac", "India RBI Registered NBFCs", "dork", 'site:rbi.org.in ("NBFC" OR "certificate of registration") "{q}"', target_types=_CORP_TYPES),
    _spec("check_in_ibbi_insolvency_dork", "in_ibbi_insolvency_dork", "regulatory_apac", "India IBBI Insolvency & Bankruptcy Board", "dork", 'site:ibbi.gov.in "{q}"', target_types=_PERSON_LEGAL_TYPES),
    _spec("check_in_indiankanoon_cases_html", "in_indiankanoon_cases_html", "legal_apac", "India IndianKanoon Legal Judgments", "html", "https://indiankanoon.org/search/?formInput={q}", target_types=_ALL_ENTITY_TYPES, match_regex=r'<div class=["\']result_title["\']>\s*<a[^>]*>(.*?)</a>', not_found_markers=("no matching results", "did not match any documents")),
    _spec("check_in_indiankanoon_dork", "in_indiankanoon_dork", "legal_apac", "India IndianKanoon Targeted Dork", "dork", 'site:indiankanoon.org "{q}"', target_types=_ALL_ENTITY_TYPES),
    _spec("check_in_ecourts_services_dork", "in_ecourts_services_dork", "legal_apac", "India eCourts Case Records", "dork", 'site:ecourts.gov.in "{q}"', target_types=_PERSON_LEGAL_TYPES),
    _spec("check_in_supreme_court_dork", "in_supreme_court_dork", "legal_apac", "India Supreme Court Judgments", "dork", 'site:sci.gov.in "{q}"', target_types=_PERSON_LEGAL_TYPES),
    _spec("check_in_delhi_high_court_dork", "in_delhi_high_court_dork", "legal_apac", "India Delhi High Court Orders", "dork", 'site:delhihighcourt.nic.in "{q}"', target_types=_PERSON_LEGAL_TYPES),
    _spec("check_in_bombay_high_court_dork", "in_bombay_high_court_dork", "legal_apac", "India Bombay High Court Orders", "dork", 'site:bombayhighcourt.nic.in "{q}"', target_types=_PERSON_LEGAL_TYPES),
    _spec("check_in_madras_high_court_dork", "in_madras_high_court_dork", "legal_apac", "India Madras High Court Orders", "dork", 'site:hcmadras.tn.gov.in "{q}"', target_types=_PERSON_LEGAL_TYPES),
    _spec("check_in_calcutta_high_court_dork", "in_calcutta_high_court_dork", "legal_apac", "India Calcutta High Court Orders", "dork", 'site:calcuttahighcourt.gov.in "{q}"', target_types=_PERSON_LEGAL_TYPES),
    _spec("check_in_karnataka_high_court_dork", "in_karnataka_high_court_dork", "legal_apac", "India Karnataka High Court Orders", "dork", 'site:karnatakajudiciary.kar.nic.in "{q}"', target_types=_PERSON_LEGAL_TYPES),
    _spec("check_in_allahabad_high_court_dork", "in_allahabad_high_court_dork", "legal_apac", "India Allahabad High Court Orders", "dork", 'site:allahabadhighcourt.in "{q}"', target_types=_PERSON_LEGAL_TYPES),
    _spec("check_in_gujarat_high_court_dork", "in_gujarat_high_court_dork", "legal_apac", "India Gujarat High Court Orders", "dork", 'site:gujarathighcourt.nic.in "{q}"', target_types=_PERSON_LEGAL_TYPES),
    _spec("check_in_nclt_orders_dork", "in_nclt_orders_dork", "legal_apac", "India NCLT Company Law Tribunal", "dork", 'site:nclt.gov.in "{q}"', target_types=_CORP_TYPES),
    _spec("check_in_nclat_orders_dork", "in_nclat_orders_dork", "legal_apac", "India NCLAT Appellate Tribunal", "dork", 'site:nclat.nic.in "{q}"', target_types=_CORP_TYPES),
    _spec("check_in_gem_procurement_dork", "in_gem_procurement_dork", "procurement_apac", "India GeM Government e-Marketplace", "dork", 'site:gem.gov.in "{q}"', target_types=_CORP_TYPES),
    _spec("check_in_cppp_tenders_dork", "in_cppp_tenders_dork", "procurement_apac", "India CPPP Public Procurement Tenders", "dork", 'site:eprocure.gov.in "{q}"', target_types=_CORP_TYPES),
    _spec("check_in_startup_india_dork", "in_startup_india_dork", "corporate_apac", "India Startup India Directory", "dork", 'site:startupindia.gov.in "{q}"', target_types=_CORP_TYPES),
    _spec("check_in_dpiit_ip_trademark_dork", "in_dpiit_ip_trademark_dork", "ip_apac", "India IP India Trademarks & Patents", "dork", 'site:ipindia.gov.in "{q}"', target_types=_ALL_ENTITY_TYPES),
    _spec("check_in_fssai_food_license_dork", "in_fssai_food_license_dork", "regulatory_apac", "India FSSAI Food Business Registry", "dork", 'site:fssai.gov.in "{q}"', target_types=_CORP_TYPES),
    _spec("check_in_nmc_medical_registry_dork", "in_nmc_medical_registry_dork", "professional_apac", "India NMC Medical Practitioners Registry", "dork", 'site:nmc.org.in "{q}"', target_types=_PERSON_LEGAL_TYPES),
    _spec("check_in_bar_council_dork", "in_bar_council_dork", "professional_apac", "India Bar Council Advocates Registry", "dork", 'site:barcouncilofindia.org "{q}"', target_types=_PERSON_LEGAL_TYPES),
    _spec("check_in_icai_chartered_accountants_dork", "in_icai_chartered_accountants_dork", "professional_apac", "India ICAI Chartered Accountants", "dork", 'site:icai.org "{q}"', target_types=_PERSON_LEGAL_TYPES),
    _spec("check_in_icsi_company_secretaries_dork", "in_icsi_company_secretaries_dork", "professional_apac", "India ICSI Company Secretaries", "dork", 'site:icsi.edu "{q}"', target_types=_PERSON_LEGAL_TYPES),
    _spec("check_in_gazette_of_india_dork", "in_gazette_of_india_dork", "gazette_apac", "India eGazette Official Notifications", "dork", 'site:egazette.gov.in "{q}"', target_types=_ALL_ENTITY_TYPES),
    _spec("check_in_abhilekh_patal_dork", "in_abhilekh_patal_dork", "archives_apac", "India Abhilekh Patal National Archives", "dork", 'site:abhilekh-patal.in "{q}"', target_types=_ALL_ENTITY_TYPES),
    _spec("check_in_data_gov_in_json", "in_data_gov_in_json", "opendata_apac", "India Open Government Data (data.gov.in)", "json", "https://data.gov.in/api/3/action/package_search?q={q}&rows=10", target_types=_ALL_ENTITY_TYPES),
    _spec("check_in_nsdl_pan_tan_dork", "in_nsdl_pan_tan_dork", "regulatory_apac", "India Protean/NSDL Public Filings", "dork", 'site:protean-tinpan.com OR site:tin-nsdl.com "{q}"', target_types=_CORP_TYPES),
    _spec("check_in_gst_public_dork", "in_gst_public_dork", "corporate_apac", "India GST Taxpayer Public Directories", "dork", '("GSTIN" OR "GST number") site:gst.gov.in OR site:knowyourgst.com "{q}"', target_types=_CORP_TYPES),
    _spec("check_in_epfo_establishment_dork", "in_epfo_establishment_dork", "regulatory_apac", "India EPFO Establishment Records", "dork", 'site:epfindia.gov.in "{q}"', target_types=_CORP_TYPES),
    _spec("check_in_msme_udyam_dork", "in_msme_udyam_dork", "corporate_apac", "India MSME Udyam Registration", "dork", 'site:udyamregistration.gov.in OR site:msme.gov.in "{q}"', target_types=_CORP_TYPES),
    _spec("check_in_ngo_darpan_dork", "in_ngo_darpan_dork", "ngo_apac", "India NITI Aayog NGO Darpan", "dork", 'site:ngodarpan.gov.in "{q}"', target_types=_CORP_TYPES),
    _spec("check_in_fcra_ngo_dork", "in_fcra_ngo_dork", "ngo_apac", "India MHA FCRA Associations", "dork", 'site:fcraonline.nic.in "{q}"', target_types=_CORP_TYPES),
    _spec("check_in_rera_real_estate_dork", "in_rera_real_estate_dork", "regulatory_apac", "India RERA Real Estate Promoters", "dork", '("RERA" AND ("promoter" OR "registration")) site:gov.in "{q}"', target_types=_CORP_TYPES),
    _spec("check_in_bse_india_filings_dork", "in_bse_india_filings_dork", "securities_apac", "India BSE Listed Disclosures", "dork", 'site:bseindia.com "{q}"', target_types=_CORP_TYPES),
    _spec("check_in_nse_india_filings_dork", "in_nse_india_filings_dork", "securities_apac", "India NSE Listed Disclosures", "dork", 'site:nseindia.com "{q}"', target_types=_CORP_TYPES),
    _spec("check_in_cbi_wanted_dork", "in_cbi_wanted_dork", "enforcement_apac", "India CBI Press Releases & Notices", "dork", 'site:cbi.gov.in "{q}"', target_types=_PERSON_LEGAL_TYPES),
    _spec("check_in_ed_enforcement_dork", "in_ed_enforcement_dork", "enforcement_apac", "India Enforcement Directorate Releases", "dork", 'site:enforcementdirectorate.gov.in "{q}"', target_types=_PERSON_LEGAL_TYPES),
    _spec("check_in_cci_antitrust_dork", "in_cci_antitrust_dork", "regulatory_apac", "India Competition Commission Orders", "dork", 'site:cci.gov.in "{q}"', target_types=_CORP_TYPES),
    _spec("check_in_irdai_insurers_dork", "in_irdai_insurers_dork", "regulatory_apac", "India IRDAI Insurance Registry", "dork", 'site:irdai.gov.in "{q}"', target_types=_CORP_TYPES),
    _spec("check_in_trai_telecom_dork", "in_trai_telecom_dork", "regulatory_apac", "India TRAI Telecom Regulatory Records", "dork", 'site:trai.gov.in "{q}"', target_types=_CORP_TYPES),
    _spec("check_pk_secp_company_dork", "pk_secp_company_dork", "corporate_apac", "Pakistan SECP Corporate Registry", "dork", 'site:secp.gov.pk "{q}"', target_types=_CORP_TYPES),
    _spec("check_pk_nadra_public_dork", "pk_nadra_public_dork", "public_records_apac", "Pakistan NADRA Public Notices", "dork", 'site:nadra.gov.pk "{q}"', target_types=_PERSON_LEGAL_TYPES),
    _spec("check_pk_fbr_tax_dork", "pk_fbr_tax_dork", "regulatory_apac", "Pakistan FBR Tax & Notices", "dork", 'site:fbr.gov.pk "{q}"', target_types=_CORP_TYPES),
    _spec("check_pk_psx_listed_dork", "pk_psx_listed_dork", "securities_apac", "Pakistan Stock Exchange Filings", "dork", 'site:psx.com.pk "{q}"', target_types=_CORP_TYPES),
    _spec("check_pk_supreme_court_dork", "pk_supreme_court_dork", "legal_apac", "Pakistan Supreme Court Judgments", "dork", 'site:supremecourt.gov.pk "{q}"', target_types=_PERSON_LEGAL_TYPES),
    _spec("check_pk_ppra_tenders_dork", "pk_ppra_tenders_dork", "procurement_apac", "Pakistan PPRA Public Procurement", "dork", 'site:ppra.org.pk "{q}"', target_types=_CORP_TYPES),
    _spec("check_pk_nab_press_dork", "pk_nab_press_dork", "enforcement_apac", "Pakistan NAB Accountability Notices", "dork", 'site:nab.gov.pk "{q}"', target_types=_PERSON_LEGAL_TYPES),
    _spec("check_bd_rjsc_company_dork", "bd_rjsc_company_dork", "corporate_apac", "Bangladesh RJSC Company Registry", "dork", 'site:roc.gov.bd "{q}"', target_types=_CORP_TYPES),
    _spec("check_bd_sec_filings_dork", "bd_sec_filings_dork", "securities_apac", "Bangladesh BSEC Securities Commission", "dork", 'site:sec.gov.bd "{q}"', target_types=_CORP_TYPES),
    _spec("check_bd_dse_listed_dork", "bd_dse_listed_dork", "securities_apac", "Bangladesh Dhaka Stock Exchange", "dork", 'site:dsebd.org "{q}"', target_types=_CORP_TYPES),
    _spec("check_bd_supreme_court_dork", "bd_supreme_court_dork", "legal_apac", "Bangladesh Supreme Court Orders", "dork", 'site:supremecourt.gov.bd "{q}"', target_types=_PERSON_LEGAL_TYPES),
    _spec("check_bd_cpt_tenders_dork", "bd_cpt_tenders_dork", "procurement_apac", "Bangladesh e-GP Procurement Portal", "dork", 'site:eprocure.gov.bd "{q}"', target_types=_CORP_TYPES),
    _spec("check_lk_eroc_company_dork", "lk_eroc_company_dork", "corporate_apac", "Sri Lanka eROC Company Registry", "dork", 'site:drc.gov.lk "{q}"', target_types=_CORP_TYPES),
    _spec("check_lk_cse_listed_dork", "lk_cse_listed_dork", "securities_apac", "Sri Lanka Colombo Stock Exchange", "dork", 'site:cse.lk "{q}"', target_types=_CORP_TYPES),
    _spec("check_lk_gazette_dork", "lk_gazette_dork", "gazette_apac", "Sri Lanka Government Gazette", "dork", 'site:documents.gov.lk "{q}"', target_types=_ALL_ENTITY_TYPES),
    _spec("check_np_ocr_company_dork", "np_ocr_company_dork", "corporate_apac", "Nepal Office of Company Registrar", "dork", 'site:ocr.gov.np "{q}"', target_types=_CORP_TYPES),
    _spec("check_np_nepse_listed_dork", "np_nepse_listed_dork", "securities_apac", "Nepal Stock Exchange (NEPSE)", "dork", 'site:nepalstock.com "{q}"', target_types=_CORP_TYPES),
    _spec("check_np_rajpatra_gazette_dork", "np_rajpatra_gazette_dork", "gazette_apac", "Nepal Rajpatra Official Gazette", "dork", 'site:rajpatra.dop.gov.np "{q}"', target_types=_ALL_ENTITY_TYPES),
    _spec("check_bt_moea_business_dork", "bt_moea_business_dork", "corporate_apac", "Bhutan Ministry of Economic Affairs", "dork", 'site:moea.gov.bt OR site:moice.gov.bt "{q}"', target_types=_CORP_TYPES),
    _spec("check_mv_business_registry_dork", "mv_business_registry_dork", "corporate_apac", "Maldives Business Portal", "dork", 'site:business.egov.mv "{q}"', target_types=_CORP_TYPES),

    # -------------------------------------------------------------------------
    # Group 2: East Asia (1191-1230, 40 modules)
    # -------------------------------------------------------------------------
    _spec("check_jp_nta_houjin_api", "jp_nta_houjin_api", "corporate_apac", "Japan NTA Corporate Number API", "json", "https://api.houjin-bangou.nta.go.jp/4/name?name={q}&type=12&mode=2", target_types=_CORP_TYPES),
    _spec("check_jp_nta_houjin_dork", "jp_nta_houjin_dork", "corporate_apac", "Japan NTA Corporate Number Dork", "dork", 'site:houjin-bangou.nta.go.jp "{q}"', target_types=_CORP_TYPES),
    _spec("check_jp_edinet_fsa_dork", "jp_edinet_fsa_dork", "securities_apac", "Japan FSA EDINET Disclosures", "dork", 'site:disclosure2.edinet-fsa.go.jp OR site:fsa.go.jp "{q}"', target_types=_CORP_TYPES),
    _spec("check_jp_egov_laws_api", "jp_egov_laws_api", "legal_apac", "Japan e-Gov Laws API", "json", "https://laws.e-gov.go.jp/api/2/laws?law_title={q}", target_types=_ALL_ENTITY_TYPES),
    _spec("check_jp_ndl_search_json", "jp_ndl_search_json", "archives_apac", "Japan Search / NDL Cross-Search API", "json", "https://jpsearch.go.jp/api/item/search/jps-cross?keyword={q}&size=10", target_types=_ALL_ENTITY_TYPES),
    _spec("check_jp_jpx_tse_listed_dork", "jp_jpx_tse_listed_dork", "securities_apac", "Japan JPX Tokyo Stock Exchange", "dork", 'site:jpx.co.jp "{q}"', target_types=_CORP_TYPES),
    _spec("check_jp_jplatpat_ip_dork", "jp_jplatpat_ip_dork", "ip_apac", "Japan J-PlatPat IP Registry", "dork", 'site:j-platpat.inpit.go.jp "{q}"', target_types=_ALL_ENTITY_TYPES),
    _spec("check_jp_courts_judgments_dork", "jp_courts_judgments_dork", "legal_apac", "Japan Courts Judgments", "dork", 'site:courts.go.jp "{q}"', target_types=_PERSON_LEGAL_TYPES),
    _spec("check_jp_kanpou_gazette_dork", "jp_kanpou_gazette_dork", "gazette_apac", "Japan Kanpou Official Gazette", "dork", 'site:kanpou.npb.go.jp "{q}"', target_types=_ALL_ENTITY_TYPES),
    _spec("check_jp_gbizinfo_dork", "jp_gbizinfo_dork", "corporate_apac", "Japan METI gBizINFO Corporate Data", "dork", 'site:info.gbiz.go.jp "{q}"', target_types=_CORP_TYPES),
    _spec("check_kr_dart_fss_dork", "kr_dart_fss_dork", "securities_apac", "South Korea FSS DART Disclosures", "dork", 'site:dart.fss.or.kr "{q}"', target_types=_CORP_TYPES),
    _spec("check_kr_kipo_kipris_dork", "kr_kipo_kipris_dork", "ip_apac", "South Korea KIPO / KIPRIS IP", "dork", 'site:kipris.or.kr OR site:kipo.go.kr "{q}"', target_types=_ALL_ENTITY_TYPES),
    _spec("check_kr_supreme_court_dork", "kr_supreme_court_dork", "legal_apac", "South Korea Supreme Court", "dork", 'site:scourt.go.kr "{q}"', target_types=_PERSON_LEGAL_TYPES),
    _spec("check_kr_iros_registry_dork", "kr_iros_registry_dork", "corporate_apac", "South Korea IROS Corporate Registry", "dork", 'site:iros.go.kr "{q}"', target_types=_CORP_TYPES),
    _spec("check_kr_krx_kind_dork", "kr_krx_kind_dork", "securities_apac", "South Korea KRX KIND Disclosures", "dork", 'site:kind.krx.co.kr "{q}"', target_types=_CORP_TYPES),
    _spec("check_kr_g2b_nara_tenders_dork", "kr_g2b_nara_tenders_dork", "procurement_apac", "South Korea G2B Nara Jangteo", "dork", 'site:g2b.go.kr "{q}"', target_types=_CORP_TYPES),
    _spec("check_kr_law_go_kr_dork", "kr_law_go_kr_dork", "legal_apac", "South Korea Law Information Center", "dork", 'site:law.go.kr "{q}"', target_types=_ALL_ENTITY_TYPES),
    _spec("check_tw_moea_gcis_json", "tw_moea_gcis_json", "corporate_apac", "Taiwan MOEA GCIS Open Data API", "json", "https://data.gcis.nat.gov.tw/od/data/api/6BBA2268-1367-4B42-9CCA-BC17499EBE8C?$format=json&$filter=Company_Name%20like%20{q}&$top=10", target_types=_CORP_TYPES),
    _spec("check_tw_moea_gcis_dork", "tw_moea_gcis_dork", "corporate_apac", "Taiwan MOEA GCIS Business Dork", "dork", 'site:gcis.nat.gov.tw "{q}"', target_types=_CORP_TYPES),
    _spec("check_tw_mops_twse_dork", "tw_mops_twse_dork", "securities_apac", "Taiwan MOPS TWSE Filings", "dork", 'site:mops.twse.com.tw "{q}"', target_types=_CORP_TYPES),
    _spec("check_tw_judicial_yuan_dork", "tw_judicial_yuan_dork", "legal_apac", "Taiwan Judicial Yuan Judgments", "dork", 'site:judicial.gov.tw "{q}"', target_types=_PERSON_LEGAL_TYPES),
    _spec("check_tw_tipo_ip_dork", "tw_tipo_ip_dork", "ip_apac", "Taiwan TIPO Intellectual Property", "dork", 'site:tipo.gov.tw "{q}"', target_types=_ALL_ENTITY_TYPES),
    _spec("check_hk_icris_cr_dork", "hk_icris_cr_dork", "corporate_apac", "Hong Kong Companies Registry / ICRIS", "dork", 'site:cr.gov.hk OR site:icris.cr.gov.hk "{q}"', target_types=_CORP_TYPES),
    _spec("check_hk_webb_site_dork", "hk_webb_site_dork", "corporate_apac", "Hong Kong Webb-site Corporate DB", "dork", 'site:webb-site.com "{q}"', target_types=_PERSON_LEGAL_TYPES),
    _spec("check_hk_hkexnews_filings_dork", "hk_hkexnews_filings_dork", "securities_apac", "Hong Kong HKEXnews Listed Filings", "dork", 'site:hkexnews.hk "{q}"', target_types=_CORP_TYPES),
    _spec("check_hk_judiciary_legalref_dork", "hk_judiciary_legalref_dork", "legal_apac", "Hong Kong Judiciary Legal Reference", "dork", 'site:legalref.judiciary.hk "{q}"', target_types=_PERSON_LEGAL_TYPES),
    _spec("check_hk_sfc_enforcement_dork", "hk_sfc_enforcement_dork", "regulatory_apac", "Hong Kong SFC Enforcement", "dork", 'site:sfc.hk "{q}"', target_types=_PERSON_LEGAL_TYPES),
    _spec("check_hk_gazette_dork", "hk_gazette_dork", "gazette_apac", "Hong Kong Government Gazette", "dork", 'site:gld.gov.hk "{q}"', target_types=_ALL_ENTITY_TYPES),
    _spec("check_hk_ipd_trademarks_dork", "hk_ipd_trademarks_dork", "ip_apac", "Hong Kong IPD Trademarks", "dork", 'site:ipd.gov.hk "{q}"', target_types=_ALL_ENTITY_TYPES),
    _spec("check_cn_gsxt_enterprise_dork", "cn_gsxt_enterprise_dork", "corporate_apac", "China GSXT Enterprise Credit", "dork", 'site:gsxt.gov.cn "{q}"', target_types=_CORP_TYPES),
    _spec("check_cn_qichacha_dork", "cn_qichacha_dork", "corporate_apac", "China Qichacha Corporate Dork", "dork", 'site:qcc.com OR site:qichacha.com "{q}"', target_types=_CORP_TYPES),
    _spec("check_cn_tianyancha_dork", "cn_tianyancha_dork", "corporate_apac", "China Tianyancha Corporate Dork", "dork", 'site:tianyancha.com "{q}"', target_types=_CORP_TYPES),
    _spec("check_cn_aiqicha_baidu_dork", "cn_aiqicha_baidu_dork", "corporate_apac", "China Baidu Aiqicha Corporate Dork", "dork", 'site:aiqicha.baidu.com "{q}"', target_types=_CORP_TYPES),
    _spec("check_cn_csrc_sse_szse_dork", "cn_csrc_sse_szse_dork", "securities_apac", "China CSRC / SSE / SZSE Disclosures", "dork", 'site:csrc.gov.cn OR site:sse.com.cn OR site:szse.cn "{q}"', target_types=_CORP_TYPES),
    _spec("check_cn_wenshu_court_dork", "cn_wenshu_court_dork", "legal_apac", "China Court Judgments (Wenshu)", "dork", 'site:wenshu.court.gov.cn "{q}"', target_types=_PERSON_LEGAL_TYPES),
    _spec("check_cn_creditchina_dork", "cn_creditchina_dork", "regulatory_apac", "China CreditChina Public Credit", "dork", 'site:creditchina.gov.cn "{q}"', target_types=_CORP_TYPES),
    _spec("check_cn_miit_icp_dork", "cn_miit_icp_dork", "regulatory_apac", "China MIIT ICP Entity Filings", "dork", 'site:beian.miit.gov.cn OR site:miit.gov.cn "{q}"', target_types=_CORP_TYPES),
    _spec("check_cn_cnipa_ip_dork", "cn_cnipa_ip_dork", "ip_apac", "China CNIPA Patent & Trademark", "dork", 'site:cnipa.gov.cn "{q}"', target_types=_ALL_ENTITY_TYPES),
    _spec("check_mo_ipim_business_dork", "mo_ipim_business_dork", "corporate_apac", "Macau Official Gazette & IPIM", "dork", 'site:bo.io.gov.mo OR site:ipim.gov.mo "{q}"', target_types=_CORP_TYPES),
    _spec("check_mn_opendata_registry_dork", "mn_opendata_registry_dork", "corporate_apac", "Mongolia State Registration", "dork", 'site:burtgel.gov.mn OR site:opendata.burtgel.gov.mn "{q}"', target_types=_CORP_TYPES),

    # -------------------------------------------------------------------------
    # Group 3: Southeast Asia (1231-1260, 30 modules)
    # -------------------------------------------------------------------------
    _spec("check_sg_acra_datagov_json", "sg_acra_datagov_json", "corporate_apac", "Singapore ACRA Entities (data.gov.sg)", "json", "https://data.gov.sg/api/action/datastore_search?resource_id=d_3f960c10fed6fc85d5cd87b2a4f5d6e7&q={q}&limit=10", target_types=_CORP_TYPES),
    _spec("check_sg_acra_bizfile_dork", "sg_acra_bizfile_dork", "corporate_apac", "Singapore ACRA BizFile+", "dork", 'site:acra.gov.sg OR site:bizfile.gov.sg "{q}"', target_types=_CORP_TYPES),
    _spec("check_sg_sgx_filings_dork", "sg_sgx_filings_dork", "securities_apac", "Singapore SGX Announcements", "dork", 'site:sgx.com "{q}"', target_types=_CORP_TYPES),
    _spec("check_sg_mas_enforcement_dork", "sg_mas_enforcement_dork", "regulatory_apac", "Singapore MAS Enforcement & Registry", "dork", 'site:mas.gov.sg "{q}"', target_types=_PERSON_LEGAL_TYPES),
    _spec("check_sg_elitigation_lawnet_dork", "sg_elitigation_lawnet_dork", "legal_apac", "Singapore Judiciary / eLitigation", "dork", 'site:judiciary.gov.sg OR site:elitigation.sg "{q}"', target_types=_PERSON_LEGAL_TYPES),
    _spec("check_sg_egazette_dork", "sg_egazette_dork", "gazette_apac", "Singapore Government eGazette", "dork", 'site:egazette.gov.sg "{q}"', target_types=_ALL_ENTITY_TYPES),
    _spec("check_sg_ipos_trademarks_dork", "sg_ipos_trademarks_dork", "ip_apac", "Singapore IPOS Trademarks", "dork", 'site:ipos.gov.sg "{q}"', target_types=_ALL_ENTITY_TYPES),
    _spec("check_my_ssm_ezbiz_dork", "my_ssm_ezbiz_dork", "corporate_apac", "Malaysia SSM Companies Commission", "dork", 'site:ssm.com.my "{q}"', target_types=_CORP_TYPES),
    _spec("check_my_bursa_malaysia_dork", "my_bursa_malaysia_dork", "securities_apac", "Malaysia Bursa Malaysia Filings", "dork", 'site:bursamalaysia.com "{q}"', target_types=_CORP_TYPES),
    _spec("check_my_sc_enforcement_dork", "my_sc_enforcement_dork", "regulatory_apac", "Malaysia Securities Commission", "dork", 'site:sc.com.my "{q}"', target_types=_PERSON_LEGAL_TYPES),
    _spec("check_my_kehakiman_courts_dork", "my_kehakiman_courts_dork", "legal_apac", "Malaysia Judiciary e-Kehakiman", "dork", 'site:kehakiman.gov.my "{q}"', target_types=_PERSON_LEGAL_TYPES),
    _spec("check_my_myipo_dork", "my_myipo_dork", "ip_apac", "Malaysia MyIPO Intellectual Property", "dork", 'site:myipo.gov.my "{q}"', target_types=_ALL_ENTITY_TYPES),
    _spec("check_id_ahu_kemenkumham_dork", "id_ahu_kemenkumham_dork", "corporate_apac", "Indonesia AHU Kemenkumham Registry", "dork", 'site:ahu.go.id "{q}"', target_types=_CORP_TYPES),
    _spec("check_id_idx_filings_dork", "id_idx_filings_dork", "securities_apac", "Indonesia IDX Stock Exchange", "dork", 'site:idx.co.id "{q}"', target_types=_CORP_TYPES),
    _spec("check_id_ojk_financial_dork", "id_ojk_financial_dork", "regulatory_apac", "Indonesia OJK Financial Authority", "dork", 'site:ojk.go.id "{q}"', target_types=_CORP_TYPES),
    _spec("check_id_mahkamah_agung_dork", "id_mahkamah_agung_dork", "legal_apac", "Indonesia Supreme Court Putusan", "dork", 'site:putusan3.mahkamahagung.go.id OR site:mahkamahagung.go.id "{q}"', target_types=_PERSON_LEGAL_TYPES),
    _spec("check_id_lpse_procurement_dork", "id_lpse_procurement_dork", "procurement_apac", "Indonesia LKPP / LPSE Procurement", "dork", 'site:lkpp.go.id OR site:inaproc.id "{q}"', target_types=_CORP_TYPES),
    _spec("check_ph_sec_companies_dork", "ph_sec_companies_dork", "corporate_apac", "Philippines SEC Corporate Registry", "dork", 'site:sec.gov.ph "{q}"', target_types=_CORP_TYPES),
    _spec("check_ph_pse_edge_dork", "ph_pse_edge_dork", "securities_apac", "Philippines PSE EDGE Disclosures", "dork", 'site:edge.pse.com.ph "{q}"', target_types=_CORP_TYPES),
    _spec("check_ph_dti_bnrs_dork", "ph_dti_bnrs_dork", "corporate_apac", "Philippines DTI Business Name Registry", "dork", 'site:bnrs.dti.gov.ph "{q}"', target_types=_CORP_TYPES),
    _spec("check_ph_supreme_court_dork", "ph_supreme_court_dork", "legal_apac", "Philippines Supreme Court E-Library", "dork", 'site:elibrary.judiciary.gov.ph OR site:sc.judiciary.gov.ph "{q}"', target_types=_PERSON_LEGAL_TYPES),
    _spec("check_ph_philgeps_tenders_dork", "ph_philgeps_tenders_dork", "procurement_apac", "Philippines PhilGEPS Procurement", "dork", 'site:philgeps.gov.ph "{q}"', target_types=_CORP_TYPES),
    _spec("check_th_dbd_business_dork", "th_dbd_business_dork", "corporate_apac", "Thailand DBD Business Registry", "dork", 'site:dbd.go.th "{q}"', target_types=_CORP_TYPES),
    _spec("check_th_set_listed_dork", "th_set_listed_dork", "securities_apac", "Thailand SET Stock Exchange", "dork", 'site:set.or.th "{q}"', target_types=_CORP_TYPES),
    _spec("check_th_sec_enforcement_dork", "th_sec_enforcement_dork", "regulatory_apac", "Thailand SEC Enforcement", "dork", 'site:sec.or.th "{q}"', target_types=_PERSON_LEGAL_TYPES),
    _spec("check_th_ratchakitcha_gazette_dork", "th_ratchakitcha_gazette_dork", "gazette_apac", "Thailand Royal Gazette", "dork", 'site:ratchakitcha.soc.go.th "{q}"', target_types=_ALL_ENTITY_TYPES),
    _spec("check_vn_dangkykinhdoanh_dork", "vn_dangkykinhdoanh_dork", "corporate_apac", "Vietnam National Business Registration", "dork", 'site:dangkykinhdoanh.gov.vn "{q}"', target_types=_CORP_TYPES),
    _spec("check_vn_masothue_tax_dork", "vn_masothue_tax_dork", "corporate_apac", "Vietnam Masothue Enterprise Directory", "dork", 'site:masothue.com "{q}"', target_types=_CORP_TYPES),
    _spec("check_vn_hsx_hnx_listed_dork", "vn_hsx_hnx_listed_dork", "securities_apac", "Vietnam HOSE / HNX Disclosures", "dork", 'site:hsx.vn OR site:hnx.vn "{q}"', target_types=_CORP_TYPES),
    _spec("check_kh_moc_business_dork", "kh_moc_business_dork", "corporate_apac", "Cambodia Ministry of Commerce", "dork", 'site:moc.gov.kh "{q}"', target_types=_CORP_TYPES),

    # -------------------------------------------------------------------------
    # Group 4: Oceania (1261-1280, 20 modules)
    # -------------------------------------------------------------------------
    _spec("check_au_asic_connect_dork", "au_asic_connect_dork", "corporate_oceania", "Australia ASIC Connect Registry", "dork", 'site:asic.gov.au OR site:connectonline.asic.gov.au "{q}"', target_types=_CORP_TYPES),
    _spec("check_au_abr_abn_lookup_dork", "au_abr_abn_lookup_dork", "corporate_oceania", "Australia ABR / ABN Lookup", "dork", 'site:abr.business.gov.au "{q}"', target_types=_CORP_TYPES),
    _spec("check_au_asx_announcements_dork", "au_asx_announcements_dork", "securities_oceania", "Australia ASX Announcements", "dork", 'site:asx.com.au "{q}"', target_types=_CORP_TYPES),
    _spec("check_au_austlii_legal_dork", "au_austlii_legal_dork", "legal_oceania", "Australia AustLII Legal Judgments", "dork", 'site:austlii.edu.au "{q}"', target_types=_ALL_ENTITY_TYPES),
    _spec("check_au_trove_nla_api", "au_trove_nla_api", "archives_oceania", "Australia Trove NLA API", "json", "https://api.trove.nla.gov.au/v3/result?q={q}&category=all&encoding=json", target_types=_ALL_ENTITY_TYPES),
    _spec("check_au_trove_nla_dork", "au_trove_nla_dork", "archives_oceania", "Australia Trove NLA Records Dork", "dork", 'site:trove.nla.gov.au "{q}"', target_types=_ALL_ENTITY_TYPES),
    _spec("check_au_acnc_charities_dork", "au_acnc_charities_dork", "ngo_oceania", "Australia ACNC Charities Register", "dork", 'site:acnc.gov.au "{q}"', target_types=_CORP_TYPES),
    _spec("check_au_data_gov_au_json", "au_data_gov_au_json", "opendata_oceania", "Australia data.gov.au Open Data API", "json", "https://data.gov.au/data/api/3/action/package_search?q={q}&rows=10", target_types=_ALL_ENTITY_TYPES),
    _spec("check_au_ipaustralia_dork", "au_ipaustralia_dork", "ip_oceania", "Australia IP Australia", "dork", 'site:ipaustralia.gov.au "{q}"', target_types=_ALL_ENTITY_TYPES),
    _spec("check_au_federal_court_dork", "au_federal_court_dork", "legal_oceania", "Australia Federal Court Judgments", "dork", 'site:fedcourt.gov.au "{q}"', target_types=_PERSON_LEGAL_TYPES),
    _spec("check_au_austender_dork", "au_austender_dork", "procurement_oceania", "Australia AusTender Contracts", "dork", 'site:tenders.gov.au "{q}"', target_types=_CORP_TYPES),
    _spec("check_au_legislation_gov_dork", "au_legislation_gov_dork", "legal_oceania", "Australia Federal Register of Legislation", "dork", 'site:legislation.gov.au "{q}"', target_types=_ALL_ENTITY_TYPES),
    _spec("check_nz_companies_office_html", "nz_companies_office_html", "corporate_oceania", "New Zealand Companies Office", "html", "https://app.companiesoffice.govt.nz/companies/app/ui/pages/companies/search?q={q}&entityTypes=ALL&entityStatusGroups=ALL&start=0&limit=15&mode=advanced", target_types=_CORP_TYPES, match_regex=r'class=["\']entityName["\'][^>]*>(.*?)</span>|<a[^>]*href=["\'][^"\']*companies/app/ui/pages/companies/\d+[^"\']*["\'][^>]*>(.*?)</a>', not_found_markers=("no companies matched", "0 results found")),
    _spec("check_nz_companies_office_dork", "nz_companies_office_dork", "corporate_oceania", "New Zealand Companies Office Dork", "dork", 'site:companies-register.companiesoffice.govt.nz "{q}"', target_types=_CORP_TYPES),
    _spec("check_nz_gazette_dork", "nz_gazette_dork", "gazette_oceania", "New Zealand Gazette", "dork", 'site:gazette.govt.nz "{q}"', target_types=_ALL_ENTITY_TYPES),
    _spec("check_nz_nzlii_legal_dork", "nz_nzlii_legal_dork", "legal_oceania", "New Zealand NZLII Court Decisions", "dork", 'site:nzlii.org "{q}"', target_types=_ALL_ENTITY_TYPES),
    _spec("check_nz_nzx_listed_dork", "nz_nzx_listed_dork", "securities_oceania", "New Zealand NZX Listed Disclosures", "dork", 'site:nzx.com "{q}"', target_types=_CORP_TYPES),
    _spec("check_nz_charities_register_dork", "nz_charities_register_dork", "ngo_oceania", "New Zealand Charities Services", "dork", 'site:charities.govt.nz "{q}"', target_types=_CORP_TYPES),
    _spec("check_nz_iponz_ip_dork", "nz_iponz_ip_dork", "ip_oceania", "New Zealand IPONZ IP Registry", "dork", 'site:iponz.govt.nz "{q}"', target_types=_ALL_ENTITY_TYPES),
    _spec("check_pg_ipa_registry_dork", "pg_ipa_registry_dork", "corporate_oceania", "Papua New Guinea IPA Registry", "dork", 'site:ipa.gov.pg "{q}"', target_types=_CORP_TYPES),

    # -------------------------------------------------------------------------
    # Group 5: Middle East & Africa (1281-1320, 40 modules)
    # -------------------------------------------------------------------------
    _spec("check_ae_difc_public_register_dork", "ae_difc_public_register_dork", "corporate_mena", "UAE DIFC Public Register", "dork", 'site:difc.ae "{q}"', target_types=_CORP_TYPES),
    _spec("check_ae_adgm_registration_dork", "ae_adgm_registration_dork", "corporate_mena", "UAE ADGM Registration Authority", "dork", 'site:adgm.com "{q}"', target_types=_CORP_TYPES),
    _spec("check_ae_ner_economy_dork", "ae_ner_economy_dork", "corporate_mena", "UAE National Economic Register", "dork", 'site:ner.economy.ae OR site:moec.gov.ae "{q}"', target_types=_CORP_TYPES),
    _spec("check_ae_dfm_adx_listed_dork", "ae_dfm_adx_listed_dork", "securities_mena", "UAE DFM / ADX Listed Filings", "dork", 'site:dfm.ae OR site:adx.ae "{q}"', target_types=_CORP_TYPES),
    _spec("check_ae_sca_financial_dork", "ae_sca_financial_dork", "regulatory_mena", "UAE SCA Financial Authority", "dork", 'site:sca.gov.ae "{q}"', target_types=_CORP_TYPES),
    _spec("check_ae_dubai_courts_dork", "ae_dubai_courts_dork", "legal_mena", "UAE Dubai & DIFC Courts", "dork", 'site:dc.gov.ae OR site:difccourts.ae "{q}"', target_types=_PERSON_LEGAL_TYPES),
    _spec("check_sa_wathq_commerce_dork", "sa_wathq_commerce_dork", "corporate_mena", "Saudi Arabia Wathq / Ministry of Commerce", "dork", 'site:mc.gov.sa OR site:wathq.sa "{q}"', target_types=_CORP_TYPES),
    _spec("check_sa_tadawul_listed_dork", "sa_tadawul_listed_dork", "securities_mena", "Saudi Arabia Tadawul Exchange", "dork", 'site:saudiexchange.sa "{q}"', target_types=_CORP_TYPES),
    _spec("check_sa_cma_enforcement_dork", "sa_cma_enforcement_dork", "regulatory_mena", "Saudi Arabia Capital Market Authority", "dork", 'site:cma.org.sa "{q}"', target_types=_PERSON_LEGAL_TYPES),
    _spec("check_sa_etimad_tenders_dork", "sa_etimad_tenders_dork", "procurement_mena", "Saudi Arabia Etimad Procurement", "dork", 'site:etimad.sa "{q}"', target_types=_CORP_TYPES),
    _spec("check_qa_qfc_register_dork", "qa_qfc_register_dork", "corporate_mena", "Qatar Financial Centre Register", "dork", 'site:qfc.qa "{q}"', target_types=_CORP_TYPES),
    _spec("check_qa_qse_listed_dork", "qa_qse_listed_dork", "securities_mena", "Qatar Stock Exchange Filings", "dork", 'site:qe.com.qa "{q}"', target_types=_CORP_TYPES),
    _spec("check_bh_sijilat_registry_dork", "bh_sijilat_registry_dork", "corporate_mena", "Bahrain Sijilat Commercial Registry", "dork", 'site:sijilat.bh "{q}"', target_types=_CORP_TYPES),
    _spec("check_kw_moci_commerce_dork", "kw_moci_commerce_dork", "corporate_mena", "Kuwait Ministry of Commerce", "dork", 'site:moci.gov.kw "{q}"', target_types=_CORP_TYPES),
    _spec("check_om_invest_easy_dork", "om_invest_easy_dork", "corporate_mena", "Oman Invest Easy / MOCIIP", "dork", 'site:business.gov.om OR site:tejarah.gov.om "{q}"', target_types=_CORP_TYPES),
    _spec("check_jo_ccd_companies_dork", "jo_ccd_companies_dork", "corporate_mena", "Jordan Companies Control Dept", "dork", 'site:ccd.gov.jo "{q}"', target_types=_CORP_TYPES),
    _spec("check_il_corporations_ica_dork", "il_corporations_ica_dork", "corporate_mena", "Israel Corporations Authority", "dork", 'site:ica.justice.gov.il "{q}"', target_types=_CORP_TYPES),
    _spec("check_il_takdin_legal_dork", "il_takdin_legal_dork", "legal_mena", "Israel Takdin / Nevo Legal Decisions", "dork", 'site:takdin.co.il OR site:nevo.co.il "{q}"', target_types=_PERSON_LEGAL_TYPES),
    _spec("check_il_tase_maya_dork", "il_tase_maya_dork", "securities_mena", "Israel TASE Maya Disclosures", "dork", 'site:maya.tase.co.il "{q}"', target_types=_CORP_TYPES),
    _spec("check_il_datagov_json", "il_datagov_json", "opendata_mena", "Israel data.gov.il Open Data API", "json", "https://data.gov.il/api/3/action/package_search?q={q}&rows=10", target_types=_ALL_ENTITY_TYPES),
    _spec("check_tr_mersis_registry_dork", "tr_mersis_registry_dork", "corporate_mena", "Turkey MERSIS Business Registry", "dork", 'site:mersis.gtb.gov.tr OR site:mersis.ticaret.gov.tr "{q}"', target_types=_CORP_TYPES),
    _spec("check_tr_ticaret_sicil_dork", "tr_ticaret_sicil_dork", "gazette_mena", "Turkey Trade Registry Gazette", "dork", 'site:ticaretsicil.gov.tr "{q}"', target_types=_CORP_TYPES),
    _spec("check_tr_kap_bist_dork", "tr_kap_bist_dork", "securities_mena", "Turkey KAP BIST Disclosures", "dork", 'site:kap.org.tr "{q}"', target_types=_CORP_TYPES),
    _spec("check_tr_resmi_gazete_dork", "tr_resmi_gazete_dork", "gazette_mena", "Turkey Resmi Gazete Official Gazette", "dork", 'site:resmigazete.gov.tr "{q}"', target_types=_ALL_ENTITY_TYPES),
    _spec("check_za_cipc_companies_dork", "za_cipc_companies_dork", "corporate_africa", "South Africa CIPC Registry", "dork", 'site:cipc.co.za "{q}"', target_types=_CORP_TYPES),
    _spec("check_za_saflii_legal_dork", "za_saflii_legal_dork", "legal_africa", "South Africa SAFLII Legal Judgments", "dork", 'site:saflii.org "{q}"', target_types=_ALL_ENTITY_TYPES),
    _spec("check_za_jse_sens_dork", "za_jse_sens_dork", "securities_africa", "South Africa JSE SENS Filings", "dork", 'site:jse.co.za "{q}"', target_types=_CORP_TYPES),
    _spec("check_za_gov_gazette_dork", "za_gov_gazette_dork", "gazette_africa", "South Africa Government Gazette", "dork", 'site:gpwonline.co.za OR site:greengazette.co.za "{q}"', target_types=_ALL_ENTITY_TYPES),
    _spec("check_ng_cac_companies_dork", "ng_cac_companies_dork", "corporate_africa", "Nigeria CAC Corporate Affairs", "dork", 'site:cac.gov.ng "{q}"', target_types=_CORP_TYPES),
    _spec("check_ng_ngx_listed_dork", "ng_ngx_listed_dork", "securities_africa", "Nigeria NGX Exchange Filings", "dork", 'site:ngxgroup.com "{q}"', target_types=_CORP_TYPES),
    _spec("check_ng_nigerialii_dork", "ng_nigerialii_dork", "legal_africa", "Nigeria NigeriaLII Legal Decisions", "dork", 'site:nigerialii.org "{q}"', target_types=_PERSON_LEGAL_TYPES),
    _spec("check_ke_brs_business_dork", "ke_brs_business_dork", "corporate_africa", "Kenya BRS Business Registry", "dork", 'site:brs.go.ke "{q}"', target_types=_CORP_TYPES),
    _spec("check_ke_kenyalaw_dork", "ke_kenyalaw_dork", "legal_africa", "Kenya KenyaLaw Judgments & Gazette", "dork", 'site:kenyalaw.org "{q}"', target_types=_ALL_ENTITY_TYPES),
    _spec("check_ke_nse_listed_dork", "ke_nse_listed_dork", "securities_africa", "Kenya Nairobi Securities Exchange", "dork", 'site:nse.co.ke "{q}"', target_types=_CORP_TYPES),
    _spec("check_eg_gafi_investment_dork", "eg_gafi_investment_dork", "corporate_africa", "Egypt GAFI Companies Registry", "dork", 'site:gafi.gov.eg "{q}"', target_types=_CORP_TYPES),
    _spec("check_eg_egx_listed_dork", "eg_egx_listed_dork", "securities_africa", "Egypt EGX Stock Exchange", "dork", 'site:egx.com.eg "{q}"', target_types=_CORP_TYPES),
    _spec("check_ma_ompic_directinfo_dork", "ma_ompic_directinfo_dork", "corporate_africa", "Morocco OMPIC / DirectInfo Registry", "dork", 'site:directinfo.ma OR site:ompic.ma "{q}"', target_types=_CORP_TYPES),
    _spec("check_mu_cbrd_companies_dork", "mu_cbrd_companies_dork", "corporate_africa", "Mauritius CBRD Business Registry", "dork", 'site:companies.govmu.org "{q}"', target_types=_CORP_TYPES),
    _spec("check_gh_rgd_companies_dork", "gh_rgd_companies_dork", "corporate_africa", "Ghana RGD / ORC Company Registry", "dork", 'site:rgd.gov.gh OR site:orc.gov.gh "{q}"', target_types=_CORP_TYPES),
    _spec("check_rw_rdb_business_dork", "rw_rdb_business_dork", "corporate_africa", "Rwanda Development Board Registry", "dork", 'site:rdb.rw "{q}"', target_types=_CORP_TYPES),
)


# =============================================================================
# Dynamic Function Generation & Registry Binding
# =============================================================================

def _make_check_fn(spec: dict[str, Any]) -> Callable[[str], dict[str, Any]]:
    """Create a bound check function for a declarative module spec."""
    module_name = spec["module_name"]
    category = spec["category"]
    source_name = spec["source_name"]
    mode = spec["mode"]
    target = spec["target"]
    match_regex = spec["match_regex"]
    not_found_markers = spec["not_found_markers"]

    if mode == "json":
        def _check(identifier: str) -> dict[str, Any]:
            return _probe_json_api(module_name, category, identifier, target, source_name=source_name)
    elif mode == "html":
        def _check(identifier: str) -> dict[str, Any]:
            return _probe_html_endpoint(
                module_name,
                category,
                identifier,
                target,
                source_name=source_name,
                match_regex=match_regex,
                not_found_markers=not_found_markers,
            )
    else:
        def _check(identifier: str) -> dict[str, Any]:
            return _probe_dork(module_name, category, identifier, target, source_name=source_name)

    _check.__name__ = spec["fn_name"]
    _check.__qualname__ = spec["fn_name"]
    _check.__doc__ = f"Check {source_name} ({category}) for the given identifier."
    return _check


BATCH_1121_1320_MODULES: dict[str, Callable[[str], dict[str, Any]]] = {}
_SPEC_BY_FN_NAME: dict[str, dict[str, Any]] = {}

for _entry in MODULE_SPECS:
    _fn_name = _entry["fn_name"]
    if _fn_name in BATCH_1121_1320_MODULES:
        raise ValueError(f"Duplicate module function name: {_fn_name}")
    _fn = _make_check_fn(_entry)
    globals()[_fn_name] = _fn
    BATCH_1121_1320_MODULES[_fn_name] = _fn
    _SPEC_BY_FN_NAME[_fn_name] = _entry

BATCH_FUNCTIONS = BATCH_1121_1320_MODULES


# =============================================================================
# Batch Orchestrator
# =============================================================================

def run_batch_1121_1320(
    target_type: str,
    target_value: str,
    limit: int = 12,
) -> list[dict[str, Any]]:
    """Run eligible checks within the original batch limit, excluding search and link probes."""
    t_type = (target_type or "").strip().lower()
    t_val = _clean_query(target_value)
    if not t_val or t_type not in _ALL_ENTITY_TYPES:
        return []

    applicable = [
        spec for spec in MODULE_SPECS
        if t_type in spec["target_types"]
    ]
    applicable.sort(key=lambda s: s["priority"])

    if limit > 0:
        applicable = applicable[:limit]

    results: list[dict[str, Any]] = []
    from core.finding_quality import eligible_spec

    applicable = [spec for spec in applicable if eligible_spec(spec)]
    if not applicable:
        return []
    with ThreadPoolExecutor(max_workers=6) as executor:
        futures = {
            executor.submit(BATCH_1121_1320_MODULES[spec["fn_name"]], t_val): spec
            for spec in applicable
        }
        for future in as_completed(futures):
            spec = futures[future]
            try:
                results.append(future.result())
            except Exception as exc:  # pragma: no cover
                results.append(
                    make_result(
                        spec["module_name"],
                        spec["category"],
                        t_val,
                        found=False,
                        error=str(exc),
                    )
                )
    return results
