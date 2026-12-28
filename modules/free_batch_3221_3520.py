"""Modules 3221-3520: Public Records, Organizations, Corporate KYB & Governance.

Includes:
  - Modules 3221-3240: Core 20 Public Records & Organizations checks (company registry,
    directors, status, incorporation date, registered address, trademarks, patents,
    government contracts, procurement history, nonprofits, charities, sanctions,
    regulatory filings, annual reports, stock listings, LEI, name history,
    subsidiaries, ownership structure, and KYB risk summary).
  - Modules 3241-3520: 280 Global corporate registries, beneficial ownership,
    charities/NGOs, procurement/tenders, financial regulators, stock exchanges,
    and IP/regulatory risk intelligence checks.

All 300 modules are 100% free, zero-API-key checks returning the MODULE_CONTRACT.md schema:
  {"module": str, "category": str, "found": bool, "identifier": str,
   "url": str | None, "data": dict, "error": str | None}
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import re
from typing import Any, Callable
from urllib.parse import quote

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


_SUPPORTED_TARGET_TYPES: frozenset[str] = frozenset({
    "company",
    "person",
    "surname",
    "lei",
    "domain",
    "keyword",
})

_LEI_RE = re.compile(r"^[A-Z0-9]{20}$")

_BROWSER_HEADERS: dict[str, str] = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}

_SEC_HEADERS: dict[str, str] = {
    "User-Agent": "KeryxOSINT/1.0 (public-records-research@keryx.local)",
    "Accept": "application/json, text/plain, */*",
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
)


def _clean_query(target_value: str) -> str:
    return re.sub(r"\s+", " ", (target_value or "").strip())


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
    slug = _slugify(query)
    return (
        template.replace("{q}", encoded)
        .replace("{q_upper}", quote(query.upper(), safe=""))
        .replace("{q_lower}", quote(query.lower(), safe=""))
        .replace("{slug}", slug)
        .replace("{raw}", query)
    )


def _render_json_body(template: Any, query: str) -> Any:
    if isinstance(template, str):
        return template.replace("{q}", query).replace("{q_upper}", query.upper())
    if isinstance(template, list):
        return [_render_json_body(item, query) for item in template]
    if isinstance(template, dict):
        return {k: _render_json_body(v, query) for k, v in template.items()}
    return template


def _probe_json_api(
    module_name: str,
    category: str,
    target_value: str,
    url_template: str,
    *,
    results_path: tuple[Any, ...] = (),
    headers: dict[str, str] | None = None,
    method: str = "GET",
    json_body: Any = None,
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
        body = _render_json_body(json_body, q) if json_body is not None else None
        resp, err, _meta = safe_post(url, headers=req_headers, json_body=body, timeout=8)
    else:
        resp, err, _meta = safe_get(url, headers=req_headers, timeout=8)

    if err or resp is None:
        return make_result(
            module_name,
            category,
            target_value,
            found=False,
            url=url,
            error=err or "No response",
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

    extracted = _extract_nested(payload, results_path) if results_path else payload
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


def _probe_html_endpoint(
    module_name: str,
    category: str,
    target_value: str,
    url_template: str,
    *,
    not_found_markers: tuple[str, ...] = (),
    positive_markers: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Probe a public HTML endpoint without bypassing anti-bot or CAPTCHA gates."""
    q = _clean_query(target_value)
    if not q:
        return make_result(module_name, category, target_value, found=False, error="Empty query")

    url = _format_url(url_template, q)
    resp, err, _meta = safe_get(url, headers=_BROWSER_HEADERS, timeout=8)
    if err or resp is None:
        return make_result(
            module_name,
            category,
            target_value,
            found=False,
            url=url,
            error=err or "No response",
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
            module_name,
            category,
            target_value,
            found=False,
            url=url,
            data={"http_status": resp.status_code},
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
        module_name,
        category,
        target_value,
        found=False,
        url=url,
        data={"http_status": resp.status_code},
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
    """Query DuckDuckGo/Bing via _dork_ddg_bing for a site-scoped corporate/public-records lookup."""
    q = _clean_query(target_value)
    if not q:
        return make_result(module_name, category, target_value, found=False, error="Empty query")

    parts = [f"site:{site_domain}" if site_domain else "", f'"{q}"', extra_terms.strip()]
    query = " ".join(p for p in parts if p)
    hits, errs = _dork_ddg_bing(query, limit=limit)
    dom_low = site_domain.lower().lstrip("www.")
    if dom_low:
        hits = [h for h in hits if dom_low in (h.get("url") or "").lower()]

    found = len(hits) > 0
    return make_result(
        module_name,
        category,
        target_value,
        found=found,
        url=hits[0]["url"] if found else None,
        data={"query": query, "count": len(hits), "results": hits[:5]},
        error="; ".join(errs) if (not found and errs) else None,
    )


def _fetch_gleif_records(query: str) -> tuple[list[dict[str, Any]], str, str | None]:
    """Fetch GLEIF LEI records by exact LEI or legal name."""
    q_up = query.upper().strip()
    if _LEI_RE.match(q_up):
        url = f"https://api.gleif.org/api/v1/lei-records/{q_up}"
    else:
        url = f"https://api.gleif.org/api/v1/lei-records?filter[entity.legalName]={quote(query, safe='')}&page[size]=5"

    resp, err, _meta = safe_get(url, headers={"Accept": "application/vnd.api+json"}, timeout=8)
    if err or resp is None:
        return [], url, err or "No response"
    if resp.status_code in (404, 429) or resp.status_code >= 500:
        return [], url, f"HTTP {resp.status_code}"

    payload = safe_json(resp)
    if not isinstance(payload, dict):
        return [], url, "Non-JSON GLEIF response"

    data = payload.get("data")
    if isinstance(data, dict):
        return [data], url, None
    if isinstance(data, list):
        return [x for x in data if isinstance(x, dict)], url, None
    return [], url, None


def _probe_gleif_aspect(
    module_name: str,
    category: str,
    target_value: str,
    aspect: str,
) -> dict[str, Any]:
    """Query GLEIF API for specific entity governance, address, history, or ownership aspects."""
    q = _clean_query(target_value)
    if not q:
        return make_result(module_name, category, target_value, found=False, error="Empty query")

    records, url, err = _fetch_gleif_records(q)
    if err and not records:
        return make_result(module_name, category, target_value, found=False, url=url, error=err)
    if not records:
        return make_result(module_name, category, target_value, found=False, url=url, data={"count": 0})

    top = records[0]
    lei = top.get("id") or ""
    attrs = top.get("attributes") or {}
    entity = attrs.get("entity") or {}
    reg = attrs.get("registration") or {}
    legal_name = (entity.get("legalName") or {}).get("name") or ""

    if aspect == "lei":
        summaries = [
            {
                "lei": r.get("id"),
                "legal_name": ((r.get("attributes") or {}).get("entity") or {}).get("legalName", {}).get("name"),
                "status": ((r.get("attributes") or {}).get("entity") or {}).get("status"),
                "jurisdiction": ((r.get("attributes") or {}).get("entity") or {}).get("jurisdiction"),
            }
            for r in records[:5]
        ]
        return make_result(
            module_name,
            category,
            target_value,
            found=True,
            url=f"https://search.gleif.org/#/record/{lei}" if lei else url,
            data={"count": len(records), "lei": lei, "legal_name": legal_name, "records": summaries},
        )

    if aspect == "status":
        status = entity.get("status")
        reg_status = reg.get("status")
        return make_result(
            module_name,
            category,
            target_value,
            found=bool(status or reg_status),
            url=f"https://search.gleif.org/#/record/{lei}" if lei else url,
            data={
                "lei": lei,
                "legal_name": legal_name,
                "entity_status": status,
                "registration_status": reg_status,
                "next_renewal_date": reg.get("nextRenewalDate"),
            },
        )

    if aspect == "incorporation_date":
        creation_date = entity.get("creationDate") or reg.get("initialRegistrationDate")
        return make_result(
            module_name,
            category,
            target_value,
            found=bool(creation_date),
            url=f"https://search.gleif.org/#/record/{lei}" if lei else url,
            data={
                "lei": lei,
                "legal_name": legal_name,
                "creation_date": entity.get("creationDate"),
                "initial_lei_registration": reg.get("initialRegistrationDate"),
                "jurisdiction": entity.get("jurisdiction"),
            },
        )

    if aspect == "address":
        legal_addr = entity.get("legalAddress") or {}
        hq_addr = entity.get("headquartersAddress") or {}
        has_addr = bool(legal_addr or hq_addr)
        return make_result(
            module_name,
            category,
            target_value,
            found=has_addr,
            url=f"https://search.gleif.org/#/record/{lei}" if lei else url,
            data={
                "lei": lei,
                "legal_name": legal_name,
                "legal_address": legal_addr,
                "headquarters_address": hq_addr,
            },
        )

    if aspect == "name_history":
        other_names = entity.get("otherNames") or []
        trans_names = entity.get("transliteratedOtherNames") or []
        return make_result(
            module_name,
            category,
            target_value,
            found=bool(other_names or trans_names or legal_name),
            url=f"https://search.gleif.org/#/record/{lei}" if lei else url,
            data={
                "lei": lei,
                "current_legal_name": legal_name,
                "other_names": other_names[:10],
                "transliterated_names": trans_names[:10],
            },
        )

    if aspect in ("direct_parent", "ultimate_parent", "direct_children", "ultimate_children", "managing_lou", "isin"):
        rel_map = {
            "direct_parent": f"https://api.gleif.org/api/v1/lei-records/{lei}/direct-parent",
            "ultimate_parent": f"https://api.gleif.org/api/v1/lei-records/{lei}/ultimate-parent",
            "direct_children": f"https://api.gleif.org/api/v1/lei-records/{lei}/direct-children?page[size]=5",
            "ultimate_children": f"https://api.gleif.org/api/v1/lei-records/{lei}/ultimate-children?page[size]=5",
            "managing_lou": f"https://api.gleif.org/api/v1/lei-records/{lei}/managing-lou",
            "isin": f"https://api.gleif.org/api/v1/lei-records/{lei}/isins?page[size]=10",
        }
        rel_url = rel_map[aspect]
        r_resp, r_err, _ = safe_get(rel_url, headers={"Accept": "application/vnd.api+json"}, timeout=8)
        if r_err or r_resp is None or r_resp.status_code >= 400:
            return make_result(
                module_name,
                category,
                target_value,
                found=False,
                url=rel_url,
                data={"lei": lei, "legal_name": legal_name},
                error=r_err or (f"HTTP {r_resp.status_code}" if r_resp else "No response"),
            )
        r_json = safe_json(r_resp) or {}
        r_data = r_json.get("data")
        has_rel = bool(r_data)
        return make_result(
            module_name,
            category,
            target_value,
            found=has_rel,
            url=rel_url if has_rel else None,
            data={"lei": lei, "legal_name": legal_name, "relationship": r_data},
        )

    # Default: subsidiary / ownership structure graph
    parents_out: dict[str, Any] = {}
    for rel_key in ("direct-parent", "ultimate-parent", "direct-children"):
        p_url = f"https://api.gleif.org/api/v1/lei-records/{lei}/{rel_key}?page[size]=5"
        p_resp, p_err, _ = safe_get(p_url, headers={"Accept": "application/vnd.api+json"}, timeout=6)
        if not p_err and p_resp is not None and p_resp.status_code == 200:
            p_json = safe_json(p_resp) or {}
            if p_json.get("data"):
                parents_out[rel_key] = p_json["data"]

    return make_result(
        module_name,
        category,
        target_value,
        found=bool(parents_out),
        url=f"https://search.gleif.org/#/record/{lei}" if lei else url,
        data={"lei": lei, "legal_name": legal_name, "ownership_links": parents_out},
    )


def _probe_composite_kyb(
    module_name: str,
    category: str,
    target_value: str,
    mode: str,
) -> dict[str, Any]:
    """Composite public-records lookup combining free government & corporate APIs."""
    q = _clean_query(target_value)
    if not q:
        return make_result(module_name, category, target_value, found=False, error="Empty query")

    if mode == "company_registry":
        records, url, err = _fetch_gleif_records(q)
        if records:
            top = records[0]
            attrs = top.get("attributes") or {}
            entity = attrs.get("entity") or {}
            return make_result(
                module_name,
                category,
                target_value,
                found=True,
                url=f"https://search.gleif.org/#/record/{top.get('id', '')}",
                data={
                    "source": "GLEIF",
                    "lei": top.get("id"),
                    "legal_name": (entity.get("legalName") or {}).get("name"),
                    "jurisdiction": entity.get("jurisdiction"),
                    "status": entity.get("status"),
                    "count": len(records),
                },
            )
        # Fallback to France Annuaire des Entreprises public API
        fr_url = f"https://recherche-entreprises.api.gouv.fr/search?q={quote(q, safe='')}&per_page=3"
        fr_resp, fr_err, _ = safe_get(fr_url, timeout=8)
        if not fr_err and fr_resp is not None and fr_resp.status_code == 200:
            fr_json = safe_json(fr_resp) or {}
            fr_res = fr_json.get("results") or []
            if fr_res:
                return make_result(
                    module_name,
                    category,
                    target_value,
                    found=True,
                    url=fr_url,
                    data={"source": "FR_ANNUAIRE", "count": len(fr_res), "results": fr_res[:3]},
                )
        return make_result(module_name, category, target_value, found=False, url=url, error=err)

    if mode == "risk_summary":
        signals: dict[str, Any] = {}
        records, _, _ = _fetch_gleif_records(q)
        if records:
            ent = (records[0].get("attributes") or {}).get("entity") or {}
            signals["gleif_lei"] = records[0].get("id")
            signals["entity_status"] = ent.get("status")
            signals["jurisdiction"] = ent.get("jurisdiction")

        sanctions_hits, _ = _dork_ddg_bing(f'site:opensanctions.org "{q}"', limit=5)
        if sanctions_hits:
            signals["opensanctions_hits"] = len(sanctions_hits)

        sec_url = f"https://efts.sec.gov/LATEST/search-index?q={quote(q, safe='')}"
        sec_resp, sec_err, _ = safe_get(sec_url, headers=_SEC_HEADERS, timeout=8)
        if not sec_err and sec_resp is not None and sec_resp.status_code == 200:
            sec_json = safe_json(sec_resp) or {}
            total_hits = ((sec_json.get("hits") or {}).get("total") or {}).get("value", 0)
            if total_hits:
                signals["sec_edgar_filings"] = total_hits

        risk_level = "ELEVATED" if signals.get("opensanctions_hits") else ("LOW" if signals else "UNKNOWN")
        signals["risk_level"] = risk_level
        return make_result(
            module_name,
            category,
            target_value,
            found=bool(signals.get("gleif_lei") or signals.get("opensanctions_hits") or signals.get("sec_edgar_filings")),
            url=f"https://search.gleif.org/#/record/{signals['gleif_lei']}" if signals.get("gleif_lei") else None,
            data=signals,
        )

    return _probe_dork(module_name, category, target_value, "", extra_terms=mode)


# ---------------------------------------------------------------------------
# Declarative 300-module specification (Modules 3221-3520)
# ---------------------------------------------------------------------------

MODULE_SPECS: tuple[dict[str, Any], ...] = (
    # === Core 20 Public Records & Organizations Modules (3221-3240) ===
    {"id": 3221, "name": "check_company_registry_lookup", "category": "Corporate Registry", "kind": "composite", "mode": "company_registry", "target_types": ("company", "lei", "keyword"), "priority": 1},
    {"id": 3222, "name": "check_public_director_name_lookup", "category": "Corporate Governance", "kind": "dork", "domain": "opencorporates.com", "extra": "officer OR director", "target_types": ("person", "surname", "company", "keyword"), "priority": 1},
    {"id": 3223, "name": "check_public_company_status_checker", "category": "Corporate Registry", "kind": "gleif", "aspect": "status", "target_types": ("company", "lei"), "priority": 1},
    {"id": 3224, "name": "check_public_incorporation_date_lookup", "category": "Corporate Registry", "kind": "gleif", "aspect": "incorporation_date", "target_types": ("company", "lei"), "priority": 1},
    {"id": 3225, "name": "check_public_registered_address_parser", "category": "Corporate Registry", "kind": "gleif", "aspect": "address", "target_types": ("company", "lei"), "priority": 1},
    {"id": 3226, "name": "check_public_trademark_lookup", "category": "Intellectual Property", "kind": "dork", "domain": "tsdr.uspto.gov", "extra": "trademark", "target_types": ("company", "keyword", "domain"), "priority": 1},
    {"id": 3227, "name": "check_public_patent_lookup", "category": "Intellectual Property", "kind": "dork", "domain": "patents.google.com", "extra": "assignee OR inventor", "target_types": ("company", "person", "surname", "keyword"), "priority": 1},
    {"id": 3228, "name": "check_public_government_contract_lookup", "category": "Public Procurement", "kind": "json", "url": "https://api.usaspending.gov/api/v2/autocomplete/recipient/?search_text={q}", "results_path": ("results",), "target_types": ("company", "keyword"), "priority": 1},
    {"id": 3229, "name": "check_public_procurement_history_parser", "category": "Public Procurement", "kind": "json", "url": "https://www.contractsfinder.service.gov.uk/Published/Notices/OCDS/Search?keyword={q}&limit=5", "results_path": ("releases",), "target_types": ("company", "keyword"), "priority": 1},
    {"id": 3230, "name": "check_public_nonprofit_registry_lookup", "category": "Nonprofit & Charity", "kind": "json", "url": "https://projects.propublica.org/nonprofits/api/v2/search.json?q={q}", "results_path": ("organizations",), "target_types": ("company", "keyword"), "priority": 1},
    {"id": 3231, "name": "check_public_charity_registration_lookup", "category": "Nonprofit & Charity", "kind": "dork", "domain": "register-of-charities.charitycommission.gov.uk", "extra": "charity", "target_types": ("company", "keyword"), "priority": 1},
    {"id": 3232, "name": "check_public_sanctions_list_comparison", "category": "Sanctions & Compliance", "kind": "dork", "domain": "opensanctions.org", "extra": "sanctions OR pep", "target_types": ("company", "person", "surname", "lei", "keyword"), "priority": 1},
    {"id": 3233, "name": "check_public_regulatory_filing_collector", "category": "Regulatory Filings", "kind": "json", "url": "https://www.federalregister.gov/api/v1/documents.json?conditions[term]={q}&per_page=5", "results_path": ("results",), "target_types": ("company", "keyword"), "priority": 1},
    {"id": 3234, "name": "check_public_annual_report_parser", "category": "Regulatory Filings", "kind": "json", "url": "https://efts.sec.gov/LATEST/search-index?q={q}&forms=10-K,20-F", "headers": _SEC_HEADERS, "results_path": ("hits", "hits"), "target_types": ("company", "keyword"), "priority": 1},
    {"id": 3235, "name": "check_public_stock_exchange_listing_lookup", "category": "Capital Markets", "kind": "dork", "domain": "finance.yahoo.com", "extra": "quote OR stock", "target_types": ("company", "keyword"), "priority": 1},
    {"id": 3236, "name": "check_public_lei_lookup", "category": "Corporate Registry", "kind": "gleif", "aspect": "lei", "target_types": ("company", "lei"), "priority": 1},
    {"id": 3237, "name": "check_public_organization_name_history", "category": "Corporate Registry", "kind": "gleif", "aspect": "name_history", "target_types": ("company", "lei"), "priority": 1},
    {"id": 3238, "name": "check_public_subsidiary_relationship_mapper", "category": "Ownership & Governance", "kind": "gleif", "aspect": "direct_children", "target_types": ("company", "lei"), "priority": 1},
    {"id": 3239, "name": "check_public_ownership_structure_graph", "category": "Ownership & Governance", "kind": "gleif", "aspect": "ownership_graph", "target_types": ("company", "lei"), "priority": 1},
    {"id": 3240, "name": "check_public_organization_risk_summary_generator", "category": "KYB Risk Intelligence", "kind": "composite", "mode": "risk_summary", "target_types": ("company", "lei", "keyword"), "priority": 1},

    # === Global Corporate & Business Registries (3241-3285: 45 modules) ===
    {"id": 3241, "name": "check_uk_companies_house_search", "category": "Global Registries", "kind": "dork", "domain": "find-and-update.company-information.service.gov.uk", "extra": "company", "target_types": ("company", "person", "surname"), "priority": 2},
    {"id": 3242, "name": "check_us_sec_edgar_entity_search", "category": "Global Registries", "kind": "json", "url": "https://efts.sec.gov/LATEST/search-index?q={q}", "headers": _SEC_HEADERS, "results_path": ("hits", "hits"), "target_types": ("company", "keyword"), "priority": 2},
    {"id": 3243, "name": "check_us_delaware_corp_registry", "category": "Global Registries", "kind": "dork", "domain": "icis.corp.delaware.gov", "extra": "entity", "target_types": ("company",), "priority": 3},
    {"id": 3244, "name": "check_us_california_sos_business", "category": "Global Registries", "kind": "dork", "domain": "bizfileonline.sos.ca.gov", "extra": "entity", "target_types": ("company", "person"), "priority": 3},
    {"id": 3245, "name": "check_us_new_york_dos_corp", "category": "Global Registries", "kind": "dork", "domain": "apps.dos.ny.gov", "extra": "corporation", "target_types": ("company",), "priority": 3},
    {"id": 3246, "name": "check_us_texas_comptroller_entity", "category": "Global Registries", "kind": "dork", "domain": "mycpa.cpa.state.tx.us", "extra": "franchise", "target_types": ("company",), "priority": 3},
    {"id": 3247, "name": "check_us_florida_sunbiz_registry", "category": "Global Registries", "kind": "dork", "domain": "search.sunbiz.org", "extra": "Inquiry", "target_types": ("company", "person", "surname"), "priority": 3},
    {"id": 3248, "name": "check_france_annuaire_entreprises_api", "category": "Global Registries", "kind": "json", "url": "https://recherche-entreprises.api.gouv.fr/search?q={q}&per_page=5", "results_path": ("results",), "target_types": ("company", "person", "surname"), "priority": 2},
    {"id": 3249, "name": "check_france_infogreffe_registry", "category": "Global Registries", "kind": "dork", "domain": "infogreffe.fr", "extra": "entreprise", "target_types": ("company",), "priority": 3},
    {"id": 3250, "name": "check_germany_handelsregister_lookup", "category": "Global Registries", "kind": "dork", "domain": "handelsregister.de", "extra": "GmbH OR AG", "target_types": ("company", "person", "surname"), "priority": 2},
    {"id": 3251, "name": "check_germany_unternehmensregister", "category": "Global Registries", "kind": "dork", "domain": "unternehmensregister.de", "extra": "register", "target_types": ("company",), "priority": 3},
    {"id": 3252, "name": "check_netherlands_kvk_registry", "category": "Global Registries", "kind": "dork", "domain": "kvk.nl", "extra": "handelsregister", "target_types": ("company",), "priority": 3},
    {"id": 3253, "name": "check_belgium_kbo_bce_registry", "category": "Global Registries", "kind": "dork", "domain": "kbopub.economie.fgov.be", "extra": "enterprise", "target_types": ("company",), "priority": 3},
    {"id": 3254, "name": "check_switzerland_zefix_registry", "category": "Global Registries", "kind": "dork", "domain": "zefix.ch", "extra": "company", "target_types": ("company",), "priority": 2},
    {"id": 3255, "name": "check_austria_firmenbuch_registry", "category": "Global Registries", "kind": "dork", "domain": "firmenabc.at", "extra": "GmbH", "target_types": ("company", "person"), "priority": 3},
    {"id": 3256, "name": "check_italy_registro_imprese", "category": "Global Registries", "kind": "dork", "domain": "registroimprese.it", "extra": "impresa", "target_types": ("company",), "priority": 3},
    {"id": 3257, "name": "check_spain_borme_registro_mercantil", "category": "Global Registries", "kind": "dork", "domain": "boe.es", "extra": "BORME", "target_types": ("company", "person"), "priority": 3},
    {"id": 3258, "name": "check_portugal_portal_justica_corp", "category": "Global Registries", "kind": "dork", "domain": "publicacoes.mj.pt", "extra": "sociedade", "target_types": ("company",), "priority": 3},
    {"id": 3259, "name": "check_ireland_cro_company_registry", "category": "Global Registries", "kind": "dork", "domain": "core.cro.ie", "extra": "company", "target_types": ("company",), "priority": 3},
    {"id": 3260, "name": "check_norway_brreg_enhetsregisteret_api", "category": "Global Registries", "kind": "json", "url": "https://data.brreg.no/enhetsregisteret/api/enheter?navn={q}&size=5", "results_path": ("_embedded", "enheter"), "target_types": ("company",), "priority": 2},
    {"id": 3261, "name": "check_sweden_bolagsverket_registry", "category": "Global Registries", "kind": "dork", "domain": "bolagsverket.se", "extra": "AB", "target_types": ("company",), "priority": 3},
    {"id": 3262, "name": "check_denmark_cvr_virk_registry", "category": "Global Registries", "kind": "dork", "domain": "datacvr.virk.dk", "extra": "cvr", "target_types": ("company",), "priority": 3},
    {"id": 3263, "name": "check_finland_prh_ytj_registry", "category": "Global Registries", "kind": "json", "url": "https://avoindata.prh.fi/bis/v1?totalResults=false&maxResults=5&name={q}", "results_path": ("results",), "target_types": ("company",), "priority": 2},
    {"id": 3264, "name": "check_iceland_skatturinn_company", "category": "Global Registries", "kind": "dork", "domain": "skatturinn.is", "extra": "fyrirtaekjaskra", "target_types": ("company",), "priority": 4},
    {"id": 3265, "name": "check_poland_krs_registry", "category": "Global Registries", "kind": "dork", "domain": "ekrs.ms.gov.pl", "extra": "KRS", "target_types": ("company",), "priority": 3},
    {"id": 3266, "name": "check_czechia_ares_business_api", "category": "Global Registries", "kind": "dork", "domain": "ares.gov.cz", "extra": "ICO", "target_types": ("company",), "priority": 3},
    {"id": 3267, "name": "check_slovakia_orsr_registry", "category": "Global Registries", "kind": "dork", "domain": "orsr.sk", "extra": "s.r.o.", "target_types": ("company", "person"), "priority": 3},
    {"id": 3268, "name": "check_hungary_cegjegyzek_registry", "category": "Global Registries", "kind": "dork", "domain": "e-cegjegyzek.hu", "extra": "Kft", "target_types": ("company",), "priority": 4},
    {"id": 3269, "name": "check_romania_onrc_registry", "category": "Global Registries", "kind": "dork", "domain": "onrc.ro", "extra": "SRL", "target_types": ("company",), "priority": 4},
    {"id": 3270, "name": "check_greece_gemi_business_registry", "category": "Global Registries", "kind": "dork", "domain": "publicity.businessportal.gr", "extra": "GEMI", "target_types": ("company",), "priority": 4},
    {"id": 3271, "name": "check_estonia_ebusiness_register", "category": "Global Registries", "kind": "dork", "domain": "ariregister.rik.ee", "extra": "OÜ", "target_types": ("company", "person"), "priority": 3},
    {"id": 3272, "name": "check_latvia_ur_enterprise_register", "category": "Global Registries", "kind": "dork", "domain": "info.ur.gov.lv", "extra": "SIA", "target_types": ("company",), "priority": 4},
    {"id": 3273, "name": "check_lithuania_registru_centras", "category": "Global Registries", "kind": "dork", "domain": "registrucentras.lt", "extra": "UAB", "target_types": ("company",), "priority": 4},
    {"id": 3274, "name": "check_luxembourg_rcs_registry", "category": "Global Registries", "kind": "dork", "domain": "lbr.lu", "extra": "RCS", "target_types": ("company",), "priority": 3},
    {"id": 3275, "name": "check_malta_mbr_registry", "category": "Global Registries", "kind": "dork", "domain": "registry.mbr.mt", "extra": "company", "target_types": ("company",), "priority": 4},
    {"id": 3276, "name": "check_cyprus_registrar_companies", "category": "Global Registries", "kind": "dork", "domain": "efiling.drcor.mcit.gov.cy", "extra": "company", "target_types": ("company",), "priority": 4},
    {"id": 3277, "name": "check_canada_corporations_registry", "category": "Global Registries", "kind": "dork", "domain": "ised-isde.canada.ca", "extra": "corporation", "target_types": ("company",), "priority": 2},
    {"id": 3278, "name": "check_australia_asic_abr_registry", "category": "Global Registries", "kind": "dork", "domain": "abr.business.gov.au", "extra": "ABN OR ACN", "target_types": ("company",), "priority": 2},
    {"id": 3279, "name": "check_new_zealand_companies_office", "category": "Global Registries", "kind": "dork", "domain": "app.companiesoffice.govt.nz", "extra": "company", "target_types": ("company", "person"), "priority": 3},
    {"id": 3280, "name": "check_singapore_acra_bizfile", "category": "Global Registries", "kind": "dork", "domain": "bizfile.gov.sg", "extra": "UEN", "target_types": ("company",), "priority": 3},
    {"id": 3281, "name": "check_hong_kong_companies_registry", "category": "Global Registries", "kind": "dork", "domain": "cr.gov.hk", "extra": "company", "target_types": ("company",), "priority": 3},
    {"id": 3282, "name": "check_japan_nta_corporate_number", "category": "Global Registries", "kind": "dork", "domain": "houjin-bangou.nta.go.jp", "extra": "", "target_types": ("company",), "priority": 3},
    {"id": 3283, "name": "check_south_korea_dart_fss", "category": "Global Registries", "kind": "dork", "domain": "dart.fss.or.kr", "extra": "corp", "target_types": ("company",), "priority": 3},
    {"id": 3284, "name": "check_india_mca_corporate_master", "category": "Global Registries", "kind": "dork", "domain": "mca.gov.in", "extra": "CIN OR LLPIN", "target_types": ("company", "person"), "priority": 2},
    {"id": 3285, "name": "check_brazil_cnpj_public_registry", "category": "Global Registries", "kind": "dork", "domain": "cnpj.biz", "extra": "CNPJ", "target_types": ("company",), "priority": 3},

    # === Beneficial Ownership, UBO, Offshore Leaks & Governance (3286-3320: 35 modules) ===
    {"id": 3286, "name": "check_uk_psc_significant_control", "category": "Ownership & Governance", "kind": "dork", "domain": "find-and-update.company-information.service.gov.uk", "extra": "persons-with-significant-control", "target_types": ("company", "person", "surname"), "priority": 2},
    {"id": 3287, "name": "check_openownership_ubo_register", "category": "Ownership & Governance", "kind": "dork", "domain": "register.openownership.org", "extra": "beneficial", "target_types": ("company", "person", "surname"), "priority": 2},
    {"id": 3288, "name": "check_icij_offshore_leaks_entities", "category": "Ownership & Governance", "kind": "dork", "domain": "offshoreleaks.icij.org", "extra": "entity", "target_types": ("company", "person", "surname"), "priority": 2},
    {"id": 3289, "name": "check_icij_panama_papers_records", "category": "Ownership & Governance", "kind": "dork", "domain": "offshoreleaks.icij.org", "extra": "Panama Papers", "target_types": ("company", "person", "surname"), "priority": 3},
    {"id": 3290, "name": "check_icij_paradise_papers_records", "category": "Ownership & Governance", "kind": "dork", "domain": "offshoreleaks.icij.org", "extra": "Paradise Papers", "target_types": ("company", "person", "surname"), "priority": 3},
    {"id": 3291, "name": "check_icij_pandora_papers_records", "category": "Ownership & Governance", "kind": "dork", "domain": "offshoreleaks.icij.org", "extra": "Pandora Papers", "target_types": ("company", "person", "surname"), "priority": 3},
    {"id": 3292, "name": "check_icij_bahamas_leaks_records", "category": "Ownership & Governance", "kind": "dork", "domain": "offshoreleaks.icij.org", "extra": "Bahamas Leaks", "target_types": ("company", "person", "surname"), "priority": 4},
    {"id": 3293, "name": "check_gleif_direct_parent_entity", "category": "Ownership & Governance", "kind": "gleif", "aspect": "direct_parent", "target_types": ("company", "lei"), "priority": 2},
    {"id": 3294, "name": "check_gleif_ultimate_parent_entity", "category": "Ownership & Governance", "kind": "gleif", "aspect": "ultimate_parent", "target_types": ("company", "lei"), "priority": 2},
    {"id": 3295, "name": "check_gleif_ultimate_children_entities", "category": "Ownership & Governance", "kind": "gleif", "aspect": "ultimate_children", "target_types": ("company", "lei"), "priority": 3},
    {"id": 3296, "name": "check_gleif_managing_lou_lookup", "category": "Ownership & Governance", "kind": "gleif", "aspect": "managing_lou", "target_types": ("company", "lei"), "priority": 3},
    {"id": 3297, "name": "check_sec_form_13d_13g_ownership", "category": "Ownership & Governance", "kind": "json", "url": "https://efts.sec.gov/LATEST/search-index?q={q}&forms=SC%2013D,SC%2013G", "headers": _SEC_HEADERS, "results_path": ("hits", "hits"), "target_types": ("company", "person", "surname"), "priority": 2},
    {"id": 3298, "name": "check_sec_form_4_insider_trading", "category": "Ownership & Governance", "kind": "json", "url": "https://efts.sec.gov/LATEST/search-index?q={q}&forms=4", "headers": _SEC_HEADERS, "results_path": ("hits", "hits"), "target_types": ("company", "person", "surname"), "priority": 2},
    {"id": 3299, "name": "check_sec_def_14a_proxy_governance", "category": "Ownership & Governance", "kind": "json", "url": "https://efts.sec.gov/LATEST/search-index?q={q}&forms=DEF%2014A", "headers": _SEC_HEADERS, "results_path": ("hits", "hits"), "target_types": ("company", "person"), "priority": 2},
    {"id": 3300, "name": "check_littlesis_power_network", "category": "Ownership & Governance", "kind": "dork", "domain": "littlesis.org", "extra": "org OR person", "target_types": ("company", "person", "surname"), "priority": 2},
    {"id": 3301, "name": "check_eu_lobbyfacts_transparency", "category": "Lobbying & Influence", "kind": "dork", "domain": "lobbyfacts.eu", "extra": "lobby", "target_types": ("company", "person", "keyword"), "priority": 2},
    {"id": 3302, "name": "check_us_senate_lda_lobbying", "category": "Lobbying & Influence", "kind": "dork", "domain": "lda.senate.gov", "extra": "registrant OR client", "target_types": ("company", "person", "keyword"), "priority": 2},
    {"id": 3303, "name": "check_us_house_lobbying_disclosure", "category": "Lobbying & Influence", "kind": "dork", "domain": "disclosurespreview.house.gov", "extra": "lobbying", "target_types": ("company", "person"), "priority": 3},
    {"id": 3304, "name": "check_opensecrets_lobbying_profile", "category": "Lobbying & Influence", "kind": "dork", "domain": "opensecrets.org", "extra": "lobbying OR orgs", "target_types": ("company", "person", "keyword"), "priority": 2},
    {"id": 3305, "name": "check_us_fara_foreign_agents", "category": "Lobbying & Influence", "kind": "dork", "domain": "efile.fara.gov", "extra": "registrant", "target_types": ("company", "person", "keyword"), "priority": 2},
    {"id": 3306, "name": "check_uk_consultant_lobbyists_register", "category": "Lobbying & Influence", "kind": "dork", "domain": "registerofconsultantlobbyists.org.uk", "extra": "client", "target_types": ("company", "person"), "priority": 3},
    {"id": 3307, "name": "check_canada_lobbyists_registry", "category": "Lobbying & Influence", "kind": "dork", "domain": "lobbycanada.gc.ca", "extra": "registration", "target_types": ("company", "person"), "priority": 3},
    {"id": 3308, "name": "check_australia_lobbyists_register", "category": "Lobbying & Influence", "kind": "dork", "domain": "lobbyists.ag.gov.au", "extra": "client", "target_types": ("company", "person"), "priority": 4},
    {"id": 3309, "name": "check_france_hatvp_lobbyists_repertoire", "category": "Lobbying & Influence", "kind": "dork", "domain": "hatvp.fr", "extra": "repertoire", "target_types": ("company", "person"), "priority": 3},
    {"id": 3310, "name": "check_germany_bundestag_lobbyregister", "category": "Lobbying & Influence", "kind": "dork", "domain": "lobbyregister.bundestag.de", "extra": "suche", "target_types": ("company", "person"), "priority": 3},
    {"id": 3311, "name": "check_bcorp_certified_directory", "category": "ESG & Governance", "kind": "dork", "domain": "bcorporation.net", "extra": "certified", "target_types": ("company", "keyword"), "priority": 3},
    {"id": 3312, "name": "check_un_global_compact_participants", "category": "ESG & Governance", "kind": "dork", "domain": "unglobalcompact.org", "extra": "participant", "target_types": ("company",), "priority": 3},
    {"id": 3313, "name": "check_gri_sustainability_reports", "category": "ESG & Governance", "kind": "dork", "domain": "globalreporting.org", "extra": "sustainability", "target_types": ("company", "keyword"), "priority": 4},
    {"id": 3314, "name": "check_cdp_climate_disclosure", "category": "ESG & Governance", "kind": "dork", "domain": "cdp.net", "extra": "responses", "target_types": ("company",), "priority": 4},
    {"id": 3315, "name": "check_fairtrade_certified_orgs", "category": "ESG & Governance", "kind": "dork", "domain": "info.fairtrade.net", "extra": "operator", "target_types": ("company",), "priority": 4},
    {"id": 3316, "name": "check_iso_public_standards_orgs", "category": "ESG & Governance", "kind": "dork", "domain": "iso.org", "extra": "committee OR organization", "target_types": ("company", "keyword"), "priority": 4},
    {"id": 3317, "name": "check_trustpilot_company_profile", "category": "Corporate Reputation", "kind": "dork", "domain": "trustpilot.com", "extra": "review", "target_types": ("company", "domain"), "priority": 3},
    {"id": 3318, "name": "check_glassdoor_corporate_footprint", "category": "Corporate Reputation", "kind": "dork", "domain": "glassdoor.com", "extra": "Overview", "target_types": ("company",), "priority": 3},
    {"id": 3319, "name": "check_wikidata_organization_entity", "category": "Corporate Knowledge", "kind": "json", "url": "https://www.wikidata.org/w/api.php?action=wbsearchentities&search={q}&language=en&format=json&limit=5", "results_path": ("search",), "target_types": ("company", "person", "keyword"), "priority": 2},
    {"id": 3320, "name": "check_wikipedia_corporate_entry", "category": "Corporate Knowledge", "kind": "json", "url": "https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch={q}&format=json&srlimit=5", "results_path": ("query", "search"), "target_types": ("company", "person", "keyword"), "priority": 2},

    # === Global Charities, Nonprofits, Foundations & NGOs (3321-3360: 40 modules) ===
    {"id": 3321, "name": "check_irs_990_propublica_nonprofit", "category": "Nonprofit & Charity", "kind": "json", "url": "https://projects.propublica.org/nonprofits/api/v2/search.json?q={q}", "results_path": ("organizations",), "target_types": ("company", "keyword"), "priority": 2},
    {"id": 3322, "name": "check_irs_teos_exempt_orgs", "category": "Nonprofit & Charity", "kind": "dork", "domain": "apps.irs.gov", "extra": "eos", "target_types": ("company",), "priority": 2},
    {"id": 3323, "name": "check_candid_guidestar_nonprofit", "category": "Nonprofit & Charity", "kind": "dork", "domain": "guidestar.org", "extra": "profile", "target_types": ("company", "keyword"), "priority": 2},
    {"id": 3324, "name": "check_charity_navigator_rating", "category": "Nonprofit & Charity", "kind": "dork", "domain": "charitynavigator.org", "extra": "ein", "target_types": ("company", "keyword"), "priority": 2},
    {"id": 3325, "name": "check_bbb_wise_giving_alliance", "category": "Nonprofit & Charity", "kind": "dork", "domain": "give.org", "extra": "charity", "target_types": ("company",), "priority": 3},
    {"id": 3326, "name": "check_uk_charity_commission_ew", "category": "Nonprofit & Charity", "kind": "dork", "domain": "register-of-charities.charitycommission.gov.uk", "extra": "charity-details", "target_types": ("company", "person"), "priority": 2},
    {"id": 3327, "name": "check_uk_oscr_scottish_charities", "category": "Nonprofit & Charity", "kind": "dork", "domain": "oscr.org.uk", "extra": "charity", "target_types": ("company",), "priority": 3},
    {"id": 3328, "name": "check_uk_charity_commission_ni", "category": "Nonprofit & Charity", "kind": "dork", "domain": "charitycommissionni.org.uk", "extra": "charity", "target_types": ("company",), "priority": 4},
    {"id": 3329, "name": "check_ireland_charities_regulator", "category": "Nonprofit & Charity", "kind": "dork", "domain": "charitiesregulator.ie", "extra": "register", "target_types": ("company",), "priority": 3},
    {"id": 3330, "name": "check_canada_cra_charities_listing", "category": "Nonprofit & Charity", "kind": "dork", "domain": "apps.cra-arc.gc.ca", "extra": "charities", "target_types": ("company",), "priority": 3},
    {"id": 3331, "name": "check_australia_acnc_charity_register", "category": "Nonprofit & Charity", "kind": "dork", "domain": "acnc.gov.au", "extra": "charity", "target_types": ("company",), "priority": 2},
    {"id": 3332, "name": "check_nz_charities_services_register", "category": "Nonprofit & Charity", "kind": "dork", "domain": "register.charities.govt.nz", "extra": "CharitiesRegister", "target_types": ("company",), "priority": 3},
    {"id": 3333, "name": "check_singapore_charity_portal", "category": "Nonprofit & Charity", "kind": "dork", "domain": "charities.gov.sg", "extra": "charity", "target_types": ("company",), "priority": 4},
    {"id": 3334, "name": "check_hong_kong_s88_charities", "category": "Nonprofit & Charity", "kind": "dork", "domain": "ird.gov.hk", "extra": "charitable", "target_types": ("company",), "priority": 4},
    {"id": 3335, "name": "check_india_ngo_darpan_niti_aayog", "category": "Nonprofit & Charity", "kind": "dork", "domain": "ngodarpan.gov.in", "extra": "NGO", "target_types": ("company", "person"), "priority": 3},
    {"id": 3336, "name": "check_france_journal_officiel_associations", "category": "Nonprofit & Charity", "kind": "dork", "domain": "journal-officiel.gouv.fr", "extra": "association", "target_types": ("company",), "priority": 3},
    {"id": 3337, "name": "check_germany_dzi_spendensiegel", "category": "Nonprofit & Charity", "kind": "dork", "domain": "dzi.de", "extra": "organisation", "target_types": ("company",), "priority": 4},
    {"id": 3338, "name": "check_netherlands_anbi_register", "category": "Nonprofit & Charity", "kind": "dork", "domain": "belastingdienst.nl", "extra": "ANBI", "target_types": ("company",), "priority": 4},
    {"id": 3339, "name": "check_switzerland_zewo_charities", "category": "Nonprofit & Charity", "kind": "dork", "domain": "zewo.ch", "extra": "hilfswerk", "target_types": ("company",), "priority": 4},
    {"id": 3340, "name": "check_sweden_svensk_insamlingskontroll", "category": "Nonprofit & Charity", "kind": "dork", "domain": "insamlingskontroll.se", "extra": "90-konto", "target_types": ("company",), "priority": 4},
    {"id": 3341, "name": "check_norway_innsamlingskontrollen", "category": "Nonprofit & Charity", "kind": "dork", "domain": "innsamlingskontrollen.no", "extra": "organisasjon", "target_types": ("company",), "priority": 4},
    {"id": 3342, "name": "check_denmark_indsamlingsnaevnet", "category": "Nonprofit & Charity", "kind": "dork", "domain": "civilstyrelsen.dk", "extra": "indsamling", "target_types": ("company",), "priority": 4},
    {"id": 3343, "name": "check_japan_npo_portal_cabinet", "category": "Nonprofit & Charity", "kind": "dork", "domain": "npo-homepage.go.jp", "extra": "npoportal", "target_types": ("company",), "priority": 4},
    {"id": 3344, "name": "check_south_africa_npo_register", "category": "Nonprofit & Charity", "kind": "dork", "domain": "npo.gov.za", "extra": "NPO", "target_types": ("company",), "priority": 4},
    {"id": 3345, "name": "check_eu_ngo_transparency_portal", "category": "Nonprofit & Charity", "kind": "dork", "domain": "ec.europa.eu", "extra": "transparency-register", "target_types": ("company", "keyword"), "priority": 3},
    {"id": 3346, "name": "check_un_ecosoc_ngo_branch", "category": "Nonprofit & Charity", "kind": "dork", "domain": "esango.un.org", "extra": "NGO", "target_types": ("company", "keyword"), "priority": 3},
    {"id": 3347, "name": "check_iati_aid_transparency_registry", "category": "Nonprofit & Charity", "kind": "dork", "domain": "iatiregistry.org", "extra": "publisher", "target_types": ("company", "keyword"), "priority": 3},
    {"id": 3348, "name": "check_reliefweb_humanitarian_orgs", "category": "Nonprofit & Charity", "kind": "json", "url": "https://api.reliefweb.int/v1/sources?appname=keryxosint&query[value]={q}&limit=5", "results_path": ("data",), "target_types": ("company", "keyword"), "priority": 2},
    {"id": 3349, "name": "check_devex_development_orgs", "category": "Nonprofit & Charity", "kind": "dork", "domain": "devex.com", "extra": "organizations", "target_types": ("company", "keyword"), "priority": 3},
    {"id": 3350, "name": "check_causeiq_nonprofit_database", "category": "Nonprofit & Charity", "kind": "dork", "domain": "causeiq.com", "extra": "organizations", "target_types": ("company",), "priority": 3},
    {"id": 3351, "name": "check_givewell_charity_evaluations", "category": "Nonprofit & Charity", "kind": "dork", "domain": "givewell.org", "extra": "charities", "target_types": ("company", "keyword"), "priority": 4},
    {"id": 3352, "name": "check_philanthropy_news_digest_grants", "category": "Nonprofit & Charity", "kind": "dork", "domain": "philanthropynewsdigest.org", "extra": "grants", "target_types": ("company", "keyword"), "priority": 4},
    {"id": 3353, "name": "check_uk_360giving_grantnav", "category": "Nonprofit & Charity", "kind": "dork", "domain": "grantnav.threesixtygiving.org", "extra": "recipient", "target_types": ("company", "keyword"), "priority": 3},
    {"id": 3354, "name": "check_us_foundation_center_990finder", "category": "Nonprofit & Charity", "kind": "dork", "domain": "candid.org", "extra": "990", "target_types": ("company",), "priority": 3},
    {"id": 3355, "name": "check_greatnonprofits_reviews", "category": "Nonprofit & Charity", "kind": "dork", "domain": "greatnonprofits.org", "extra": "org", "target_types": ("company",), "priority": 4},
    {"id": 3356, "name": "check_charitywatch_ratings", "category": "Nonprofit & Charity", "kind": "dork", "domain": "charitywatch.org", "extra": "charities", "target_types": ("company",), "priority": 4},
    {"id": 3357, "name": "check_ministrywatch_nonprofit", "category": "Nonprofit & Charity", "kind": "dork", "domain": "ministrywatch.com", "extra": "ministry", "target_types": ("company",), "priority": 4},
    {"id": 3358, "name": "check_nonprofit_quarterly_archive", "category": "Nonprofit & Charity", "kind": "dork", "domain": "nonprofitquarterly.org", "extra": "", "target_types": ("company", "keyword"), "priority": 4},
    {"id": 3359, "name": "check_icnl_civic_freedom_orgs", "category": "Nonprofit & Charity", "kind": "dork", "domain": "icnl.org", "extra": "NGO", "target_types": ("company", "keyword"), "priority": 4},
    {"id": 3360, "name": "check_opencorporates_nonprofit_entities", "category": "Nonprofit & Charity", "kind": "dork", "domain": "opencorporates.com", "extra": "nonprofit OR foundation", "target_types": ("company",), "priority": 3},

    # === Government Contracts, Procurement, Grants & Tenders (3361-3400: 40 modules) ===
    {"id": 3361, "name": "check_usaspending_recipient_autocomplete", "category": "Public Procurement", "kind": "json", "url": "https://api.usaspending.gov/api/v2/autocomplete/recipient/?search_text={q}", "results_path": ("results",), "target_types": ("company", "keyword"), "priority": 2},
    {"id": 3362, "name": "check_usaspending_award_search_api", "category": "Public Procurement", "kind": "json", "method": "POST", "url": "https://api.usaspending.gov/api/v2/search/spending_by_award/", "json_body": {"fields": ["Award ID", "Recipient Name", "Award Amount", "Awarding Agency"], "filters": {"recipient_search_text": ["{q}"], "award_type_codes": ["A", "B", "C", "D"]}, "limit": 5, "page": 1}, "results_path": ("results",), "target_types": ("company", "keyword"), "priority": 2},
    {"id": 3363, "name": "check_sam_gov_exclusions_entities", "category": "Public Procurement", "kind": "dork", "domain": "sam.gov", "extra": "entity OR exclusion", "target_types": ("company", "person", "surname"), "priority": 2},
    {"id": 3364, "name": "check_us_fpds_contract_archives", "category": "Public Procurement", "kind": "dork", "domain": "fpds.gov", "extra": "vendor", "target_types": ("company",), "priority": 3},
    {"id": 3365, "name": "check_us_grants_gov_opportunities", "category": "Public Procurement", "kind": "dork", "domain": "grants.gov", "extra": "grant", "target_types": ("company", "keyword"), "priority": 3},
    {"id": 3366, "name": "check_nih_reporter_federal_grants", "category": "Public Procurement", "kind": "json", "method": "POST", "url": "https://api.reporter.nih.gov/v2/projects/search", "json_body": {"criteria": {"org_names": ["{q}"]}, "limit": 5}, "results_path": ("results",), "target_types": ("company", "keyword"), "priority": 2},
    {"id": 3367, "name": "check_nsf_awards_public_api", "category": "Public Procurement", "kind": "json", "url": "https://api.nsf.gov/services/v1/awards.json?awardeeName={q}&rpp=5", "results_path": ("response", "award"), "target_types": ("company", "keyword"), "priority": 2},
    {"id": 3368, "name": "check_sbir_sttr_federal_awards", "category": "Public Procurement", "kind": "json", "url": "https://api.www.sbir.gov/public/api/awards?firm={q}&rows=5", "results_path": (), "target_types": ("company",), "priority": 2},
    {"id": 3369, "name": "check_uk_contracts_finder_ocds", "category": "Public Procurement", "kind": "json", "url": "https://www.contractsfinder.service.gov.uk/Published/Notices/OCDS/Search?keyword={q}&limit=5", "results_path": ("releases",), "target_types": ("company", "keyword"), "priority": 2},
    {"id": 3370, "name": "check_uk_find_a_tender_service", "category": "Public Procurement", "kind": "dork", "domain": "find-tender.service.gov.uk", "extra": "Notice", "target_types": ("company", "keyword"), "priority": 3},
    {"id": 3371, "name": "check_eu_ted_tenders_daily", "category": "Public Procurement", "kind": "dork", "domain": "ted.europa.eu", "extra": "notice", "target_types": ("company", "keyword"), "priority": 2},
    {"id": 3372, "name": "check_open_contracting_ocds_data", "category": "Public Procurement", "kind": "dork", "domain": "data.open-contracting.org", "extra": "ocds", "target_types": ("company", "keyword"), "priority": 3},
    {"id": 3373, "name": "check_germany_vergabeportal_tenders", "category": "Public Procurement", "kind": "dork", "domain": "evergabe-online.de", "extra": "ausschreibung", "target_types": ("company", "keyword"), "priority": 4},
    {"id": 3374, "name": "check_france_boamp_public_tenders", "category": "Public Procurement", "kind": "dork", "domain": "boamp.fr", "extra": "marche", "target_types": ("company", "keyword"), "priority": 3},
    {"id": 3375, "name": "check_france_decp_procurement_data", "category": "Public Procurement", "kind": "dork", "domain": "data.economie.gouv.fr", "extra": "decp", "target_types": ("company",), "priority": 4},
    {"id": 3376, "name": "check_italy_anac_anticorruzione_data", "category": "Public Procurement", "kind": "dork", "domain": "dati.anticorruzione.it", "extra": "cig", "target_types": ("company",), "priority": 4},
    {"id": 3377, "name": "check_spain_contratacion_estado", "category": "Public Procurement", "kind": "dork", "domain": "contrataciondelestado.es", "extra": "licitacion", "target_types": ("company",), "priority": 4},
    {"id": 3378, "name": "check_netherlands_tenderned_portal", "category": "Public Procurement", "kind": "dork", "domain": "tenderned.nl", "extra": "aankondiging", "target_types": ("company",), "priority": 4},
    {"id": 3379, "name": "check_canada_canadabuys_tenders", "category": "Public Procurement", "kind": "dork", "domain": "canadabuys.canada.ca", "extra": "contract", "target_types": ("company", "keyword"), "priority": 3},
    {"id": 3380, "name": "check_australia_austender_contracts", "category": "Public Procurement", "kind": "dork", "domain": "tenders.gov.au", "extra": "Cn", "target_types": ("company", "keyword"), "priority": 3},
    {"id": 3381, "name": "check_nz_gets_procurement_notices", "category": "Public Procurement", "kind": "dork", "domain": "gets.govt.nz", "extra": "tender", "target_types": ("company",), "priority": 4},
    {"id": 3382, "name": "check_singapore_gebiz_procurement", "category": "Public Procurement", "kind": "dork", "domain": "gebiz.gov.sg", "extra": "tender", "target_types": ("company",), "priority": 4},
    {"id": 3383, "name": "check_india_gem_government_marketplace", "category": "Public Procurement", "kind": "dork", "domain": "gem.gov.in", "extra": "seller OR bid", "target_types": ("company", "keyword"), "priority": 3},
    {"id": 3384, "name": "check_india_cppp_eprocurement", "category": "Public Procurement", "kind": "dork", "domain": "eprocure.gov.in", "extra": "tender", "target_types": ("company", "keyword"), "priority": 3},
    {"id": 3385, "name": "check_world_bank_contracts_api", "category": "Public Procurement", "kind": "json", "url": "https://search.worldbank.org/api/v2/projects?format=json&qterm={q}&rows=5", "results_path": ("projects",), "target_types": ("company", "keyword"), "priority": 2},
    {"id": 3386, "name": "check_adb_asian_dev_bank_contracts", "category": "Public Procurement", "kind": "dork", "domain": "adb.org", "extra": "contract OR tender", "target_types": ("company", "keyword"), "priority": 3},
    {"id": 3387, "name": "check_idb_inter_american_projects", "category": "Public Procurement", "kind": "dork", "domain": "iadb.org", "extra": "procurement", "target_types": ("company", "keyword"), "priority": 4},
    {"id": 3388, "name": "check_afdb_african_dev_procurement", "category": "Public Procurement", "kind": "dork", "domain": "afdb.org", "extra": "procurement", "target_types": ("company", "keyword"), "priority": 4},
    {"id": 3389, "name": "check_ebrd_procurement_notices", "category": "Public Procurement", "kind": "dork", "domain": "ebrd.com", "extra": "procurement", "target_types": ("company", "keyword"), "priority": 4},
    {"id": 3390, "name": "check_ungm_un_global_marketplace", "category": "Public Procurement", "kind": "dork", "domain": "ungm.org", "extra": "Notice", "target_types": ("company", "keyword"), "priority": 3},
    {"id": 3391, "name": "check_nato_nspa_procurement", "category": "Public Procurement", "kind": "dork", "domain": "nspa.nato.int", "extra": "procurement", "target_types": ("company", "keyword"), "priority": 4},
    {"id": 3392, "name": "check_uk_crown_commercial_service", "category": "Public Procurement", "kind": "dork", "domain": "crowncommercial.gov.uk", "extra": "supplier", "target_types": ("company",), "priority": 3},
    {"id": 3393, "name": "check_us_gsa_elibrary_contractors", "category": "Public Procurement", "kind": "dork", "domain": "gsaelibrary.gsa.gov", "extra": "contractor", "target_types": ("company",), "priority": 3},
    {"id": 3394, "name": "check_us_dod_daily_contract_awards", "category": "Public Procurement", "kind": "dork", "domain": "defense.gov", "extra": "Contracts", "target_types": ("company", "keyword"), "priority": 2},
    {"id": 3395, "name": "check_highergov_federal_contracts", "category": "Public Procurement", "kind": "dork", "domain": "highergov.com", "extra": "contract", "target_types": ("company",), "priority": 3},
    {"id": 3396, "name": "check_govtribe_vendor_intelligence", "category": "Public Procurement", "kind": "dork", "domain": "govtribe.com", "extra": "vendor", "target_types": ("company",), "priority": 3},
    {"id": 3397, "name": "check_us_epa_assistance_grants", "category": "Public Procurement", "kind": "dork", "domain": "epa.gov", "extra": "grant", "target_types": ("company", "keyword"), "priority": 4},
    {"id": 3398, "name": "check_eu_cohesion_beneficiaries", "category": "Public Procurement", "kind": "dork", "domain": "kohesio.ec.europa.eu", "extra": "beneficiary", "target_types": ("company", "keyword"), "priority": 3},
    {"id": 3399, "name": "check_uk_cabinet_office_spend_data", "category": "Public Procurement", "kind": "dork", "domain": "gov.uk", "extra": "contract-award", "target_types": ("company",), "priority": 3},
    {"id": 3400, "name": "check_opensanctions_debarments_feed", "category": "Public Procurement", "kind": "dork", "domain": "opensanctions.org", "extra": "debarment", "target_types": ("company", "person"), "priority": 3},

    # === Financial Regulators, Enforcement, Sanctions & Legal/Court Records (3401-3440: 40 modules) ===
    {"id": 3401, "name": "check_us_sec_enforcement_actions", "category": "Financial Regulators", "kind": "dork", "domain": "sec.gov", "extra": "litigation OR enforcement", "target_types": ("company", "person", "surname"), "priority": 2},
    {"id": 3402, "name": "check_us_cftc_enforcement_orders", "category": "Financial Regulators", "kind": "dork", "domain": "cftc.gov", "extra": "enforcement", "target_types": ("company", "person", "surname"), "priority": 2},
    {"id": 3403, "name": "check_us_finra_brokercheck_records", "category": "Financial Regulators", "kind": "dork", "domain": "brokercheck.finra.org", "extra": "firm OR individual", "target_types": ("company", "person", "surname"), "priority": 2},
    {"id": 3404, "name": "check_us_occ_enforcement_actions", "category": "Financial Regulators", "kind": "dork", "domain": "occ.gov", "extra": "enforcement", "target_types": ("company", "person"), "priority": 3},
    {"id": 3405, "name": "check_us_fdic_enforcement_decisions", "category": "Financial Regulators", "kind": "dork", "domain": "fdic.gov", "extra": "enforcement", "target_types": ("company", "person"), "priority": 3},
    {"id": 3406, "name": "check_us_fed_reserve_enforcement", "category": "Financial Regulators", "kind": "dork", "domain": "federalreserve.gov", "extra": "enforcement", "target_types": ("company", "person"), "priority": 3},
    {"id": 3407, "name": "check_us_fincen_enforcement_actions", "category": "Financial Regulators", "kind": "dork", "domain": "fincen.gov", "extra": "enforcement OR penalty", "target_types": ("company", "person"), "priority": 2},
    {"id": 3408, "name": "check_us_ofac_sdn_sanctions_search", "category": "Sanctions & Compliance", "kind": "dork", "domain": "sanctionssearch.ofac.treas.gov", "extra": "SDN", "target_types": ("company", "person", "surname", "lei"), "priority": 2},
    {"id": 3409, "name": "check_us_bis_entity_denied_list", "category": "Sanctions & Compliance", "kind": "dork", "domain": "bis.doc.gov", "extra": "Entity List", "target_types": ("company", "person"), "priority": 2},
    {"id": 3410, "name": "check_uk_fca_financial_register", "category": "Financial Regulators", "kind": "dork", "domain": "register.fca.org.uk", "extra": "firm", "target_types": ("company", "person"), "priority": 2},
    {"id": 3411, "name": "check_uk_fca_warning_list", "category": "Financial Regulators", "kind": "dork", "domain": "fca.org.uk", "extra": "warnings", "target_types": ("company", "domain"), "priority": 2},
    {"id": 3412, "name": "check_uk_sfo_serious_fraud_cases", "category": "Financial Regulators", "kind": "dork", "domain": "sfo.gov.uk", "extra": "case", "target_types": ("company", "person"), "priority": 3},
    {"id": 3413, "name": "check_eu_esma_registers_sanctions", "category": "Financial Regulators", "kind": "dork", "domain": "esma.europa.eu", "extra": "sanctions OR register", "target_types": ("company",), "priority": 3},
    {"id": 3414, "name": "check_germany_bafin_company_db", "category": "Financial Regulators", "kind": "dork", "domain": "bafin.de", "extra": "Warnung OR Unternehmen", "target_types": ("company", "domain"), "priority": 3},
    {"id": 3415, "name": "check_france_amf_blacklist_decisions", "category": "Financial Regulators", "kind": "dork", "domain": "amf-france.org", "extra": "sanction OR mise en garde", "target_types": ("company", "domain"), "priority": 3},
    {"id": 3416, "name": "check_switzerland_finma_enforcement", "category": "Financial Regulators", "kind": "dork", "domain": "finma.ch", "extra": "enforcement OR warning", "target_types": ("company", "domain"), "priority": 3},
    {"id": 3417, "name": "check_netherlands_afm_registers", "category": "Financial Regulators", "kind": "dork", "domain": "afm.nl", "extra": "register", "target_types": ("company",), "priority": 4},
    {"id": 3418, "name": "check_australia_asic_banned_list", "category": "Financial Regulators", "kind": "dork", "domain": "asic.gov.au", "extra": "banned OR disqualified", "target_types": ("company", "person"), "priority": 3},
    {"id": 3419, "name": "check_canada_csa_cease_trade_orders", "category": "Financial Regulators", "kind": "dork", "domain": "securities-administrators.ca", "extra": "cease trade", "target_types": ("company", "person"), "priority": 3},
    {"id": 3420, "name": "check_singapore_mas_investor_alert", "category": "Financial Regulators", "kind": "dork", "domain": "mas.gov.sg", "extra": "Investor Alert List", "target_types": ("company", "domain"), "priority": 3},
    {"id": 3421, "name": "check_hong_kong_sfc_alert_list", "category": "Financial Regulators", "kind": "dork", "domain": "sfc.hk", "extra": "alert list", "target_types": ("company", "domain"), "priority": 3},
    {"id": 3422, "name": "check_japan_fsa_warnings_list", "category": "Financial Regulators", "kind": "dork", "domain": "fsa.go.jp", "extra": "warning", "target_types": ("company",), "priority": 4},
    {"id": 3423, "name": "check_india_sebi_enforcement_orders", "category": "Financial Regulators", "kind": "dork", "domain": "sebi.gov.in", "extra": "order", "target_types": ("company", "person", "surname"), "priority": 2},
    {"id": 3424, "name": "check_india_rbi_nbfc_defaulters", "category": "Financial Regulators", "kind": "dork", "domain": "rbi.org.in", "extra": "NBFC OR penalty", "target_types": ("company",), "priority": 3},
    {"id": 3425, "name": "check_india_ibbi_insolvency_cirp", "category": "Financial Regulators", "kind": "dork", "domain": "ibbi.gov.in", "extra": "CIRP OR insolvency", "target_types": ("company",), "priority": 3},
    {"id": 3426, "name": "check_un_sc_consolidated_sanctions", "category": "Sanctions & Compliance", "kind": "dork", "domain": "scsanctions.un.org", "extra": "sanctions", "target_types": ("company", "person", "surname"), "priority": 2},
    {"id": 3427, "name": "check_eu_consolidated_sanctions_map", "category": "Sanctions & Compliance", "kind": "dork", "domain": "sanctionsmap.eu", "extra": "sanctions", "target_types": ("company", "person"), "priority": 2},
    {"id": 3428, "name": "check_uk_ofsi_consolidated_sanctions", "category": "Sanctions & Compliance", "kind": "dork", "domain": "gov.uk", "extra": "OFSI consolidated list", "target_types": ("company", "person", "surname"), "priority": 2},
    {"id": 3429, "name": "check_interpol_public_notices", "category": "Sanctions & Compliance", "kind": "dork", "domain": "interpol.int", "extra": "notices", "target_types": ("person", "surname"), "priority": 2},
    {"id": 3430, "name": "check_world_bank_debarred_firms", "category": "Sanctions & Compliance", "kind": "dork", "domain": "worldbank.org", "extra": "debarred", "target_types": ("company", "person"), "priority": 2},
    {"id": 3431, "name": "check_adb_sanctions_ineligible_list", "category": "Sanctions & Compliance", "kind": "dork", "domain": "adb.org", "extra": "sanctions", "target_types": ("company", "person"), "priority": 3},
    {"id": 3432, "name": "check_ebrd_ineligible_entities", "category": "Sanctions & Compliance", "kind": "dork", "domain": "ebrd.com", "extra": "ineligible", "target_types": ("company",), "priority": 4},
    {"id": 3433, "name": "check_us_courtlistener_federal_cases", "category": "Court & Legal Records", "kind": "json", "url": "https://www.courtlistener.com/api/rest/v3/search/?q={q}&type=o", "results_path": ("results",), "target_types": ("company", "person", "surname"), "priority": 2},
    {"id": 3434, "name": "check_us_justia_federal_dockets", "category": "Court & Legal Records", "kind": "dork", "domain": "dockets.justia.com", "extra": "v.", "target_types": ("company", "person", "surname"), "priority": 2},
    {"id": 3435, "name": "check_uk_national_archives_caselaw", "category": "Court & Legal Records", "kind": "dork", "domain": "caselaw.nationalarchives.gov.uk", "extra": "v", "target_types": ("company", "person", "surname"), "priority": 3},
    {"id": 3436, "name": "check_uk_bailii_legal_decisions", "category": "Court & Legal Records", "kind": "dork", "domain": "bailii.org", "extra": "v", "target_types": ("company", "person", "surname"), "priority": 3},
    {"id": 3437, "name": "check_eu_curia_court_of_justice", "category": "Court & Legal Records", "kind": "dork", "domain": "curia.europa.eu", "extra": "case", "target_types": ("company", "keyword"), "priority": 3},
    {"id": 3438, "name": "check_india_indiankanoon_corp_cases", "category": "Court & Legal Records", "kind": "dork", "domain": "indiankanoon.org", "extra": "vs", "target_types": ("company", "person", "surname"), "priority": 2},
    {"id": 3439, "name": "check_canada_canlii_corporate_cases", "category": "Court & Legal Records", "kind": "dork", "domain": "canlii.org", "extra": "v.", "target_types": ("company", "person", "surname"), "priority": 3},
    {"id": 3440, "name": "check_australia_austlii_corp_cases", "category": "Court & Legal Records", "kind": "dork", "domain": "austlii.edu.au", "extra": "v", "target_types": ("company", "person", "surname"), "priority": 3},

    # === Stock Exchanges, Securities, Credit & Corporate Filings (3441-3480: 40 modules) ===
    {"id": 3441, "name": "check_sec_edgar_10k_annual_filings", "category": "Capital Markets", "kind": "json", "url": "https://efts.sec.gov/LATEST/search-index?q={q}&forms=10-K", "headers": _SEC_HEADERS, "results_path": ("hits", "hits"), "target_types": ("company",), "priority": 2},
    {"id": 3442, "name": "check_sec_edgar_10q_quarterly_filings", "category": "Capital Markets", "kind": "json", "url": "https://efts.sec.gov/LATEST/search-index?q={q}&forms=10-Q", "headers": _SEC_HEADERS, "results_path": ("hits", "hits"), "target_types": ("company",), "priority": 3},
    {"id": 3443, "name": "check_sec_edgar_8k_material_events", "category": "Capital Markets", "kind": "json", "url": "https://efts.sec.gov/LATEST/search-index?q={q}&forms=8-K", "headers": _SEC_HEADERS, "results_path": ("hits", "hits"), "target_types": ("company",), "priority": 2},
    {"id": 3444, "name": "check_sec_edgar_s1_ipo_filings", "category": "Capital Markets", "kind": "json", "url": "https://efts.sec.gov/LATEST/search-index?q={q}&forms=S-1", "headers": _SEC_HEADERS, "results_path": ("hits", "hits"), "target_types": ("company",), "priority": 3},
    {"id": 3445, "name": "check_sec_edgar_20f_foreign_issuers", "category": "Capital Markets", "kind": "json", "url": "https://efts.sec.gov/LATEST/search-index?q={q}&forms=20-F", "headers": _SEC_HEADERS, "results_path": ("hits", "hits"), "target_types": ("company",), "priority": 3},
    {"id": 3446, "name": "check_otc_markets_issuer_profile", "category": "Capital Markets", "kind": "dork", "domain": "otcmarkets.com", "extra": "stock", "target_types": ("company",), "priority": 3},
    {"id": 3447, "name": "check_nasdaq_listed_company_lookup", "category": "Capital Markets", "kind": "dork", "domain": "nasdaq.com", "extra": "market-activity", "target_types": ("company",), "priority": 2},
    {"id": 3448, "name": "check_nyse_listed_company_lookup", "category": "Capital Markets", "kind": "dork", "domain": "nyse.com", "extra": "quote", "target_types": ("company",), "priority": 2},
    {"id": 3449, "name": "check_lse_london_stock_exchange", "category": "Capital Markets", "kind": "dork", "domain": "londonstockexchange.com", "extra": "stock", "target_types": ("company",), "priority": 2},
    {"id": 3450, "name": "check_euronext_listed_issuers", "category": "Capital Markets", "kind": "dork", "domain": "live.euronext.com", "extra": "equities", "target_types": ("company",), "priority": 3},
    {"id": 3451, "name": "check_deutsche_boerse_frankfurt", "category": "Capital Markets", "kind": "dork", "domain": "boerse-frankfurt.de", "extra": "equity", "target_types": ("company",), "priority": 3},
    {"id": 3452, "name": "check_six_swiss_exchange_issuers", "category": "Capital Markets", "kind": "dork", "domain": "six-group.com", "extra": "share", "target_types": ("company",), "priority": 3},
    {"id": 3453, "name": "check_bme_spanish_exchanges", "category": "Capital Markets", "kind": "dork", "domain": "bolsasymercados.es", "extra": "Acciones", "target_types": ("company",), "priority": 4},
    {"id": 3454, "name": "check_borsa_italiana_issuers", "category": "Capital Markets", "kind": "dork", "domain": "borsaitaliana.it", "extra": "azioni", "target_types": ("company",), "priority": 4},
    {"id": 3455, "name": "check_nasdaq_nordic_issuers", "category": "Capital Markets", "kind": "dork", "domain": "nasdaqomxnordic.com", "extra": "shares", "target_types": ("company",), "priority": 4},
    {"id": 3456, "name": "check_gpw_warsaw_stock_exchange", "category": "Capital Markets", "kind": "dork", "domain": "gpw.pl", "extra": "company", "target_types": ("company",), "priority": 4},
    {"id": 3457, "name": "check_tsx_toronto_stock_exchange", "category": "Capital Markets", "kind": "dork", "domain": "money.tmx.com", "extra": "quote", "target_types": ("company",), "priority": 3},
    {"id": 3458, "name": "check_asx_australian_exchange", "category": "Capital Markets", "kind": "dork", "domain": "asx.com.au", "extra": "company", "target_types": ("company",), "priority": 3},
    {"id": 3459, "name": "check_nzx_new_zealand_exchange", "category": "Capital Markets", "kind": "dork", "domain": "nzx.com", "extra": "instruments", "target_types": ("company",), "priority": 4},
    {"id": 3460, "name": "check_sgx_singapore_exchange", "category": "Capital Markets", "kind": "dork", "domain": "sgx.com", "extra": "securities", "target_types": ("company",), "priority": 3},
    {"id": 3461, "name": "check_hkex_hong_kong_exchange", "category": "Capital Markets", "kind": "dork", "domain": "hkex.com.hk", "extra": "quote", "target_types": ("company",), "priority": 3},
    {"id": 3462, "name": "check_jpx_tokyo_stock_exchange", "category": "Capital Markets", "kind": "dork", "domain": "jpx.co.jp", "extra": "listing", "target_types": ("company",), "priority": 3},
    {"id": 3463, "name": "check_krx_korea_stock_exchange", "category": "Capital Markets", "kind": "dork", "domain": "kind.krx.co.kr", "extra": "corp", "target_types": ("company",), "priority": 4},
    {"id": 3464, "name": "check_twse_taiwan_stock_exchange", "category": "Capital Markets", "kind": "dork", "domain": "twse.com.tw", "extra": "stock", "target_types": ("company",), "priority": 4},
    {"id": 3465, "name": "check_nse_india_listed_companies", "category": "Capital Markets", "kind": "dork", "domain": "nseindia.com", "extra": "quote-equity", "target_types": ("company",), "priority": 3},
    {"id": 3466, "name": "check_bse_india_listed_companies", "category": "Capital Markets", "kind": "dork", "domain": "bseindia.com", "extra": "stock-share-price", "target_types": ("company",), "priority": 3},
    {"id": 3467, "name": "check_b3_brazil_stock_exchange", "category": "Capital Markets", "kind": "dork", "domain": "b3.com.br", "extra": "listed", "target_types": ("company",), "priority": 4},
    {"id": 3468, "name": "check_bmv_mexico_stock_exchange", "category": "Capital Markets", "kind": "dork", "domain": "bmv.com.mx", "extra": "emisoras", "target_types": ("company",), "priority": 4},
    {"id": 3469, "name": "check_jse_johannesburg_exchange", "category": "Capital Markets", "kind": "dork", "domain": "jse.co.za", "extra": "issuer", "target_types": ("company",), "priority": 4},
    {"id": 3470, "name": "check_tadawul_saudi_exchange", "category": "Capital Markets", "kind": "dork", "domain": "saudiexchange.sa", "extra": "Company", "target_types": ("company",), "priority": 4},
    {"id": 3471, "name": "check_openfigi_instrument_lookup", "category": "Capital Markets", "kind": "json", "method": "POST", "url": "https://api.openfigi.com/v3/search", "json_body": {"query": "{q}"}, "results_path": ("data",), "target_types": ("company", "keyword"), "priority": 2},
    {"id": 3472, "name": "check_gleif_isin_to_lei_mapping", "category": "Capital Markets", "kind": "gleif", "aspect": "isin", "target_types": ("company", "lei"), "priority": 2},
    {"id": 3473, "name": "check_marketwatch_company_profile", "category": "Capital Markets", "kind": "dork", "domain": "marketwatch.com", "extra": "investing/stock", "target_types": ("company",), "priority": 3},
    {"id": 3474, "name": "check_tradingview_symbol_lookup", "category": "Capital Markets", "kind": "dork", "domain": "tradingview.com", "extra": "symbols", "target_types": ("company",), "priority": 3},
    {"id": 3475, "name": "check_investing_com_equities", "category": "Capital Markets", "kind": "dork", "domain": "investing.com", "extra": "equities", "target_types": ("company",), "priority": 3},
    {"id": 3476, "name": "check_finviz_stock_screener", "category": "Capital Markets", "kind": "dork", "domain": "finviz.com", "extra": "quote", "target_types": ("company",), "priority": 3},
    {"id": 3477, "name": "check_sedar_plus_canadian_filings", "category": "Capital Markets", "kind": "dork", "domain": "sedarplus.ca", "extra": "issuer", "target_types": ("company",), "priority": 3},
    {"id": 3478, "name": "check_uk_companies_house_accounts", "category": "Capital Markets", "kind": "dork", "domain": "find-and-update.company-information.service.gov.uk", "extra": "filing-history", "target_types": ("company",), "priority": 2},
    {"id": 3479, "name": "check_japan_edinet_disclosure", "category": "Capital Markets", "kind": "dork", "domain": "disclosure2.edinet-fsa.go.jp", "extra": "EDINET", "target_types": ("company",), "priority": 4},
    {"id": 3480, "name": "check_annualreports_public_archive", "category": "Capital Markets", "kind": "dork", "domain": "annualreports.com", "extra": "Company", "target_types": ("company",), "priority": 3},

    # === Intellectual Property, Open Data & Regulatory Risk Intelligence (3481-3520: 40 modules) ===
    {"id": 3481, "name": "check_uspto_trademark_tsdr_search", "category": "Intellectual Property", "kind": "dork", "domain": "tmsearch.uspto.gov", "extra": "trademark", "target_types": ("company", "keyword"), "priority": 2},
    {"id": 3482, "name": "check_uspto_patent_public_search", "category": "Intellectual Property", "kind": "dork", "domain": "ppubs.uspto.gov", "extra": "patent", "target_types": ("company", "person", "keyword"), "priority": 2},
    {"id": 3483, "name": "check_epo_espacenet_patents", "category": "Intellectual Property", "kind": "dork", "domain": "worldwide.espacenet.com", "extra": "patent", "target_types": ("company", "person", "keyword"), "priority": 2},
    {"id": 3484, "name": "check_wipo_global_brand_database", "category": "Intellectual Property", "kind": "dork", "domain": "branddb.wipo.int", "extra": "brand", "target_types": ("company", "keyword"), "priority": 3},
    {"id": 3485, "name": "check_wipo_patentscope_search", "category": "Intellectual Property", "kind": "dork", "domain": "patentscope.wipo.int", "extra": "patent", "target_types": ("company", "person", "keyword"), "priority": 2},
    {"id": 3486, "name": "check_euipo_esearch_trademarks", "category": "Intellectual Property", "kind": "dork", "domain": "euipo.europa.eu", "extra": "eSearch", "target_types": ("company", "keyword"), "priority": 3},
    {"id": 3487, "name": "check_uk_ipo_trademark_patent", "category": "Intellectual Property", "kind": "dork", "domain": "trademarks.ipo.gov.uk", "extra": "ipo-tmcase", "target_types": ("company", "keyword"), "priority": 3},
    {"id": 3488, "name": "check_canada_cipo_ip_database", "category": "Intellectual Property", "kind": "dork", "domain": "ised-isde.canada.ca", "extra": "trademark OR patent", "target_types": ("company", "keyword"), "priority": 3},
    {"id": 3489, "name": "check_australia_ip_australia_search", "category": "Intellectual Property", "kind": "dork", "domain": "search.ipaustralia.gov.au", "extra": "trademark OR patent", "target_types": ("company", "keyword"), "priority": 3},
    {"id": 3490, "name": "check_japan_jplatpat_ip_registry", "category": "Intellectual Property", "kind": "dork", "domain": "j-platpat.inpit.go.jp", "extra": "", "target_types": ("company", "keyword"), "priority": 4},
    {"id": 3491, "name": "check_india_ip_india_trademarks", "category": "Intellectual Property", "kind": "dork", "domain": "ipindia.gov.in", "extra": "trademark OR patent", "target_types": ("company", "keyword"), "priority": 3},
    {"id": 3492, "name": "check_us_copyright_public_catalog", "category": "Intellectual Property", "kind": "dork", "domain": "cocatalog.loc.gov", "extra": "copyright", "target_types": ("company", "person", "keyword"), "priority": 3},
    {"id": 3493, "name": "check_icann_rdap_domain_registrant", "category": "Domain & Registry", "kind": "json", "url": "https://rdap.verisign.com/com/v1/domain/{q}", "results_path": (), "target_types": ("domain",), "priority": 2},
    {"id": 3494, "name": "check_iana_registrar_registry", "category": "Domain & Registry", "kind": "dork", "domain": "iana.org", "extra": "registrar", "target_types": ("company", "domain"), "priority": 4},
    {"id": 3495, "name": "check_us_federal_register_rules", "category": "Regulatory Filings", "kind": "json", "url": "https://www.federalregister.gov/api/v1/documents.json?conditions[term]={q}&per_page=5", "results_path": ("results",), "target_types": ("company", "keyword"), "priority": 2},
    {"id": 3496, "name": "check_uk_legislation_corporate_refs", "category": "Regulatory Filings", "kind": "dork", "domain": "legislation.gov.uk", "extra": "company OR act", "target_types": ("company", "keyword"), "priority": 3},
    {"id": 3497, "name": "check_eur_lex_eu_law_references", "category": "Regulatory Filings", "kind": "dork", "domain": "eur-lex.europa.eu", "extra": "decision OR regulation", "target_types": ("company", "keyword"), "priority": 3},
    {"id": 3498, "name": "check_us_datagov_ckan_datasets", "category": "Open Government Data", "kind": "json", "url": "https://catalog.data.gov/api/3/action/package_search?q={q}&rows=5", "results_path": ("result", "results"), "target_types": ("company", "keyword"), "priority": 2},
    {"id": 3499, "name": "check_uk_datagovuk_ckan_datasets", "category": "Open Government Data", "kind": "json", "url": "https://data.gov.uk/api/action/package_search?q={q}&rows=5", "results_path": ("result", "results"), "target_types": ("company", "keyword"), "priority": 3},
    {"id": 3500, "name": "check_canada_open_gov_ckan", "category": "Open Government Data", "kind": "json", "url": "https://open.canada.ca/data/api/3/action/package_search?q={q}&rows=5", "results_path": ("result", "results"), "target_types": ("company", "keyword"), "priority": 3},
    {"id": 3501, "name": "check_eu_data_europa_portal", "category": "Open Government Data", "kind": "json", "url": "https://data.europa.eu/api/hub/search/search?q={q}&limit=5", "results_path": ("result", "results"), "target_types": ("company", "keyword"), "priority": 3},
    {"id": 3502, "name": "check_australia_datagovau_ckan", "category": "Open Government Data", "kind": "json", "url": "https://data.gov.au/data/api/3/action/package_search?q={q}&rows=5", "results_path": ("result", "results"), "target_types": ("company", "keyword"), "priority": 3},
    {"id": 3503, "name": "check_us_osha_establishment_inspections", "category": "Regulatory Compliance", "kind": "dork", "domain": "osha.gov", "extra": "establishment OR inspection", "target_types": ("company",), "priority": 2},
    {"id": 3504, "name": "check_us_epa_echo_facility_enforcement", "category": "Regulatory Compliance", "kind": "dork", "domain": "echo.epa.gov", "extra": "detailed-facility-report", "target_types": ("company",), "priority": 2},
    {"id": 3505, "name": "check_us_fda_warning_letters", "category": "Regulatory Compliance", "kind": "dork", "domain": "fda.gov", "extra": "warning-letters OR recall", "target_types": ("company", "keyword"), "priority": 2},
    {"id": 3506, "name": "check_us_ftc_cases_proceedings", "category": "Regulatory Compliance", "kind": "dork", "domain": "ftc.gov", "extra": "cases-proceedings", "target_types": ("company", "person"), "priority": 2},
    {"id": 3507, "name": "check_us_cfpb_consumer_complaints", "category": "Regulatory Compliance", "kind": "json", "url": "https://www.consumerfinance.gov/data-research/consumer-complaints/search/api/v1/?search_term={q}&size=5", "results_path": ("hits", "hits"), "target_types": ("company",), "priority": 2},
    {"id": 3508, "name": "check_us_cpsc_product_recalls", "category": "Regulatory Compliance", "kind": "json", "url": "https://www.saferproducts.gov/RestWebServices/Recall?format=json&RecallTitle={q}", "results_path": (), "target_types": ("company", "keyword"), "priority": 3},
    {"id": 3509, "name": "check_us_nhtsa_safety_recalls", "category": "Regulatory Compliance", "kind": "dork", "domain": "nhtsa.gov", "extra": "recalls", "target_types": ("company", "keyword"), "priority": 3},
    {"id": 3510, "name": "check_us_faa_air_carrier_operators", "category": "Regulatory Compliance", "kind": "dork", "domain": "faa.gov", "extra": "operator OR certificate", "target_types": ("company",), "priority": 4},
    {"id": 3511, "name": "check_us_fcc_license_frn_registry", "category": "Regulatory Compliance", "kind": "dork", "domain": "wireless2.fcc.gov", "extra": "FRN OR license", "target_types": ("company",), "priority": 3},
    {"id": 3512, "name": "check_us_ferc_energy_filings", "category": "Regulatory Compliance", "kind": "dork", "domain": "elibrary.ferc.gov", "extra": "docket", "target_types": ("company", "keyword"), "priority": 4},
    {"id": 3513, "name": "check_us_nrc_nuclear_licensees", "category": "Regulatory Compliance", "kind": "dork", "domain": "nrc.gov", "extra": "licensee", "target_types": ("company",), "priority": 4},
    {"id": 3514, "name": "check_us_dot_fmcsa_safer_carrier", "category": "Regulatory Compliance", "kind": "dork", "domain": "safer.fmcsa.dot.gov", "extra": "USDOT", "target_types": ("company",), "priority": 3},
    {"id": 3515, "name": "check_us_fmc_maritime_oti_list", "category": "Regulatory Compliance", "kind": "dork", "domain": "fmc.gov", "extra": "OTI OR NVOCC", "target_types": ("company",), "priority": 4},
    {"id": 3516, "name": "check_bbb_better_business_bureau", "category": "Corporate Reputation", "kind": "dork", "domain": "bbb.org", "extra": "profile", "target_types": ("company", "domain"), "priority": 2},
    {"id": 3517, "name": "check_dnb_public_business_directory", "category": "Corporate Intelligence", "kind": "dork", "domain": "dnb.com", "extra": "business-directory", "target_types": ("company",), "priority": 2},
    {"id": 3518, "name": "check_crunchbase_org_footprint", "category": "Corporate Intelligence", "kind": "dork", "domain": "crunchbase.com", "extra": "organization", "target_types": ("company", "person"), "priority": 2},
    {"id": 3519, "name": "check_pitchbook_company_profile", "category": "Corporate Intelligence", "kind": "dork", "domain": "pitchbook.com", "extra": "profiles/company", "target_types": ("company",), "priority": 3},
    {"id": 3520, "name": "check_ransomware_live_corporate_victims", "category": "KYB Risk Intelligence", "kind": "json", "url": "https://api.ransomware.live/v2/searchvictims/{q}", "results_path": (), "target_types": ("company", "domain", "keyword"), "priority": 2},
)


def _make_check_function(spec: dict[str, Any]) -> Callable[[str], dict[str, Any]]:
    mod_id = spec["id"]
    name = spec["name"]
    category = spec["category"]
    kind = spec["kind"]

    if kind == "json":
        url_tpl = spec["url"]
        results_path = spec.get("results_path", ())
        headers = spec.get("headers")
        method = spec.get("method", "GET")
        json_body = spec.get("json_body")

        def _check(target_value: str) -> dict[str, Any]:
            return _probe_json_api(
                name,
                category,
                target_value,
                url_tpl,
                results_path=results_path,
                headers=headers,
                method=method,
                json_body=json_body,
            )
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
    elif kind == "gleif":
        aspect = spec["aspect"]

        def _check(target_value: str) -> dict[str, Any]:
            return _probe_gleif_aspect(name, category, target_value, aspect)
    elif kind == "composite":
        mode = spec["mode"]

        def _check(target_value: str) -> dict[str, Any]:
            return _probe_composite_kyb(name, category, target_value, mode)
    else:
        domain = spec["domain"]
        extra = spec.get("extra", "")

        def _check(target_value: str) -> dict[str, Any]:
            return _probe_dork(
                name,
                category,
                target_value,
                domain,
                extra_terms=extra,
            )

    _check.__name__ = name
    _check.__qualname__ = name
    _check.__doc__ = f"Module {mod_id} ({category}): query {name} for target_value."
    return _check


BATCH_3221_3520_MODULES: dict[str, Callable[[str], dict[str, Any]]] = {}
_SPEC_BY_NAME: dict[str, dict[str, Any]] = {}

for _spec in MODULE_SPECS:
    _fn = _make_check_function(_spec)
    _mod_name = _spec["name"]
    BATCH_3221_3520_MODULES[_mod_name] = _fn
    _SPEC_BY_NAME[_mod_name] = _spec
    globals()[_mod_name] = _fn

BATCH_FUNCTIONS: dict[str, Callable[[str], dict[str, Any]]] = BATCH_3221_3520_MODULES


def run_batch_3221_3520(
    target_type: str,
    target_value: str,
    limit: int = 12,
) -> list[dict[str, Any]]:
    """Run eligible checks within the original batch limit, excluding search and link probes."""
    norm_type = (target_type or "").strip().lower()
    val = _clean_query(target_value)
    if not val or norm_type not in _SUPPORTED_TARGET_TYPES:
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
            executor.submit(BATCH_3221_3520_MODULES[s["name"]], val): s["name"]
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
