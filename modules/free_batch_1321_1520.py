"""Modules 1321-1520: Worldwide Academic, Patents, Trademarks, Professional Licenses,
Libraries & Biographical Archives (200 zero-API-key, 100% free OSINT modules).

All 200 modules follow MODULE_CONTRACT.md:
  {"module": str, "category": str, "found": bool, "identifier": str,
   "url": str | None, "data": dict, "error": str | None}
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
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


SUPPORTED_TARGET_TYPES = frozenset({"surname", "person", "company", "keyword", "username"})


def _clean_query(target_value: str) -> str:
    """Normalize target string for API and search queries."""
    return re.sub(r"\s+", " ", (target_value or "").strip())


def _dig(payload: Any, path: str | tuple[str, ...]) -> Any:
    """Traverse a dotted JSON path or tuple of candidate paths safely."""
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


def _summarize_records(items: list[Any], limit: int = 5) -> list[Any]:
    """Return compact summaries of up to `limit` JSON records."""
    out: list[Any] = []
    for item in items[:limit]:
        if isinstance(item, dict):
            compact: dict[str, Any] = {}
            for key in (
                "id", "title", "display_name", "name", "full_name", "label",
                "doi", "url", "html_url", "orcid-identifier", "key", "year",
                "publication_year", "cited_by_count", "citationCount",
                "paperCount", "hIndex", "works_count", "npi", "number",
                "patent_number", "application_number", "callsign", "licStatus",
                "frn", "entityName", "knownName", "award_id",
            ):
                if key in item and item[key] not in (None, "", [], {}):
                    compact[key] = item[key]
            if not compact:
                for k in list(item.keys())[:6]:
                    v = item[k]
                    if isinstance(v, (str, int, float, bool)):
                        compact[k] = v
            out.append(compact or item)
        elif item not in (None, ""):
            out.append(item)
    return out


def _probe_json_api(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    """Probe a free public JSON API endpoint and return normalized MODULE_CONTRACT result."""
    module_name = spec["module"]
    category = spec["category"]
    q_raw = _clean_query(target_value)
    if not q_raw:
        return make_result(module_name, category, target_value, found=False, error="Empty target value")

    q_enc = quote(q_raw, safe="")
    q_plus = quote_plus(q_raw)
    url = spec["url"].format(q=q_enc, q_plus=q_plus, q_raw=q_raw)
    headers = dict(spec.get("headers") or {})
    timeout = spec.get("timeout", 8)
    method = spec.get("method", "GET").upper()

    if method == "POST":
        body_tpl = spec.get("json_body")
        json_body = _format_nested(body_tpl, q_raw=q_raw, q_enc=q_enc, q_plus=q_plus) if body_tpl else None
        resp, err, meta = safe_post(url, json_body=json_body, headers=headers, timeout=timeout)
    else:
        resp, err, meta = safe_get(url, headers=headers, timeout=timeout)

    if err or resp is None:
        return make_result(
            module_name,
            category,
            q_raw,
            found=False,
            url=url,
            data=meta,
            error=err or "No HTTP response",
        )

    status = resp.status_code
    if status in (401, 403, 404, 429) or status >= 500:
        return make_result(
            module_name,
            category,
            q_raw,
            found=False,
            url=url,
            data={"http_status": status},
            error=f"HTTP {status}" if status != 404 else None,
        )

    payload, jerr = safe_json(resp)
    if jerr or payload is None:
        return make_result(
            module_name,
            category,
            q_raw,
            found=False,
            url=url,
            data={"http_status": status},
            error=jerr or "Empty JSON payload",
        )

    if isinstance(payload, dict) and str(payload.get("status", "")).lower() in {"fail", "error", "invalid"}:
        return make_result(
            module_name,
            category,
            q_raw,
            found=False,
            url=url,
            data={"http_status": status},
            error=str(payload.get("message") or payload.get("error") or "API returned error status"),
        )

    extracted = _dig(payload, spec.get("extract_path", ""))
    records: list[Any] = []
    if isinstance(extracted, list):
        records = [x for x in extracted if x not in (None, "", {}, [])]
    elif isinstance(extracted, dict):
        if extracted:
            records = [extracted]
    elif isinstance(payload, list):
        records = [x for x in payload if x not in (None, "", {}, [])]

    total_count = _dig(payload, spec["count_path"]) if spec.get("count_path") else None
    if total_count is not None:
        try:
            if int(total_count) <= 0 and not records:
                return make_result(
                    module_name,
                    category,
                    q_raw,
                    found=False,
                    url=url,
                    data={"http_status": status, "total_count": 0},
                )
        except (TypeError, ValueError):
            pass

    if not records:
        return make_result(
            module_name,
            category,
            q_raw,
            found=False,
            url=url,
            data={"http_status": status, "total_count": total_count or 0},
        )

    first_url = url
    if isinstance(records[0], dict):
        for uk in ("url", "html_url", "id", "link"):
            cand = records[0].get(uk)
            if isinstance(cand, str) and cand.startswith("http"):
                first_url = cand
                break

    return make_result(
        module_name,
        category,
        q_raw,
        found=True,
        url=first_url,
        data={
            "source": spec["label"],
            "query": q_raw,
            "http_status": status,
            "total_count": total_count if total_count is not None else len(records),
            "result_count": len(records),
            "results": _summarize_records(records, limit=5),
        },
    )


def _format_nested(obj: Any, *, q_raw: str, q_enc: str, q_plus: str) -> Any:
    """Recursively format string placeholders in nested dicts/lists."""
    if isinstance(obj, str):
        return obj.format(q=q_enc, q_plus=q_plus, q_raw=q_raw)
    if isinstance(obj, dict):
        return {k: _format_nested(v, q_raw=q_raw, q_enc=q_enc, q_plus=q_plus) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_format_nested(v, q_raw=q_raw, q_enc=q_enc, q_plus=q_plus) for v in obj]
    return obj


def _probe_html_endpoint(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    """Probe a public HTML/XML/Atom search endpoint without raising or false-positiving."""
    module_name = spec["module"]
    category = spec["category"]
    q_raw = _clean_query(target_value)
    if not q_raw:
        return make_result(module_name, category, target_value, found=False, error="Empty target value")

    q_enc = quote(q_raw, safe="")
    q_plus = quote_plus(q_raw)
    url = spec["url"].format(q=q_enc, q_plus=q_plus, q_raw=q_raw)
    resp, err, meta = safe_get(url, headers=spec.get("headers"), timeout=spec.get("timeout", 8))

    if err or resp is None:
        return make_result(module_name, category, q_raw, found=False, url=url, data=meta, error=err or "No HTTP response")

    status = resp.status_code
    if status in (401, 403, 404, 429) or status >= 500:
        return make_result(
            module_name,
            category,
            q_raw,
            found=False,
            url=url,
            data={"http_status": status},
            error=f"HTTP {status}" if status != 404 else None,
        )

    text = resp.text or ""
    lowered = text.lower()
    for marker in spec.get("empty_markers", ("no results found", "0 results", "no records found", "nothing found")):
        if marker in lowered:
            return make_result(
                module_name,
                category,
                q_raw,
                found=False,
                url=url,
                data={"http_status": status, "matched_empty_marker": marker},
            )

    pattern = spec.get("match_regex", r"<entry>|<record>|<item>")
    matches = re.findall(pattern, text, flags=re.IGNORECASE | re.DOTALL)
    if not matches:
        return make_result(
            module_name,
            category,
            q_raw,
            found=False,
            url=url,
            data={"http_status": status, "result_count": 0},
        )

    return make_result(
        module_name,
        category,
        q_raw,
        found=True,
        url=url,
        data={
            "source": spec["label"],
            "query": q_raw,
            "http_status": status,
            "result_count": len(matches),
            "sample_matches": [re.sub(r"\s+", " ", m).strip()[:160] for m in matches[:5]],
        },
    )


def _probe_dork(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    """Probe a registry/archive via DuckDuckGo/Bing dork without CAPTCHA bypass."""
    module_name = spec["module"]
    category = spec["category"]
    q_raw = _clean_query(target_value)
    if not q_raw:
        return make_result(module_name, category, target_value, found=False, error="Empty target value")

    query = spec["query"].format(q=q_raw)
    hits, errs = _dork_ddg_bing(query, limit=spec.get("dork_limit", 8))

    if not hits:
        return make_result(
            module_name,
            category,
            q_raw,
            found=False,
            url=spec.get("portal_url"),
            data={"source": spec["label"], "query": query, "hit_count": 0},
            error="; ".join(errs) if errs else None,
        )

    return make_result(
        module_name,
        category,
        q_raw,
        found=True,
        url=hits[0].get("url") or spec.get("portal_url"),
        data={
            "source": spec["label"],
            "query": query,
            "hit_count": len(hits),
            "hits": hits[:8],
        },
    )


def _dispatch_spec(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    """Dispatch a module spec to the appropriate shared probe helper."""
    try:
        kind = spec["kind"]
        if kind == "json_api":
            return _probe_json_api(spec, target_value)
        if kind == "html":
            return _probe_html_endpoint(spec, target_value)
        return _probe_dork(spec, target_value)
    except Exception as exc:  # pragma: no cover
        return make_result(
            spec["module"],
            spec["category"],
            target_value,
            found=False,
            error=f"Unhandled error: {exc}",
        )


def _json_spec(
    mod_id: int,
    name: str,
    category: str,
    label: str,
    url: str,
    *,
    extract_path: str | tuple[str, ...],
    count_path: str | None = None,
    method: str = "GET",
    json_body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    target_types: tuple[str, ...] = ("surname", "person", "company", "keyword", "username"),
) -> dict[str, Any]:
    return {
        "id": mod_id,
        "name": name,
        "module": name.removeprefix("check_"),
        "category": category,
        "kind": "json_api",
        "label": label,
        "url": url,
        "extract_path": extract_path,
        "count_path": count_path,
        "method": method,
        "json_body": json_body,
        "headers": headers,
        "target_types": target_types,
    }


def _html_spec(
    mod_id: int,
    name: str,
    category: str,
    label: str,
    url: str,
    *,
    match_regex: str,
    empty_markers: tuple[str, ...] = ("no results found", "0 results", "no records found"),
    headers: dict[str, str] | None = None,
    target_types: tuple[str, ...] = ("surname", "person", "company", "keyword", "username"),
) -> dict[str, Any]:
    return {
        "id": mod_id,
        "name": name,
        "module": name.removeprefix("check_"),
        "category": category,
        "kind": "html",
        "label": label,
        "url": url,
        "match_regex": match_regex,
        "empty_markers": empty_markers,
        "headers": headers,
        "target_types": target_types,
    }


def _dork_spec(
    mod_id: int,
    name: str,
    category: str,
    label: str,
    query: str,
    portal_url: str,
    *,
    target_types: tuple[str, ...] = ("surname", "person", "company", "keyword", "username"),
) -> dict[str, Any]:
    return {
        "id": mod_id,
        "name": name,
        "module": name.removeprefix("check_"),
        "category": category,
        "kind": "dork",
        "label": label,
        "query": query,
        "portal_url": portal_url,
        "target_types": target_types,
    }


# =============================================================================
# 200 Declarative Module Specifications (Modules 1321-1520)
# =============================================================================

MODULE_SPECS: tuple[dict[str, Any], ...] = (
    # -------------------------------------------------------------------------
    # 1321-1360: Global Patents & Trademarks (40 modules)
    # -------------------------------------------------------------------------
    _json_spec(
        1321, "check_uspto_patentsview_api", "patents", "USPTO PatentsView API",
        "https://api.patentsview.org/patents/query?q={{\"_text_any\":{{\"patent_title\":\"{q_raw}\"}}}}&f=[\"patent_number\",\"patent_title\",\"patent_date\"]",
        extract_path="patents", count_path="total_patent_count",
    ),
    _json_spec(
        1322, "check_inpi_france_companies_api", "trademarks", "INPI France Open Data API",
        "https://data.inpi.fr/search?q={q}&type=companies",
        extract_path=("companies", "results", "hits"),
        target_types=("company", "keyword", "person", "surname"),
    ),
    _dork_spec(1323, "check_uspto_patent_public_search_dork", "patents", "USPTO Patent Public Search", 'site:ppubs.uspto.gov OR site:patft.uspto.gov "{q}"', "https://ppubs.uspto.gov/"),
    _dork_spec(1324, "check_uspto_tm_tsdr_dork", "trademarks", "USPTO Trademark TSDR", 'site:tsdr.uspto.gov OR site:tmsearch.uspto.gov "{q}"', "https://tmsearch.uspto.gov/"),
    _dork_spec(1325, "check_uspto_patent_assignments_dork", "patents", "USPTO Patent Assignments", 'site:assignment.uspto.gov "{q}"', "https://assignment.uspto.gov/"),
    _dork_spec(1326, "check_epo_espacenet_dork", "patents", "EPO Espacenet Patents", 'site:worldwide.espacenet.com "{q}"', "https://worldwide.espacenet.com/"),
    _dork_spec(1327, "check_epo_register_dork", "patents", "European Patent Register", 'site:register.epo.org "{q}"', "https://register.epo.org/"),
    _dork_spec(1328, "check_wipo_patentscope_dork", "patents", "WIPO Patentscope", 'site:patentscope.wipo.int "{q}"', "https://patentscope.wipo.int/"),
    _dork_spec(1329, "check_wipo_global_brand_dork", "trademarks", "WIPO Global Brand Database", 'site:branddb.wipo.int "{q}"', "https://branddb.wipo.int/"),
    _dork_spec(1330, "check_wipo_madrid_monitor_dork", "trademarks", "WIPO Madrid Monitor", 'site:www3.wipo.int/madrid/monitor "{q}"', "https://www3.wipo.int/madrid/monitor/"),
    _dork_spec(1331, "check_wipo_hague_design_dork", "patents", "WIPO Hague Express Design", 'site:www3.wipo.int/designdb/hague "{q}"', "https://www3.wipo.int/designdb/hague/"),
    _dork_spec(1332, "check_google_patents_inventor_dork", "patents", "Google Patents (Inventor/Assignee)", 'site:patents.google.com "{q}"', "https://patents.google.com/"),
    _dork_spec(1333, "check_google_patents_cpc_dork", "patents", "Google Patents Full Text", 'site:patents.google.com/patent "{q}"', "https://patents.google.com/"),
    _dork_spec(1334, "check_euipo_esearch_dork", "trademarks", "EUIPO eSearch Plus", 'site:euipo.europa.eu "{q}"', "https://euipo.europa.eu/eSearch/"),
    _dork_spec(1335, "check_euipo_tmview_dork", "trademarks", "TMview Global Trademarks", 'site:tmdn.org/tmview "{q}"', "https://www.tmdn.org/tmview/"),
    _dork_spec(1336, "check_ukipo_trademarks_dork", "trademarks", "UKIPO Trade Marks", 'site:trademarks.ipo.gov.uk "{q}"', "https://trademarks.ipo.gov.uk/"),
    _dork_spec(1337, "check_ukipo_patents_dork", "patents", "UKIPO Patent Information (Ipsum)", 'site:ipo.gov.uk/p-ipsum "{q}"', "https://www.ipo.gov.uk/p-ipsum.htm"),
    _dork_spec(1338, "check_ipindia_patents_dork", "patents", "IP India Patent Search", 'site:iprsearch.ipindia.gov.in OR site:ipindia.gov.in "{q}" patent', "https://iprsearch.ipindia.gov.in/"),
    _dork_spec(1339, "check_ipindia_trademarks_dork", "trademarks", "IP India Trademark Search", 'site:tmrsearch.ipindia.gov.in OR site:ipindiaonline.gov.in "{q}"', "https://tmrsearch.ipindia.gov.in/"),
    _dork_spec(1340, "check_jpo_jplatpat_dork", "patents", "JPO J-PlatPat Japan", 'site:j-platpat.inpit.go.jp "{q}"', "https://www.j-platpat.inpit.go.jp/"),
    _dork_spec(1341, "check_kipo_kipris_dork", "patents", "KIPO KIPRIS Korea", 'site:kipris.or.kr "{q}"', "https://www.kipris.or.kr/"),
    _dork_spec(1342, "check_cipo_canada_patents_dork", "patents", "CIPO Canadian Patents", 'site:ised-isde.canada.ca/opic-cipo/cpd "{q}"', "https://www.ic.gc.ca/opic-cipo/cpd/"),
    _dork_spec(1343, "check_cipo_canada_trademarks_dork", "trademarks", "CIPO Canadian Trademarks", 'site:ised-isde.canada.ca/cipo/trademark-search "{q}"', "https://ised-isde.canada.ca/"),
    _dork_spec(1344, "check_ip_australia_auspat_dork", "patents", "IP Australia AusPat", 'site:pericles.ipaustralia.gov.au OR site:ipaustralia.gov.au "{q}" patent', "https://www.ipaustralia.gov.au/"),
    _dork_spec(1345, "check_ip_australia_trademarks_dork", "trademarks", "IP Australia Trademarks", 'site:search.ipaustralia.gov.au/trademarks "{q}"', "https://search.ipaustralia.gov.au/trademarks/"),
    _dork_spec(1346, "check_dpma_germany_register_dork", "patents", "DPMAregister Germany", 'site:register.dpma.de "{q}"', "https://register.dpma.de/"),
    _dork_spec(1347, "check_dpma_depatisnet_dork", "patents", "DPMA DEPATISnet Patents", 'site:depatisnet.dpma.de "{q}"', "https://depatisnet.dpma.de/"),
    _dork_spec(1348, "check_inpi_france_patents_dork", "patents", "INPI France Patents & Marks", 'site:data.inpi.fr OR site:bases-brevets.inpi.fr "{q}"', "https://data.inpi.fr/"),
    _dork_spec(1349, "check_cnipa_china_patents_dork", "patents", "CNIPA China IP", 'site:cnipa.gov.cn "{q}"', "https://www.cnipa.gov.cn/"),
    _dork_spec(1350, "check_ipos_singapore_dork", "trademarks", "IPOS Digital Hub Singapore", 'site:digitalhub.ipos.gov.sg OR site:ipos.gov.sg "{q}"', "https://digitalhub.ipos.gov.sg/"),
    _dork_spec(1351, "check_ige_switzerland_dork", "trademarks", "Swissreg IGE/IPI", 'site:swissreg.ch "{q}"', "https://www.swissreg.ch/"),
    _dork_spec(1352, "check_boip_benelux_trademarks_dork", "trademarks", "BOIP Benelux Trademarks", 'site:boip.int "{q}"', "https://www.boip.int/"),
    _dork_spec(1353, "check_oepm_spain_ip_dork", "patents", "OEPM Spain Patents & Marks", 'site:oepm.es "{q}"', "https://www.oepm.es/"),
    _dork_spec(1354, "check_uibm_italy_ip_dork", "patents", "UIBM Italy Patents & Marks", 'site:uibm.mise.gov.it "{q}"', "https://www.uibm.mise.gov.it/"),
    _dork_spec(1355, "check_inpi_brazil_ip_dork", "patents", "INPI Brazil Patents & Marks", 'site:busca.inpi.gov.br "{q}"', "https://busca.inpi.gov.br/"),
    _dork_spec(1356, "check_lens_org_patents_dork", "patents", "The Lens Patent Search", 'site:lens.org/lens/patent OR site:lens.org "{q}" patent', "https://www.lens.org/"),
    _dork_spec(1357, "check_justia_patents_dork", "patents", "Justia Patents", 'site:patents.justia.com "{q}"', "https://patents.justia.com/"),
    _dork_spec(1358, "check_justia_trademarks_dork", "trademarks", "Justia Trademarks", 'site:trademarks.justia.com "{q}"', "https://trademarks.justia.com/"),
    _dork_spec(1359, "check_freepatentsonline_dork", "patents", "FreePatentsOnline", 'site:freepatentsonline.com "{q}"', "https://www.freepatentsonline.com/"),
    _dork_spec(1360, "check_trademarkia_dork", "trademarks", "Trademarkia Global Marks", 'site:trademarkia.com "{q}"', "https://www.trademarkia.com/"),

    # -------------------------------------------------------------------------
    # 1361-1420: Global Academic & Research by Surname/Author (60 modules)
    # -------------------------------------------------------------------------
    _json_spec(
        1361, "check_openalex_authors_api", "academic", "OpenAlex Authors API",
        "https://api.openalex.org/authors?search={q}&per-page=5",
        extract_path="results", count_path="meta.count",
    ),
    _json_spec(
        1362, "check_openalex_works_api", "academic", "OpenAlex Works API",
        "https://api.openalex.org/works?search={q}&per-page=5",
        extract_path="results", count_path="meta.count",
    ),
    _json_spec(
        1363, "check_semantic_scholar_authors_api", "academic", "Semantic Scholar Authors API",
        "https://api.semanticscholar.org/graph/v1/author/search?query={q}&limit=5&fields=name,affiliations,paperCount,citationCount,hIndex,url",
        extract_path="data", count_path="total",
    ),
    _json_spec(
        1364, "check_semantic_scholar_papers_api", "academic", "Semantic Scholar Papers API",
        "https://api.semanticscholar.org/graph/v1/paper/search?query={q}&limit=5&fields=title,year,authors,url",
        extract_path="data", count_path="total",
    ),
    _json_spec(
        1365, "check_orcid_registry_search_api", "academic", "ORCID Public Search API",
        "https://pub.orcid.org/v3.0/search/?q={q}&rows=5",
        extract_path="result", count_path="num-found",
        headers={"Accept": "application/json"},
    ),
    _json_spec(
        1366, "check_orcid_expanded_search_api", "academic", "ORCID Expanded Search API",
        "https://pub.orcid.org/v3.0/expanded-search/?q={q}&rows=5",
        extract_path="expanded-result", count_path="num-found",
        headers={"Accept": "application/json"},
    ),
    _json_spec(
        1367, "check_crossref_author_works_api", "academic", "Crossref Author Works API",
        "https://api.crossref.org/works?query.author={q}&rows=5",
        extract_path="message.items", count_path="message.total-results",
    ),
    _json_spec(
        1368, "check_crossref_general_works_api", "academic", "Crossref General Works API",
        "https://api.crossref.org/works?query={q}&rows=5",
        extract_path="message.items", count_path="message.total-results",
    ),
    _json_spec(
        1369, "check_pubmed_esearch_api", "academic", "PubMed E-Utilities API",
        "https://eutils.ncbi.nlm.nih.gov/entrez/eutils/esearch.fcgi?db=pubmed&retmode=json&retmax=5&term={q}",
        extract_path="esearchresult.idlist", count_path="esearchresult.count",
    ),
    _json_spec(
        1370, "check_pmc_esearch_api", "academic", "PubMed Central (PMC) API",
        "https://eutils.ncbi.nlm.nih.gov/entrez/eutils/esearch.fcgi?db=pmc&retmode=json&retmax=5&term={q}",
        extract_path="esearchresult.idlist", count_path="esearchresult.count",
    ),
    _json_spec(
        1371, "check_europepmc_publications_api", "academic", "EuropePMC Publications API",
        "https://www.ebi.ac.uk/europepmc/webservices/rest/search?format=json&pageSize=5&query={q}",
        extract_path="resultList.result", count_path="hitCount",
    ),
    _json_spec(
        1372, "check_europepmc_preprints_api", "academic", "EuropePMC Preprints API",
        "https://www.ebi.ac.uk/europepmc/webservices/rest/search?format=json&pageSize=5&query=(SRC:PPR)%20AND%20({q})",
        extract_path="resultList.result", count_path="hitCount",
    ),
    _json_spec(
        1373, "check_dblp_authors_api", "academic", "DBLP Computer Science Authors API",
        "https://dblp.org/search/author/api?format=json&h=5&q={q}",
        extract_path="result.hits.hit", count_path="result.hits.@total",
    ),
    _json_spec(
        1374, "check_dblp_publications_api", "academic", "DBLP Computer Science Publications API",
        "https://dblp.org/search/publ/api?format=json&h=5&q={q}",
        extract_path="result.hits.hit", count_path="result.hits.@total",
    ),
    _json_spec(
        1375, "check_zenodo_records_api", "academic", "Zenodo Open Science API",
        "https://zenodo.org/api/records?q={q}&size=5",
        extract_path="hits.hits", count_path="hits.total",
    ),
    _json_spec(
        1376, "check_doaj_articles_api", "academic", "DOAJ Open Access Articles API",
        "https://doaj.org/api/search/articles/{q}?pageSize=5",
        extract_path="results", count_path="total",
    ),
    _json_spec(
        1377, "check_doaj_journals_api", "academic", "DOAJ Open Access Journals API",
        "https://doaj.org/api/search/journals/{q}?pageSize=5",
        extract_path="results", count_path="total",
    ),
    _json_spec(
        1378, "check_hal_france_archive_api", "academic", "HAL France Open Archive API",
        "https://api.archives-ouvertes.fr/search/?wt=json&rows=5&q={q}",
        extract_path="response.docs", count_path="response.numFound",
    ),
    _html_spec(
        1379, "check_arxiv_atom_api", "academic", "arXiv Preprints Atom API",
        "https://export.arxiv.org/api/query?search_query=all:{q}&max_results=5",
        match_regex=r"<entry>.*?<title>(.*?)</title>",
    ),
    _json_spec(
        1380, "check_ror_organizations_api", "academic", "ROR Research Organizations API",
        "https://api.ror.org/organizations?query={q}",
        extract_path="items", count_path="number_of_results",
        target_types=("company", "keyword", "person", "surname"),
    ),
    _json_spec(
        1381, "check_datacite_dois_api", "academic", "DataCite Research DOIs API",
        "https://api.datacite.org/dois?query={q}&page[size]=5",
        extract_path="data", count_path="meta.total",
    ),
    _json_spec(
        1382, "check_osf_search_api", "academic", "OSF.io Open Science API",
        "https://api.osf.io/v2/nodes/?filter[title]={q}&page[size]=5",
        extract_path="data", count_path="links.meta.total",
    ),
    _json_spec(
        1383, "check_clinicaltrials_gov_api", "academic", "ClinicalTrials.gov API v2",
        "https://clinicaltrials.gov/api/v2/studies?query.term={q}&pageSize=5",
        extract_path="studies",
    ),
    _json_spec(
        1384, "check_nasa_ntrs_api", "academic", "NASA Technical Reports (NTRS) API",
        "https://ntrs.nasa.gov/api/citations/search?q={q}",
        extract_path="results", count_path="stats.total",
    ),
    _json_spec(
        1385, "check_inspirehep_authors_api", "academic", "INSPIRE-HEP Authors API",
        "https://inspirehep.net/api/authors?q={q}&size=5",
        extract_path="hits.hits", count_path="hits.total",
    ),
    _json_spec(
        1386, "check_inspirehep_literature_api", "academic", "INSPIRE-HEP Literature API",
        "https://inspirehep.net/api/literature?q={q}&size=5",
        extract_path="hits.hits", count_path="hits.total",
    ),
    _json_spec(
        1387, "check_eric_education_api", "academic", "ERIC Education Research API",
        "https://api.ies.ed.gov/eric/?search={q}&rows=5&format=json",
        extract_path="response.docs", count_path="response.numFound",
    ),
    _json_spec(
        1388, "check_nsf_awards_api", "academic", "NSF Research Awards API",
        "https://api.nsf.gov/services/v1/awards.json?keyword={q}&rpp=5",
        extract_path="response.award",
    ),
    _json_spec(
        1389, "check_nih_reporter_projects_api", "academic", "NIH RePORTER Grants API",
        "https://api.reporter.nih.gov/v2/projects/search",
        extract_path="results", count_path="meta.total",
        method="POST",
        json_body={"criteria": {"advanced_text_search": {"operator": "and", "search_text": "{q_raw}"}}, "limit": 5},
    ),
    _json_spec(
        1390, "check_figshare_articles_api", "academic", "Figshare Research Outputs API",
        "https://api.figshare.com/v2/articles/search",
        extract_path="",
        method="POST",
        json_body={"search_for": "{q_raw}", "page_size": 5},
    ),
    _dork_spec(1391, "check_core_ac_uk_dork", "academic", "CORE.ac.uk Open Research", 'site:core.ac.uk "{q}"', "https://core.ac.uk/"),
    _dork_spec(1392, "check_scielo_academic_dork", "academic", "SciELO Latin America/Global", 'site:scielo.org OR site:scielo.br "{q}"', "https://scielo.org/"),
    _dork_spec(1393, "check_ssrn_papers_dork", "academic", "SSRN Social Science Research", 'site:papers.ssrn.com "{q}"', "https://www.ssrn.com/"),
    _dork_spec(1394, "check_researchgate_profiles_dork", "academic", "ResearchGate Profiles & Papers", 'site:researchgate.net "{q}"', "https://www.researchgate.net/"),
    _dork_spec(1395, "check_academia_edu_dork", "academic", "Academia.edu Researchers", 'site:academia.edu "{q}"', "https://www.academia.edu/"),
    _dork_spec(1396, "check_google_scholar_dork", "academic", "Google Scholar Citations", 'site:scholar.google.com "{q}"', "https://scholar.google.com/"),
    _dork_spec(1397, "check_ieee_xplore_dork", "academic", "IEEE Xplore Digital Library", 'site:ieeexplore.ieee.org "{q}"', "https://ieeexplore.ieee.org/"),
    _dork_spec(1398, "check_acm_dl_dork", "academic", "ACM Digital Library", 'site:dl.acm.org "{q}"', "https://dl.acm.org/"),
    _dork_spec(1399, "check_springerlink_dork", "academic", "SpringerLink Publications", 'site:link.springer.com "{q}"', "https://link.springer.com/"),
    _dork_spec(1400, "check_nature_publications_dork", "academic", "Nature Portfolio", 'site:nature.com "{q}"', "https://www.nature.com/"),
    _dork_spec(1401, "check_sciencedirect_dork", "academic", "ScienceDirect Elsevier", 'site:sciencedirect.com "{q}"', "https://www.sciencedirect.com/"),
    _dork_spec(1402, "check_wiley_online_library_dork", "academic", "Wiley Online Library", 'site:onlinelibrary.wiley.com "{q}"', "https://onlinelibrary.wiley.com/"),
    _dork_spec(1403, "check_taylor_francis_dork", "academic", "Taylor & Francis Online", 'site:tandfonline.com "{q}"', "https://www.tandfonline.com/"),
    _dork_spec(1404, "check_sage_journals_dork", "academic", "SAGE Journals", 'site:journals.sagepub.com "{q}"', "https://journals.sagepub.com/"),
    _dork_spec(1405, "check_oxford_academic_dork", "academic", "Oxford University Press Academic", 'site:academic.oup.com "{q}"', "https://academic.oup.com/"),
    _dork_spec(1406, "check_cambridge_core_dork", "academic", "Cambridge Core", 'site:cambridge.org/core "{q}"', "https://www.cambridge.org/core/"),
    _dork_spec(1407, "check_jstor_archive_dork", "academic", "JSTOR Academic Archive", 'site:jstor.org "{q}"', "https://www.jstor.org/"),
    _dork_spec(1408, "check_project_muse_dork", "academic", "Project MUSE Humanities", 'site:muse.jhu.edu "{q}"', "https://muse.jhu.edu/"),
    _dork_spec(1409, "check_proquest_dissertations_dork", "academic", "ProQuest Dissertations", 'site:proquest.com "{q}" dissertation OR thesis', "https://www.proquest.com/"),
    _dork_spec(1410, "check_oatd_theses_dork", "academic", "OATD Open Access Theses", 'site:oatd.org "{q}"', "https://oatd.org/"),
    _dork_spec(1411, "check_shodhganga_india_theses_dork", "academic", "Shodhganga Indian Theses", 'site:shodhganga.inflibnet.ac.in "{q}"', "https://shodhganga.inflibnet.ac.in/"),
    _dork_spec(1412, "check_cordis_eu_research_dork", "academic", "EU CORDIS Research Projects", 'site:cordis.europa.eu "{q}"', "https://cordis.europa.eu/"),
    _dork_spec(1413, "check_dialnet_spain_dork", "academic", "Dialnet Spanish Academic", 'site:dialnet.unirioja.es "{q}"', "https://dialnet.unirioja.es/"),
    _dork_spec(1414, "check_cinii_japan_dork", "academic", "CiNii Research Japan", 'site:cir.nii.ac.jp "{q}"', "https://cir.nii.ac.jp/"),
    _dork_spec(1415, "check_dbpia_korea_dork", "academic", "DBpia Korean Academic", 'site:dbpia.co.kr "{q}"', "https://www.dbpia.co.kr/"),
    _dork_spec(1416, "check_cyberleninka_dork", "academic", "CyberLeninka Open Science", 'site:cyberleninka.ru "{q}"', "https://cyberleninka.ru/"),
    _dork_spec(1417, "check_philpapers_dork", "academic", "PhilPapers Philosophy Index", 'site:philpapers.org "{q}"', "https://philpapers.org/"),
    _dork_spec(1418, "check_zbmath_open_dork", "academic", "zbMATH Open Mathematics", 'site:zbmath.org "{q}"', "https://zbmath.org/"),
    _dork_spec(1419, "check_repec_economics_dork", "academic", "RePEc / IDEAS Economics", 'site:ideas.repec.org "{q}"', "https://ideas.repec.org/"),
    _dork_spec(1420, "check_heinonline_legal_dork", "academic", "HeinOnline Legal Research", 'site:heinonline.org "{q}"', "https://home.heinonline.org/"),

    # -------------------------------------------------------------------------
    # 1421-1470: Global Libraries, Archives & Biography (50 modules)
    # -------------------------------------------------------------------------
    _json_spec(
        1421, "check_loc_library_of_congress_api", "libraries", "Library of Congress Search API",
        "https://www.loc.gov/search/?fo=json&c=5&q={q}",
        extract_path="results", count_path="pagination.of",
    ),
    _json_spec(
        1422, "check_openlibrary_authors_api", "libraries", "OpenLibrary Authors API",
        "https://openlibrary.org/search/authors.json?q={q}&limit=5",
        extract_path="docs", count_path="numFound",
    ),
    _json_spec(
        1423, "check_openlibrary_books_api", "libraries", "OpenLibrary Works API",
        "https://openlibrary.org/search.json?q={q}&limit=5",
        extract_path="docs", count_path="numFound",
    ),
    _json_spec(
        1424, "check_viaf_authority_api", "libraries", "VIAF Virtual International Authority File",
        "https://viaf.org/viaf/AutoSuggest?query={q}",
        extract_path="result",
    ),
    _json_spec(
        1425, "check_internet_archive_search_api", "libraries", "Internet Archive Advanced Search API",
        "https://archive.org/advancedsearch.php?q={q}&rows=5&output=json",
        extract_path="response.docs", count_path="response.numFound",
    ),
    _json_spec(
        1426, "check_wikidata_entities_api", "biographical", "Wikidata Entity Search API",
        "https://www.wikidata.org/w/api.php?action=wbsearchentities&search={q}&language=en&format=json&limit=5",
        extract_path="search",
    ),
    _json_spec(
        1427, "check_wikipedia_biography_api", "biographical", "Wikipedia Search API",
        "https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch={q}&format=json&srlimit=5",
        extract_path="query.search", count_path="query.searchinfo.totalhits",
    ),
    _json_spec(
        1428, "check_wikimedia_commons_api", "libraries", "Wikimedia Commons Media API",
        "https://commons.wikimedia.org/w/api.php?action=query&list=search&srsearch={q}&format=json&srlimit=5",
        extract_path="query.search", count_path="query.searchinfo.totalhits",
    ),
    _json_spec(
        1429, "check_chronicling_america_api", "libraries", "LOC Chronicling America Newspapers",
        "https://chroniclingamerica.loc.gov/search/titles/results/?terms={q}&format=json",
        extract_path="items", count_path="totalItems",
    ),
    _json_spec(
        1430, "check_gutendex_books_api", "libraries", "Project Gutenberg (Gutendex) API",
        "https://gutendex.com/books/?search={q}",
        extract_path="results", count_path="count",
    ),
    _json_spec(
        1431, "check_nobel_prize_laureates_api", "biographical", "Nobel Prize Laureates API",
        "https://api.nobelprize.org/2.1/laureates?name={q}&limit=5",
        extract_path="laureates", count_path="meta.count",
        target_types=("surname", "person", "keyword"),
    ),
    _html_spec(
        1432, "check_gallica_bnf_sru_api", "libraries", "Gallica BnF France SRU",
        "https://gallica.bnf.fr/SRU?version=1.2&operation=searchRetrieve&query=gallica%20all%20%22{q}%22&maximumRecords=5",
        match_regex=r"<srw:record>.*?<dc:title>(.*?)</dc:title>",
        empty_markers=("numberOfRecords>0<",),
    ),
    _dork_spec(1433, "check_europeana_collections_dork", "libraries", "Europeana Cultural Heritage", 'site:europeana.eu "{q}"', "https://www.europeana.eu/"),
    _dork_spec(1434, "check_dpla_america_dork", "libraries", "Digital Public Library of America", 'site:dp.la "{q}"', "https://dp.la/"),
    _dork_spec(1435, "check_deutsche_digitale_bibliothek_dork", "libraries", "Deutsche Digitale Bibliothek", 'site:deutsche-digitale-bibliothek.de "{q}"', "https://www.deutsche-digitale-bibliothek.de/"),
    _dork_spec(1436, "check_british_library_dork", "libraries", "British Library Catalog & Archives", 'site:bl.uk "{q}"', "https://www.bl.uk/"),
    _dork_spec(1437, "check_worldcat_oclc_dork", "libraries", "WorldCat Global Library Catalog", 'site:worldcat.org "{q}"', "https://www.worldcat.org/"),
    _dork_spec(1438, "check_hathitrust_digital_library_dork", "libraries", "HathiTrust Digital Library", 'site:hathitrust.org "{q}"', "https://www.hathitrust.org/"),
    _dork_spec(1439, "check_snac_cooperative_dork", "biographical", "SNAC Social Networks and Archival Context", 'site:snaccooperative.org "{q}"', "https://snaccooperative.org/"),
    _dork_spec(1440, "check_archivegrid_dork", "libraries", "ArchiveGrid Archival Collections", 'site:researchworks.oclc.org/archivegrid "{q}"', "https://researchworks.oclc.org/archivegrid/"),
    _dork_spec(1441, "check_uk_national_archives_dork", "libraries", "The National Archives UK", 'site:discovery.nationalarchives.gov.uk "{q}"', "https://discovery.nationalarchives.gov.uk/"),
    _dork_spec(1442, "check_nara_us_archives_dork", "libraries", "US National Archives (NARA)", 'site:catalog.archives.gov "{q}"', "https://catalog.archives.gov/"),
    _dork_spec(1443, "check_lac_canada_archives_dork", "libraries", "Library and Archives Canada", 'site:recherche-collection-search.bac-lac.gc.ca "{q}"', "https://library-archives.canada.ca/"),
    _dork_spec(1444, "check_ndl_japan_library_dork", "libraries", "National Diet Library Japan", 'site:ndlsearch.ndl.go.jp OR site:iss.ndl.go.jp "{q}"', "https://ndlsearch.ndl.go.jp/"),
    _dork_spec(1445, "check_bne_spain_library_dork", "libraries", "Biblioteca Nacional de España", 'site:datos.bne.es OR site:bne.es "{q}"', "https://datos.bne.es/"),
    _dork_spec(1446, "check_trove_australia_dork", "libraries", "Trove National Library of Australia", 'site:trove.nla.gov.au "{q}"', "https://trove.nla.gov.au/"),
    _dork_spec(1447, "check_paperspast_nz_dork", "libraries", "Papers Past New Zealand", 'site:paperspast.natlib.govt.nz "{q}"', "https://paperspast.natlib.govt.nz/"),
    _dork_spec(1448, "check_delpher_netherlands_dork", "libraries", "Delpher Dutch Historic Archive", 'site:delpher.nl "{q}"', "https://www.delpher.nl/"),
    _dork_spec(1449, "check_kb_sweden_libris_dork", "libraries", "LIBRIS National Library of Sweden", 'site:libris.kb.se "{q}"', "https://libris.kb.se/"),
    _dork_spec(1450, "check_helveticat_swiss_library_dork", "libraries", "Swiss National Library Helveticat", 'site:helveticat.ch "{q}"', "https://www.helveticat.ch/"),
    _dork_spec(1451, "check_smithsonian_archives_dork", "libraries", "Smithsonian Institution Archives", 'site:si.edu/search OR site:siris-archives.si.edu "{q}"', "https://www.si.edu/"),
    _dork_spec(1452, "check_national_library_india_dork", "libraries", "National Digital Library of India", 'site:ndl.iitkgp.ac.in "{q}"', "https://ndl.iitkgp.ac.in/"),
    _dork_spec(1453, "check_pulitzer_prizes_dork", "biographical", "Pulitzer Prize Winners Archive", 'site:pulitzer.org "{q}"', "https://www.pulitzer.org/"),
    _dork_spec(1454, "check_marquis_whos_who_dork", "biographical", "Marquis Who's Who", 'site:marquiswhoswho.com OR site:wwlifetimeachievement.com "{q}"', "https://marquiswhoswho.com/"),
    _dork_spec(1455, "check_oxford_dnb_dork", "biographical", "Oxford Dictionary of National Biography", 'site:oxforddnb.com "{q}"', "https://www.oxforddnb.com/"),
    _dork_spec(1456, "check_american_national_bio_dork", "biographical", "American National Biography", 'site:anb.org "{q}"', "https://www.anb.org/"),
    _dork_spec(1457, "check_findagrave_memorials_dork", "biographical", "Find a Grave Biographical Records", 'site:findagrave.com "{q}"', "https://www.findagrave.com/"),
    _dork_spec(1458, "check_billiongraves_dork", "biographical", "BillionGraves Records", 'site:billiongraves.com "{q}"', "https://billiongraves.com/"),
    _dork_spec(1459, "check_legacy_obituaries_dork", "biographical", "Legacy.com Obituary Archives", 'site:legacy.com "{q}"', "https://www.legacy.com/"),
    _dork_spec(1460, "check_prabook_encyclopedia_dork", "biographical", "Prabook World Biographical Encyclopedia", 'site:prabook.com "{q}"', "https://prabook.com/"),
    _dork_spec(1461, "check_munzinger_archive_dork", "biographical", "Munzinger Biographical Archive", 'site:munzinger.de "{q}"', "https://www.munzinger.de/"),
    _dork_spec(1462, "check_britannica_biography_dork", "biographical", "Encyclopaedia Britannica Biography", 'site:britannica.com/biography "{q}"', "https://www.britannica.com/"),
    _dork_spec(1463, "check_imdb_biography_dork", "biographical", "IMDb Name & Biography", 'site:imdb.com/name "{q}"', "https://www.imdb.com/"),
    _dork_spec(1464, "check_guggenheim_fellows_dork", "biographical", "Guggenheim Foundation Fellows", 'site:gf.org/fellows "{q}"', "https://www.gf.org/"),
    _dork_spec(1465, "check_macfound_fellows_dork", "biographical", "MacArthur Fellows Archive", 'site:macfound.org/fellows "{q}"', "https://www.macfound.org/"),
    _dork_spec(1466, "check_rhodes_scholars_dork", "biographical", "Rhodes Trust Scholars", 'site:rhodeshouse.ox.ac.uk "{q}"', "https://www.rhodeshouse.ox.ac.uk/"),
    _dork_spec(1467, "check_royal_society_fellows_dork", "biographical", "Royal Society Fellows Directory", 'site:royalsociety.org/people "{q}"', "https://royalsociety.org/"),
    _dork_spec(1468, "check_nasonline_members_dork", "biographical", "National Academy of Sciences Members", 'site:nasonline.org/member-directory "{q}"', "https://www.nasonline.org/"),
    _dork_spec(1469, "check_bioguide_congress_dork", "biographical", "US Congress Biographical Directory", 'site:bioguide.congress.gov "{q}"', "https://bioguide.congress.gov/"),
    _dork_spec(1470, "check_parliament_uk_members_dork", "biographical", "UK Parliament Members Archive", 'site:members.parliament.uk OR site:hansard.parliament.uk "{q}"', "https://members.parliament.uk/"),

    # -------------------------------------------------------------------------
    # 1471-1520: Global Aviation, Maritime, Radio & Professional Licenses (50 modules)
    # -------------------------------------------------------------------------
    _json_spec(
        1471, "check_fcc_uls_license_view_api", "radio", "FCC ULS License View API",
        "https://data.fcc.gov/api/license-view/basicSearch/getLicenses?searchValue={q}&format=json",
        extract_path="Licenses.License", count_path="Licenses.totalRows",
    ),
    _json_spec(
        1472, "check_callook_amateur_radio_api", "radio", "Callook.info Amateur Radio API",
        "https://callook.info/{q}/json",
        extract_path="current",
        target_types=("username", "keyword", "person"),
    ),
    _json_spec(
        1473, "check_hamdb_amateur_radio_api", "radio", "HamDB Amateur Radio API",
        "https://api.hamdb.org/{q}/json/keryxosint",
        extract_path="hamdb.callsign",
        target_types=("username", "keyword", "person"),
    ),
    _json_spec(
        1474, "check_nppes_npi_healthcare_api", "licenses", "CMS NPPES NPI Healthcare Registry",
        "https://npiregistry.cms.hhs.gov/api/?version=2.1&last_name={q}&limit=5",
        extract_path="results", count_path="result_count",
        target_types=("surname", "person", "keyword"),
    ),
    _json_spec(
        1475, "check_finra_brokercheck_api", "licenses", "FINRA BrokerCheck Individual API",
        "https://api.brokercheck.finra.org/search/individual?query={q}&nrows=5",
        extract_path="hits.hits", count_path="hits.total",
        target_types=("surname", "person", "keyword"),
    ),
    _json_spec(
        1476, "check_sec_iapd_adviser_api", "licenses", "SEC IAPD Investment Adviser API",
        "https://api.adviserinfo.sec.gov/IAPD/Content/Search/api/Search/Individuals?query={q}&nrows=5",
        extract_path="hits.hits", count_path="hits.total",
        target_types=("surname", "person", "keyword"),
    ),
    _dork_spec(1477, "check_faa_airmen_inquiry_dork", "aviation", "FAA Airmen Inquiry", 'site:amsrvs.registry.faa.gov/airmeninquiry OR site:faa.gov "{q}" airman OR pilot', "https://amsrvs.registry.faa.gov/airmeninquiry/"),
    _dork_spec(1478, "check_faa_aircraft_registry_dork", "aviation", "FAA Aircraft Registry", 'site:registry.faa.gov/aircraftinquiry "{q}"', "https://registry.faa.gov/aircraftinquiry/"),
    _dork_spec(1479, "check_uk_caa_registry_dork", "aviation", "UK Civil Aviation Authority", 'site:caa.co.uk "{q}" licence OR aircraft OR register', "https://www.caa.co.uk/"),
    _dork_spec(1480, "check_transport_canada_aviation_dork", "aviation", "Transport Canada Civil Aviation", 'site:tc.canada.ca "{q}" aircraft OR pilot OR aviation', "https://tc.canada.ca/"),
    _dork_spec(1481, "check_casa_australia_aviation_dork", "aviation", "CASA Australia Aviation", 'site:casa.gov.au "{q}"', "https://www.casa.gov.au/"),
    _dork_spec(1482, "check_dgca_india_aviation_dork", "aviation", "DGCA India Aviation Licenses", 'site:dgca.gov.in "{q}"', "https://www.dgca.gov.in/"),
    _dork_spec(1483, "check_easa_europe_aviation_dork", "aviation", "EASA European Aviation", 'site:easa.europa.eu "{q}"', "https://www.easa.europa.eu/"),
    _dork_spec(1484, "check_fcc_uls_dork", "radio", "FCC ULS Licensee Search", 'site:wireless2.fcc.gov/UlsApp/UlsSearch "{q}"', "https://wireless2.fcc.gov/UlsApp/UlsSearch/searchLicense.jsp"),
    _dork_spec(1485, "check_qrz_amateur_radio_dork", "radio", "QRZ.com Amateur Radio", 'site:qrz.com/db "{q}"', "https://www.qrz.com/"),
    _dork_spec(1486, "check_ofcom_uk_radio_dork", "radio", "Ofcom UK Spectrum & Radio", 'site:ofcom.org.uk "{q}" licence OR spectrum', "https://www.ofcom.org.uk/"),
    _dork_spec(1487, "check_itu_mars_maritime_dork", "maritime", "ITU MARS Maritime Ship Stations", 'site:itu.int/mmsapp "{q}"', "https://www.itu.int/mmsapp/"),
    _dork_spec(1488, "check_uscg_mariner_vessel_dork", "maritime", "US Coast Guard PSIX / Mariner", 'site:cgmix.uscg.mil OR site:dco.uscg.mil "{q}"', "https://cgmix.uscg.mil/"),
    _dork_spec(1489, "check_equasis_maritime_dork", "maritime", "Equasis Maritime Ship Registry", 'site:equasis.org "{q}"', "https://www.equasis.org/"),
    _dork_spec(1490, "check_marinetraffic_vessel_dork", "maritime", "MarineTraffic Vessel & Owner", 'site:marinetraffic.com "{q}"', "https://www.marinetraffic.com/"),
    _dork_spec(1491, "check_us_state_medical_board_dork", "licenses", "US State Medical Board / FSMB", 'site:docinfo.org OR site:fsmb.org "{q}"', "https://www.docinfo.org/"),
    _dork_spec(1492, "check_gmc_uk_medical_register_dork", "licenses", "GMC UK Medical Register", 'site:gmc-uk.org/doctors "{q}"', "https://www.gmc-uk.org/registration-and-licensing/the-medical-register"),
    _dork_spec(1493, "check_nmc_india_medical_dork", "licenses", "NMC India Medical Register", 'site:nmc.org.in "{q}"', "https://www.nmc.org.in/"),
    _dork_spec(1494, "check_ahpra_australia_health_dork", "licenses", "AHPRA Australia Health Practitioners", 'site:ahpra.gov.au "{q}"', "https://www.ahpra.gov.au/"),
    _dork_spec(1495, "check_cpso_canada_medical_dork", "licenses", "CPSO / Canadian Medical Register", 'site:doctors.cpso.on.ca OR site:cpso.on.ca "{q}"', "https://doctors.cpso.on.ca/"),
    _dork_spec(1496, "check_us_state_bar_attorney_dork", "licenses", "US State Bar Attorney Directories", 'site:calbar.ca.gov OR site:iapps.courts.state.ny.us OR site:floridabar.org OR site:texasbar.com "{q}"', "https://www.americanbar.org/"),
    _dork_spec(1497, "check_sra_uk_solicitors_dork", "licenses", "SRA UK Solicitors Register", 'site:sra.org.uk/consumers/register "{q}"', "https://www.sra.org.uk/consumers/register/"),
    _dork_spec(1498, "check_bar_council_india_dork", "licenses", "Bar Council of India Advocates", 'site:barcouncilofindia.org "{q}"', "https://www.barcouncilofindia.org/"),
    _dork_spec(1499, "check_flsc_canada_lawyers_dork", "licenses", "Canadian Law Society Directories", 'site:lso.ca OR site:lawsociety.bc.ca "{q}"', "https://lso.ca/"),
    _dork_spec(1500, "check_cpaverify_accounting_dork", "licenses", "CPAverify US Accountancy Boards", 'site:cpaverify.org "{q}"', "https://cpaverify.org/"),
    _dork_spec(1501, "check_icai_india_ca_dork", "licenses", "ICAI India Chartered Accountants", 'site:icai.org "{q}"', "https://www.icai.org/"),
    _dork_spec(1502, "check_icaew_uk_ca_dork", "licenses", "ICAEW UK Chartered Accountants", 'site:icaew.com "{q}"', "https://www.icaew.com/"),
    _dork_spec(1503, "check_ncees_pe_engineer_dork", "licenses", "NCEES Professional Engineers", 'site:ncees.org "{q}"', "https://ncees.org/"),
    _dork_spec(1504, "check_engc_uk_engineers_dork", "licenses", "Engineering Council UK (CEng/IEng)", 'site:engc.org.uk "{q}"', "https://www.engc.org.uk/"),
    _dork_spec(1505, "check_ncarb_architect_license_dork", "licenses", "NCARB / ARB Architect License", 'site:ncarb.org OR site:architects-register.org.uk "{q}"', "https://www.ncarb.org/"),
    _dork_spec(1506, "check_arello_real_estate_dork", "licenses", "ARELLO Real Estate Licensees", 'site:arello.com OR site:dre.ca.gov "{q}"', "https://www.arello.com/"),
    _dork_spec(1507, "check_nipr_insurance_license_dork", "licenses", "NIPR / NAIC Insurance Producer", 'site:nipr.com OR site:sbs.naic.org "{q}"', "https://nipr.com/"),
    _dork_spec(1508, "check_nabp_pharmacy_license_dork", "licenses", "NABP / State Pharmacy Boards", 'site:nabp.pharmacy OR site:pharmacy.ca.gov "{q}"', "https://nabp.pharmacy/"),
    _dork_spec(1509, "check_nursys_nursing_license_dork", "licenses", "Nursys Nursing License Verification", 'site:nursys.com "{q}"', "https://www.nursys.com/"),
    _dork_spec(1510, "check_nfa_basic_futures_dork", "licenses", "NFA BASIC Futures & Commodities", 'site:nfa.futures.org/BasicNet "{q}"', "https://www.nfa.futures.org/BasicNet/"),
    _dork_spec(1511, "check_uspto_patent_attorney_roster_dork", "licenses", "USPTO Patent Attorney & Agent Roster", 'site:oedci.uspto.gov/OEDCI "{q}"', "https://oedci.uspto.gov/OEDCI/"),
    _dork_spec(1512, "check_state_pi_security_license_dork", "licenses", "Private Investigator & Security Licenses", 'site:bsis.ca.gov OR site:fdacs.gov "{q}" investigator OR security', "https://www.bsis.ca.gov/"),
    _dork_spec(1513, "check_cslb_contractor_license_dork", "licenses", "State Contractor License Boards", 'site:cslb.ca.gov OR site:myfloridalicense.com "{q}"', "https://www.cslb.ca.gov/"),
    _dork_spec(1514, "check_educator_teacher_cert_dork", "licenses", "State Educator / Teaching Certificates", 'site:ctc.ca.gov OR site:tea.texas.gov "{q}" credential OR certificate', "https://www.ctc.ca.gov/"),
    _dork_spec(1515, "check_notary_public_registry_dork", "licenses", "Notary Public Registries", 'site:notary.sos.ca.gov OR site:dos.ny.gov "{q}" notary', "https://www.nationalnotary.org/"),
    _dork_spec(1516, "check_veterinary_board_license_dork", "licenses", "Veterinary Medical Board Licenses", 'site:aavsb.org OR site:rcvs.org.uk "{q}"', "https://www.rcvs.org.uk/"),
    _dork_spec(1517, "check_acfe_fraud_examiner_dork", "licenses", "ACFE Certified Fraud Examiners", 'site:acfe.com "{q}" CFE', "https://www.acfe.com/"),
    _dork_spec(1518, "check_isc2_isaca_certs_dork", "licenses", "ISC2 / ISACA Security Certifications", 'site:isc2.org OR site:isaca.org "{q}" CISSP OR CISA OR CISM', "https://www.isc2.org/"),
    _dork_spec(1519, "check_martindale_legal_directory_dork", "licenses", "Martindale-Hubbell Legal Directory", 'site:martindale.com "{q}"', "https://www.martindale.com/"),
    _dork_spec(1520, "check_avvo_attorney_directory_dork", "licenses", "Avvo Attorney License Directory", 'site:avvo.com "{q}"', "https://www.avvo.com/"),
)


# =============================================================================
# Dynamic Binding of All 200 check_* Callables
# =============================================================================

BATCH_1321_1520_MODULES: dict[str, Callable[[str], dict[str, Any]]] = {}


def _bind_modules() -> None:
    """Create and bind all 200 distinct check_* functions into globals() and registry."""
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
        BATCH_1321_1520_MODULES[fn_name] = fn


_bind_modules()
BATCH_FUNCTIONS = BATCH_1321_1520_MODULES


def run_batch_1321_1520(
    target_type: str,
    target_value: str,
    limit: int = 12,
) -> list[dict[str, Any]]:
    """Run eligible checks within the original batch limit, excluding search and link probes."""
    tt = (target_type or "").strip().lower()
    tv = _clean_query(target_value)
    if tt not in SUPPORTED_TARGET_TYPES or not tv or limit <= 0:
        return []

    kind_priority = {"json_api": 0, "html": 1, "dork": 2}
    applicable = [
        spec for spec in MODULE_SPECS
        if tt in spec.get("target_types", ())
    ]
    applicable.sort(key=lambda s: (kind_priority.get(s["kind"], 9), s["id"]))
    selected = applicable[:limit]

    results: list[dict[str, Any]] = []
    from core.finding_quality import eligible_spec

    selected = [spec for spec in selected if eligible_spec(spec)]
    if not selected:
        return []
    with ThreadPoolExecutor(max_workers=6) as pool:
        futures = {
            pool.submit(BATCH_1321_1520_MODULES[spec["name"]], tv): spec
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
