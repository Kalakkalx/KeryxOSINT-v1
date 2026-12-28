"""Modules 4121-4420: Global Academic, Scientific, Patent, Library, Cultural & Open-Data Portals.

Covers 300 distinct, privacy-respecting, zero-API-key OSINT checks across:
  - 4121-4220: University institutional repositories & thesis/dissertation archives worldwide
  - 4221-4320: National, regional & municipal open-data portals (CKAN / OpenData / DCAT)
  - 4321-4420: Scientific/preprint/dataset repositories, global museums, historical archives,
               biographical dictionaries & public patent portals

All 300 modules return the normalized MODULE_CONTRACT.md schema:
  {"module": str, "category": str, "found": bool, "identifier": str,
   "url": str | None, "data": dict, "error": str | None}
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import re
from typing import Any, Callable
from urllib.parse import quote

try:
    from modules.free_batch_01 import make_result, safe_get, safe_json
except ImportError:  # pragma: no cover
    from free_batch_01 import make_result, safe_get, safe_json  # type: ignore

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
)

_SUPPORTED_TARGET_TYPES: frozenset[str] = frozenset(
    {"surname", "person", "company", "keyword", "username"}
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


def _probe_json_api(
    module_name: str,
    category: str,
    target_value: str,
    url_template: str,
    *,
    results_path: tuple[Any, ...] = (),
    headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Query a free JSON API endpoint and return normalized MODULE_CONTRACT output."""
    q = _clean_query(target_value)
    if not q:
        return make_result(module_name, category, target_value, found=False, error="Empty query")

    url = _format_url(url_template, q)
    req_headers = {"Accept": "application/json, text/plain, */*"}
    if headers:
        req_headers.update(headers)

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
    """Query DuckDuckGo/Bing via _dork_ddg_bing for a site-scoped OSINT lookup."""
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


# ---------------------------------------------------------------------------
# Declarative Specification of Modules 4121-4420 (300 Distinct OSINT Modules)
# ---------------------------------------------------------------------------
_ACADEMIC_TARGETS = ("person", "surname", "keyword", "company", "username")
_OPENDATA_TARGETS = ("keyword", "company", "person", "surname")
_CULTURAL_TARGETS = ("person", "surname", "keyword", "company", "username")
_PATENT_TARGETS = ("person", "surname", "company", "keyword")


def _dork_spec(
    mid: int,
    name: str,
    category: str,
    domain: str,
    targets: tuple[str, ...],
    extra: str = "",
) -> dict[str, Any]:
    return {
        "id": mid,
        "name": name,
        "category": category,
        "kind": "dork",
        "target_types": targets,
        "priority": 3,
        "domain": domain,
        "extra": extra,
    }


def _html_spec(
    mid: int,
    name: str,
    category: str,
    url: str,
    targets: tuple[str, ...],
    positive: tuple[str, ...] = (),
    not_found: tuple[str, ...] = (),
) -> dict[str, Any]:
    return {
        "id": mid,
        "name": name,
        "category": category,
        "kind": "html",
        "target_types": targets,
        "priority": 2,
        "url": url,
        "positive": positive,
        "not_found": not_found,
    }


def _json_spec(
    mid: int,
    name: str,
    category: str,
    url: str,
    targets: tuple[str, ...],
    results_path: tuple[Any, ...] = (),
) -> dict[str, Any]:
    return {
        "id": mid,
        "name": name,
        "category": category,
        "kind": "json",
        "target_types": targets,
        "priority": 1,
        "url": url,
        "results_path": results_path,
    }


MODULE_SPECS: tuple[dict[str, Any], ...] = (
    # =========================================================================
    # 4121-4220: University Institutional Repositories & Thesis Archives (100)
    # =========================================================================
    _dork_spec(4121, "check_ndltd_theses_archive", "thesis_archive", "ndltd.org", _ACADEMIC_TARGETS),
    _dork_spec(4122, "check_oatd_open_theses", "thesis_archive", "oatd.org", _ACADEMIC_TARGETS),
    _dork_spec(4123, "check_bl_ethos_uk_theses", "thesis_archive", "ethos.bl.uk", _ACADEMIC_TARGETS),
    _dork_spec(4124, "check_dart_europe_theses", "thesis_archive", "dart-europe.org", _ACADEMIC_TARGETS),
    _dork_spec(4125, "check_theses_fr_portal", "thesis_archive", "theses.fr", _ACADEMIC_TARGETS),
    _dork_spec(4126, "check_theses_canada_lac", "thesis_archive", "bac-lac.gc.ca", _ACADEMIC_TARGETS, "thesis"),
    _dork_spec(4127, "check_shodhganga_india_theses", "thesis_archive", "shodhganga.inflibnet.ac.in", _ACADEMIC_TARGETS),
    _dork_spec(4128, "check_trove_australian_theses", "thesis_archive", "trove.nla.gov.au", _ACADEMIC_TARGETS, "thesis"),
    _dork_spec(4129, "check_diva_portal_nordic_theses", "thesis_archive", "diva-portal.org", _ACADEMIC_TARGETS),
    _dork_spec(4130, "check_core_ac_uk_repository", "academic_repository", "core.ac.uk", _ACADEMIC_TARGETS),
    _dork_spec(4131, "check_base_bielefeld_academic", "academic_repository", "base-search.net", _ACADEMIC_TARGETS),
    _dork_spec(4132, "check_openaire_explore_eu", "academic_repository", "explore.openaire.eu", _ACADEMIC_TARGETS),
    _dork_spec(4133, "check_dialnet_unirioja_spain", "academic_repository", "dialnet.unirioja.es", _ACADEMIC_TARGETS),
    _dork_spec(4134, "check_scielo_latin_america", "academic_repository", "scielo.org", _ACADEMIC_TARGETS),
    _dork_spec(4135, "check_redalyc_academic_archive", "academic_repository", "redalyc.org", _ACADEMIC_TARGETS),
    _dork_spec(4136, "check_lareferencia_latam_repo", "academic_repository", "lareferencia.info", _ACADEMIC_TARGETS),
    _dork_spec(4137, "check_narcis_dutch_research", "academic_repository", "narcis.nl", _ACADEMIC_TARGETS),
    _dork_spec(4138, "check_hal_archives_ouvertes", "academic_repository", "hal.science", _ACADEMIC_TARGETS),
    _dork_spec(4139, "check_mit_dspace_repository", "university_repository", "dspace.mit.edu", _ACADEMIC_TARGETS),
    _dork_spec(4140, "check_harvard_dash_repository", "university_repository", "dash.harvard.edu", _ACADEMIC_TARGETS),
    _dork_spec(4141, "check_stanford_sdr_purl", "university_repository", "purl.stanford.edu", _ACADEMIC_TARGETS),
    _dork_spec(4142, "check_yale_elischolar_repo", "university_repository", "elischolar.library.yale.edu", _ACADEMIC_TARGETS),
    _dork_spec(4143, "check_princeton_dataspace_repo", "university_repository", "dataspace.princeton.edu", _ACADEMIC_TARGETS),
    _dork_spec(4144, "check_columbia_academic_commons", "university_repository", "academiccommons.columbia.edu", _ACADEMIC_TARGETS),
    _dork_spec(4145, "check_cornell_ecommons_repo", "university_repository", "ecommons.cornell.edu", _ACADEMIC_TARGETS),
    _dork_spec(4146, "check_uc_escholarship_repo", "university_repository", "escholarship.org", _ACADEMIC_TARGETS),
    _dork_spec(4147, "check_caltech_thesis_archive", "university_repository", "thesis.library.caltech.edu", _ACADEMIC_TARGETS),
    _dork_spec(4148, "check_umich_deepblue_repo", "university_repository", "deepblue.lib.umich.edu", _ACADEMIC_TARGETS),
    _dork_spec(4149, "check_uchicago_knowledge_repo", "university_repository", "knowledge.uchicago.edu", _ACADEMIC_TARGETS),
    _dork_spec(4150, "check_upenn_scholarlycommons", "university_repository", "repository.upenn.edu", _ACADEMIC_TARGETS),
    _dork_spec(4151, "check_nyu_faculty_archive", "university_repository", "archive.nyu.edu", _ACADEMIC_TARGETS),
    _dork_spec(4152, "check_duke_dukespace_repo", "university_repository", "dukespace.lib.duke.edu", _ACADEMIC_TARGETS),
    _dork_spec(4153, "check_utexas_scholarworks", "university_repository", "repositories.lib.utexas.edu", _ACADEMIC_TARGETS),
    _dork_spec(4154, "check_uw_researchworks_repo", "university_repository", "digital.lib.washington.edu", _ACADEMIC_TARGETS),
    _dork_spec(4155, "check_uiuc_ideals_repository", "university_repository", "ideals.illinois.edu", _ACADEMIC_TARGETS),
    _dork_spec(4156, "check_gatech_smartech_repo", "university_repository", "smartech.gatech.edu", _ACADEMIC_TARGETS),
    _dork_spec(4157, "check_cmu_kilthub_repository", "university_repository", "kilthub.cmu.edu", _ACADEMIC_TARGETS),
    _dork_spec(4158, "check_jhu_jscholarship_repo", "university_repository", "jscholarship.library.jhu.edu", _ACADEMIC_TARGETS),
    _dork_spec(4159, "check_mcgill_escholarship_repo", "university_repository", "escholarship.mcgill.ca", _ACADEMIC_TARGETS),
    _dork_spec(4160, "check_utoronto_tspace_repo", "university_repository", "tspace.library.utoronto.ca", _ACADEMIC_TARGETS),
    _dork_spec(4161, "check_ubc_circle_repository", "university_repository", "open.library.ubc.ca", _ACADEMIC_TARGETS),
    _dork_spec(4162, "check_waterloo_uwspace_repo", "university_repository", "uwspace.uwaterloo.ca", _ACADEMIC_TARGETS),
    _dork_spec(4163, "check_oxford_ora_repository", "university_repository", "ora.ox.ac.uk", _ACADEMIC_TARGETS),
    _dork_spec(4164, "check_cambridge_apollo_repo", "university_repository", "repository.cam.ac.uk", _ACADEMIC_TARGETS),
    _dork_spec(4165, "check_imperial_spiral_repo", "university_repository", "spiral.imperial.ac.uk", _ACADEMIC_TARGETS),
    _dork_spec(4166, "check_ucl_discovery_repo", "university_repository", "discovery.ucl.ac.uk", _ACADEMIC_TARGETS),
    _dork_spec(4167, "check_edinburgh_era_repo", "university_repository", "era.ed.ac.uk", _ACADEMIC_TARGETS),
    _dork_spec(4168, "check_manchester_pure_repo", "university_repository", "pure.manchester.ac.uk", _ACADEMIC_TARGETS),
    _dork_spec(4169, "check_lse_research_online", "university_repository", "eprints.lse.ac.uk", _ACADEMIC_TARGETS),
    _dork_spec(4170, "check_eth_zurich_research_col", "university_repository", "research-collection.ethz.ch", _ACADEMIC_TARGETS),
    _dork_spec(4171, "check_epfl_infoscience_repo", "university_repository", "infoscience.epfl.ch", _ACADEMIC_TARGETS),
    _dork_spec(4172, "check_tudelft_repository", "university_repository", "repository.tudelft.nl", _ACADEMIC_TARGETS),
    _dork_spec(4173, "check_leiden_scholarly_pubs", "university_repository", "scholarlypublications.universiteitleiden.nl", _ACADEMIC_TARGETS),
    _dork_spec(4174, "check_utrecht_dspace_repo", "university_repository", "dspace.library.uu.nl", _ACADEMIC_TARGETS),
    _dork_spec(4175, "check_kuleuven_lirias_repo", "university_repository", "lirias.kuleuven.be", _ACADEMIC_TARGETS),
    _dork_spec(4176, "check_ghent_biblio_repository", "university_repository", "biblio.ugent.be", _ACADEMIC_TARGETS),
    _dork_spec(4177, "check_sorbonne_hal_repository", "university_repository", "hal.sorbonne-universite.fr", _ACADEMIC_TARGETS),
    _dork_spec(4178, "check_uppsala_diva_repository", "university_repository", "uu.diva-portal.org", _ACADEMIC_TARGETS),
    _dork_spec(4179, "check_lund_lucris_research", "university_repository", "portal.research.lu.se", _ACADEMIC_TARGETS),
    _dork_spec(4180, "check_kth_diva_repository", "university_repository", "kth.diva-portal.org", _ACADEMIC_TARGETS),
    _dork_spec(4181, "check_chalmers_research_repo", "university_repository", "research.chalmers.se", _ACADEMIC_TARGETS),
    _dork_spec(4182, "check_helsinki_helda_repo", "university_repository", "helda.helsinki.fi", _ACADEMIC_TARGETS),
    _dork_spec(4183, "check_oslo_duo_repository", "university_repository", "duo.uio.no", _ACADEMIC_TARGETS),
    _dork_spec(4184, "check_copenhagen_curis_repo", "university_repository", "curis.ku.dk", _ACADEMIC_TARGETS),
    _dork_spec(4185, "check_dtu_orbit_repository", "university_repository", "orbit.dtu.dk", _ACADEMIC_TARGETS),
    _dork_spec(4186, "check_lmu_munich_edoc_repo", "university_repository", "edoc.ub.uni-muenchen.de", _ACADEMIC_TARGETS),
    _dork_spec(4187, "check_tum_mediatum_repo", "university_repository", "mediatum.ub.tum.de", _ACADEMIC_TARGETS),
    _dork_spec(4188, "check_heidelberg_heidok_repo", "university_repository", "archiv.ub.uni-heidelberg.de", _ACADEMIC_TARGETS),
    _dork_spec(4189, "check_humboldt_edoc_repo", "university_repository", "edoc.hu-berlin.de", _ACADEMIC_TARGETS),
    _dork_spec(4190, "check_bologna_amsacta_repo", "university_repository", "amsacta.unibo.it", _ACADEMIC_TARGETS),
    _dork_spec(4191, "check_padua_research_archive", "university_repository", "research.unipd.it", _ACADEMIC_TARGETS),
    _dork_spec(4192, "check_sapienza_iris_repo", "university_repository", "iris.uniroma1.it", _ACADEMIC_TARGETS),
    _dork_spec(4193, "check_csic_digital_spain", "university_repository", "digital.csic.es", _ACADEMIC_TARGETS),
    _dork_spec(4194, "check_barcelona_diposit_repo", "university_repository", "diposit.ub.edu", _ACADEMIC_TARGETS),
    _dork_spec(4195, "check_ucm_madrid_eprints", "university_repository", "eprints.ucm.es", _ACADEMIC_TARGETS),
    _dork_spec(4196, "check_warsaw_uw_repository", "university_repository", "depotuw.ceon.pl", _ACADEMIC_TARGETS),
    _dork_spec(4197, "check_charles_univ_dspace", "university_repository", "dspace.cuni.cz", _ACADEMIC_TARGETS),
    _dork_spec(4198, "check_vienna_phaidra_repo", "university_repository", "phaidra.univie.ac.at", _ACADEMIC_TARGETS),
    _dork_spec(4199, "check_tokyo_univ_repository", "university_repository", "repository.dl.itc.u-tokyo.ac.jp", _ACADEMIC_TARGETS),
    _dork_spec(4200, "check_kyoto_kurenai_repo", "university_repository", "repository.kulib.kyoto-u.ac.jp", _ACADEMIC_TARGETS),
    _dork_spec(4201, "check_osaka_ouka_repository", "university_repository", "ir.library.osaka-u.ac.jp", _ACADEMIC_TARGETS),
    _dork_spec(4202, "check_tohoku_tour_repository", "university_repository", "tohoku.repo.nii.ac.jp", _ACADEMIC_TARGETS),
    _dork_spec(4203, "check_nus_scholarbank_repo", "university_repository", "scholarbank.nus.edu.sg", _ACADEMIC_TARGETS),
    _dork_spec(4204, "check_ntu_dr_ntu_repository", "university_repository", "dr.ntu.edu.sg", _ACADEMIC_TARGETS),
    _dork_spec(4205, "check_hku_scholars_hub", "university_repository", "hub.hku.hk", _ACADEMIC_TARGETS),
    _dork_spec(4206, "check_cuhk_research_portal", "university_repository", "researchportal.cuhk.edu.hk", _ACADEMIC_TARGETS),
    _dork_spec(4207, "check_snu_s_space_repository", "university_repository", "s-space.snu.ac.kr", _ACADEMIC_TARGETS),
    _dork_spec(4208, "check_kaist_koasas_repo", "university_repository", "koasas.kaist.ac.kr", _ACADEMIC_TARGETS),
    _dork_spec(4209, "check_anu_open_research", "university_repository", "openresearch-repository.anu.edu.au", _ACADEMIC_TARGETS),
    _dork_spec(4210, "check_melbourne_minerva_access", "university_repository", "minerva-access.unimelb.edu.au", _ACADEMIC_TARGETS),
    _dork_spec(4211, "check_sydney_ses_repository", "university_repository", "ses.library.usyd.edu.au", _ACADEMIC_TARGETS),
    _dork_spec(4212, "check_uq_espace_repository", "university_repository", "espace.library.uq.edu.au", _ACADEMIC_TARGETS),
    _dork_spec(4213, "check_unsw_unsworks_repo", "university_repository", "unsworks.unsw.edu.au", _ACADEMIC_TARGETS),
    _dork_spec(4214, "check_auckland_researchspace", "university_repository", "researchspace.auckland.ac.nz", _ACADEMIC_TARGETS),
    _dork_spec(4215, "check_usp_brazil_teses_repo", "university_repository", "teses.usp.br", _ACADEMIC_TARGETS),
    _dork_spec(4216, "check_unam_tesiunam_mexico", "university_repository", "tesiunam.dgb.unam.mx", _ACADEMIC_TARGETS),
    _dork_spec(4217, "check_uba_argentina_repo", "university_repository", "repositoriouba.sisbi.uba.ar", _ACADEMIC_TARGETS),
    _dork_spec(4218, "check_uct_openuct_south_africa", "university_repository", "open.uct.ac.za", _ACADEMIC_TARGETS),
    _dork_spec(4219, "check_stellenbosch_sunscholar", "university_repository", "scholar.sun.ac.za", _ACADEMIC_TARGETS),
    _dork_spec(4220, "check_pretoria_upspace_repo", "university_repository", "repository.up.ac.za", _ACADEMIC_TARGETS),

    # =========================================================================
    # 4221-4320: National, Regional & Municipal Open-Data Portals (100)
    # =========================================================================
    _json_spec(4221, "check_us_data_gov_ckan_api", "national_opendata",
               "https://catalog.data.gov/api/3/action/package_search?q={q}&rows=5",
               _OPENDATA_TARGETS, results_path=("result", "results")),
    _json_spec(4222, "check_uk_data_gov_ckan_api", "national_opendata",
               "https://data.gov.uk/api/action/package_search?q={q}&rows=5",
               _OPENDATA_TARGETS, results_path=("result", "results")),
    _json_spec(4223, "check_canada_open_data_ckan_api", "national_opendata",
               "https://open.canada.ca/data/api/3/action/package_search?q={q}&rows=5",
               _OPENDATA_TARGETS, results_path=("result", "results")),
    _json_spec(4224, "check_australia_data_gov_ckan_api", "national_opendata",
               "https://data.gov.au/data/api/3/action/package_search?q={q}&rows=5",
               _OPENDATA_TARGETS, results_path=("result", "results")),
    _json_spec(4225, "check_nz_data_govt_ckan_api", "national_opendata",
               "https://catalogue.data.govt.nz/api/3/action/package_search?q={q}&rows=5",
               _OPENDATA_TARGETS, results_path=("result", "results")),
    _json_spec(4226, "check_ireland_data_gov_ckan_api", "national_opendata",
               "https://data.gov.ie/api/3/action/package_search?q={q}&rows=5",
               _OPENDATA_TARGETS, results_path=("result", "results")),
    _json_spec(4227, "check_france_data_gouv_api", "national_opendata",
               "https://www.data.gouv.fr/api/1/datasets/?q={q}&page_size=5",
               _OPENDATA_TARGETS, results_path=("data",)),
    _json_spec(4228, "check_germany_govdata_ckan_api", "national_opendata",
               "https://www.govdata.de/ckan/api/3/action/package_search?q={q}&rows=5",
               _OPENDATA_TARGETS, results_path=("result", "results")),
    _json_spec(4229, "check_netherlands_data_overheid_api", "national_opendata",
               "https://data.overheid.nl/data/api/3/action/package_search?q={q}&rows=5",
               _OPENDATA_TARGETS, results_path=("result", "results")),
    _json_spec(4230, "check_austria_data_gv_ckan_api", "national_opendata",
               "https://www.data.gv.at/katalog/api/3/action/package_search?q={q}&rows=5",
               _OPENDATA_TARGETS, results_path=("result", "results")),
    _json_spec(4231, "check_switzerland_opendata_ckan_api", "national_opendata",
               "https://opendata.swiss/api/3/action/package_search?q={q}&rows=5",
               _OPENDATA_TARGETS, results_path=("result", "results")),
    _json_spec(4232, "check_eu_data_europa_search_api", "regional_opendata",
               "https://data.europa.eu/api/hub/search/search?q={q}&filter=dataset&limit=5",
               _OPENDATA_TARGETS, results_path=("result", "results")),
    _json_spec(4233, "check_argentina_datos_gob_ckan_api", "national_opendata",
               "https://datos.gob.ar/api/3/action/package_search?q={q}&rows=5",
               _OPENDATA_TARGETS, results_path=("result", "results")),
    _json_spec(4234, "check_finland_avoindata_ckan_api", "national_opendata",
               "https://www.avoindata.fi/data/api/3/action/package_search?q={q}&rows=5",
               _OPENDATA_TARGETS, results_path=("result", "results")),
    _json_spec(4235, "check_poland_dane_gov_api", "national_opendata",
               "https://api.dane.gov.pl/1.4/search?q={q}&per_page=5",
               _OPENDATA_TARGETS, results_path=("data",)),
    _json_spec(4236, "check_romania_data_gov_ckan_api", "national_opendata",
               "https://data.gov.ro/api/3/action/package_search?q={q}&rows=5",
               _OPENDATA_TARGETS, results_path=("result", "results")),
    _json_spec(4237, "check_hdx_humanitarian_data_api", "global_opendata",
               "https://data.humdata.org/api/3/action/package_search?q={q}&rows=5",
               _OPENDATA_TARGETS, results_path=("result", "results")),
    _json_spec(4238, "check_worldbank_documents_api", "global_opendata",
               "https://search.worldbank.org/api/v2/wds?format=json&qterm={q}&rows=5",
               _OPENDATA_TARGETS, results_path=("documents",)),
    _dork_spec(4239, "check_india_data_gov_portal", "national_opendata", "data.gov.in", _OPENDATA_TARGETS),
    _dork_spec(4240, "check_singapore_data_gov_portal", "national_opendata", "data.gov.sg", _OPENDATA_TARGETS),
    _dork_spec(4241, "check_spain_datos_gob_portal", "national_opendata", "datos.gob.es", _OPENDATA_TARGETS),
    _dork_spec(4242, "check_italy_dati_gov_portal", "national_opendata", "dati.gov.it", _OPENDATA_TARGETS),
    _dork_spec(4243, "check_belgium_data_gov_portal", "national_opendata", "data.gov.be", _OPENDATA_TARGETS),
    _dork_spec(4244, "check_portugal_dados_gov_portal", "national_opendata", "dados.gov.pt", _OPENDATA_TARGETS),
    _dork_spec(4245, "check_norway_data_norge_portal", "national_opendata", "data.norge.no", _OPENDATA_TARGETS),
    _dork_spec(4246, "check_sweden_dataportal_se", "national_opendata", "dataportal.se", _OPENDATA_TARGETS),
    _dork_spec(4247, "check_denmark_opendata_dk", "national_opendata", "opendata.dk", _OPENDATA_TARGETS),
    _dork_spec(4248, "check_estonia_avaandmed_portal", "national_opendata", "avaandmed.eesti.ee", _OPENDATA_TARGETS),
    _dork_spec(4249, "check_latvia_data_gov_portal", "national_opendata", "data.gov.lv", _OPENDATA_TARGETS),
    _dork_spec(4250, "check_lithuania_data_gov_portal", "national_opendata", "data.gov.lt", _OPENDATA_TARGETS),
    _dork_spec(4251, "check_czechia_data_gov_portal", "national_opendata", "data.gov.cz", _OPENDATA_TARGETS),
    _dork_spec(4252, "check_slovakia_data_gov_portal", "national_opendata", "data.gov.sk", _OPENDATA_TARGETS),
    _dork_spec(4253, "check_slovenia_podatki_gov", "national_opendata", "podatki.gov.si", _OPENDATA_TARGETS),
    _dork_spec(4254, "check_croatia_data_gov_portal", "national_opendata", "data.gov.hr", _OPENDATA_TARGETS),
    _dork_spec(4255, "check_bulgaria_data_egov_portal", "national_opendata", "data.egov.bg", _OPENDATA_TARGETS),
    _dork_spec(4256, "check_greece_data_gov_portal", "national_opendata", "data.gov.gr", _OPENDATA_TARGETS),
    _dork_spec(4257, "check_ukraine_data_gov_portal", "national_opendata", "data.gov.ua", _OPENDATA_TARGETS),
    _dork_spec(4258, "check_israel_data_gov_portal", "national_opendata", "data.gov.il", _OPENDATA_TARGETS),
    _dork_spec(4259, "check_japan_data_go_portal", "national_opendata", "data.go.jp", _OPENDATA_TARGETS),
    _dork_spec(4260, "check_korea_data_go_portal", "national_opendata", "data.go.kr", _OPENDATA_TARGETS),
    _dork_spec(4261, "check_taiwan_data_gov_portal", "national_opendata", "data.gov.tw", _OPENDATA_TARGETS),
    _dork_spec(4262, "check_hongkong_data_gov_portal", "national_opendata", "data.gov.hk", _OPENDATA_TARGETS),
    _dork_spec(4263, "check_malaysia_data_gov_portal", "national_opendata", "data.gov.my", _OPENDATA_TARGETS),
    _dork_spec(4264, "check_indonesia_data_go_portal", "national_opendata", "data.go.id", _OPENDATA_TARGETS),
    _dork_spec(4265, "check_thailand_data_go_portal", "national_opendata", "data.go.th", _OPENDATA_TARGETS),
    _dork_spec(4266, "check_philippines_data_gov_portal", "national_opendata", "data.gov.ph", _OPENDATA_TARGETS),
    _dork_spec(4267, "check_brazil_dados_gov_portal", "national_opendata", "dados.gov.br", _OPENDATA_TARGETS),
    _dork_spec(4268, "check_mexico_datos_gob_portal", "national_opendata", "datos.gob.mx", _OPENDATA_TARGETS),
    _dork_spec(4269, "check_colombia_datos_gov_portal", "national_opendata", "datos.gov.co", _OPENDATA_TARGETS),
    _dork_spec(4270, "check_chile_datos_gob_portal", "national_opendata", "datos.gob.cl", _OPENDATA_TARGETS),
    _dork_spec(4271, "check_peru_datosabiertos_gob", "national_opendata", "datosabiertos.gob.pe", _OPENDATA_TARGETS),
    _dork_spec(4272, "check_uruguay_catalogodatos_gub", "national_opendata", "catalogodatos.gub.uy", _OPENDATA_TARGETS),
    _dork_spec(4273, "check_kenya_opendata_go_portal", "national_opendata", "opendata.go.ke", _OPENDATA_TARGETS),
    _dork_spec(4274, "check_south_africa_data_gov", "national_opendata", "data.gov.za", _OPENDATA_TARGETS),
    _dork_spec(4275, "check_ghana_data_gov_portal", "national_opendata", "data.gov.gh", _OPENDATA_TARGETS),
    _dork_spec(4276, "check_morocco_data_gov_portal", "national_opendata", "data.gov.ma", _OPENDATA_TARGETS),
    _dork_spec(4277, "check_tunisia_data_gov_portal", "national_opendata", "data.gov.tn", _OPENDATA_TARGETS),
    _dork_spec(4278, "check_uae_bayanat_data_portal", "national_opendata", "bayanat.ae", _OPENDATA_TARGETS),
    _dork_spec(4279, "check_saudi_data_gov_portal", "national_opendata", "data.gov.sa", _OPENDATA_TARGETS),
    _dork_spec(4280, "check_qatar_data_gov_portal", "national_opendata", "data.gov.qa", _OPENDATA_TARGETS),
    _dork_spec(4281, "check_nyc_opendata_portal", "municipal_opendata", "opendata.cityofnewyork.us", _OPENDATA_TARGETS),
    _dork_spec(4282, "check_sf_datasf_opendata", "municipal_opendata", "data.sfgov.org", _OPENDATA_TARGETS),
    _dork_spec(4283, "check_chicago_data_portal", "municipal_opendata", "data.cityofchicago.org", _OPENDATA_TARGETS),
    _dork_spec(4284, "check_los_angeles_data_portal", "municipal_opendata", "data.lacity.org", _OPENDATA_TARGETS),
    _dork_spec(4285, "check_seattle_data_portal", "municipal_opendata", "data.seattle.gov", _OPENDATA_TARGETS),
    _dork_spec(4286, "check_boston_analyze_data", "municipal_opendata", "data.boston.gov", _OPENDATA_TARGETS),
    _dork_spec(4287, "check_austin_texas_data_portal", "municipal_opendata", "data.austintexas.gov", _OPENDATA_TARGETS),
    _dork_spec(4288, "check_california_state_data", "regional_opendata", "data.ca.gov", _OPENDATA_TARGETS),
    _dork_spec(4289, "check_new_york_state_data", "regional_opendata", "data.ny.gov", _OPENDATA_TARGETS),
    _dork_spec(4290, "check_texas_state_opendata", "regional_opendata", "data.texas.gov", _OPENDATA_TARGETS),
    _dork_spec(4291, "check_london_datastore_portal", "municipal_opendata", "data.london.gov.uk", _OPENDATA_TARGETS),
    _dork_spec(4292, "check_paris_opendata_portal", "municipal_opendata", "opendata.paris.fr", _OPENDATA_TARGETS),
    _dork_spec(4293, "check_berlin_daten_portal", "municipal_opendata", "daten.berlin.de", _OPENDATA_TARGETS),
    _dork_spec(4294, "check_vienna_data_gv_portal", "municipal_opendata", "data.wien.gv.at", _OPENDATA_TARGETS),
    _dork_spec(4295, "check_zurich_stadt_opendata", "municipal_opendata", "data.stadt-zuerich.ch", _OPENDATA_TARGETS),
    _dork_spec(4296, "check_toronto_open_data", "municipal_opendata", "open.toronto.ca", _OPENDATA_TARGETS),
    _dork_spec(4297, "check_vancouver_opendata", "municipal_opendata", "opendata.vancouver.ca", _OPENDATA_TARGETS),
    _dork_spec(4298, "check_montreal_donnees_ouvertes", "municipal_opendata", "donnees.montreal.ca", _OPENDATA_TARGETS),
    _dork_spec(4299, "check_melbourne_data_portal", "municipal_opendata", "data.melbourne.vic.gov.au", _OPENDATA_TARGETS),
    _dork_spec(4300, "check_tokyo_opendata_catalog", "municipal_opendata", "portal.data.metro.tokyo.lg.jp", _OPENDATA_TARGETS),
    _dork_spec(4301, "check_un_data_portal", "global_opendata", "data.un.org", _OPENDATA_TARGETS),
    _dork_spec(4302, "check_who_global_health_data", "global_opendata", "data.who.int", _OPENDATA_TARGETS),
    _dork_spec(4303, "check_oecd_data_portal", "global_opendata", "data.oecd.org", _OPENDATA_TARGETS),
    _dork_spec(4304, "check_imf_data_portal", "global_opendata", "data.imf.org", _OPENDATA_TARGETS),
    _dork_spec(4305, "check_fao_faostat_data", "global_opendata", "fao.org/faostat", _OPENDATA_TARGETS),
    _dork_spec(4306, "check_unesco_uis_data", "global_opendata", "uis.unesco.org", _OPENDATA_TARGETS),
    _dork_spec(4307, "check_unicef_data_portal", "global_opendata", "data.unicef.org", _OPENDATA_TARGETS),
    _dork_spec(4308, "check_unhcr_refugee_data", "global_opendata", "data.unhcr.org", _OPENDATA_TARGETS),
    _dork_spec(4309, "check_eurostat_eu_statistics", "regional_opendata", "ec.europa.eu/eurostat", _OPENDATA_TARGETS),
    _dork_spec(4310, "check_ilo_ilostat_labour_data", "global_opendata", "ilostat.ilo.org", _OPENDATA_TARGETS),
    _dork_spec(4311, "check_nasa_open_data_portal", "global_opendata", "data.nasa.gov", _OPENDATA_TARGETS),
    _dork_spec(4312, "check_noaa_climate_data_online", "global_opendata", "ncei.noaa.gov", _OPENDATA_TARGETS),
    _dork_spec(4313, "check_usgs_sciencebase_catalog", "global_opendata", "sciencebase.gov", _OPENDATA_TARGETS),
    _dork_spec(4314, "check_epa_envirofacts_data", "national_opendata", "epa.gov/enviro", _OPENDATA_TARGETS),
    _dork_spec(4315, "check_cdc_data_portal", "national_opendata", "data.cdc.gov", _OPENDATA_TARGETS),
    _dork_spec(4316, "check_cms_healthcare_data", "national_opendata", "data.cms.gov", _OPENDATA_TARGETS),
    _dork_spec(4317, "check_us_transportation_data", "national_opendata", "data.transportation.gov", _OPENDATA_TARGETS),
    _dork_spec(4318, "check_uk_ons_open_data", "national_opendata", "ons.gov.uk", _OPENDATA_TARGETS, "dataset"),
    _dork_spec(4319, "check_adb_asian_dev_data", "regional_opendata", "data.adb.org", _OPENDATA_TARGETS),
    _dork_spec(4320, "check_iadb_latin_america_data", "regional_opendata", "data.iadb.org", _OPENDATA_TARGETS),

    # =========================================================================
    # 4321-4420: Preprints, Datasets, Museums, Archives, Biographies & Patents (100)
    # =========================================================================
    _json_spec(4321, "check_zenodo_open_research_api", "dataset_repository",
               "https://zenodo.org/api/records?q={q}&size=5",
               _ACADEMIC_TARGETS, results_path=("hits", "hits")),
    _json_spec(4322, "check_harvard_dataverse_api", "dataset_repository",
               "https://dataverse.harvard.edu/api/search?q={q}&per_page=5",
               _ACADEMIC_TARGETS, results_path=("data", "items")),
    _json_spec(4323, "check_dryad_dataset_api", "dataset_repository",
               "https://datadryad.org/api/v2/search?q={q}",
               _ACADEMIC_TARGETS, results_path=("_embedded", "stash:datasets")),
    _json_spec(4324, "check_figshare_articles_api", "dataset_repository",
               "https://api.figshare.com/v2/articles?search_for={q}&page_size=5",
               _ACADEMIC_TARGETS),
    _json_spec(4325, "check_openalex_works_api", "scientific_literature",
               "https://api.openalex.org/works?search={q}&per-page=5",
               _ACADEMIC_TARGETS, results_path=("results",)),
    _json_spec(4326, "check_crossref_works_api", "scientific_literature",
               "https://api.crossref.org/works?query={q}&rows=5",
               _ACADEMIC_TARGETS, results_path=("message", "items")),
    _json_spec(4327, "check_europepmc_research_api", "scientific_literature",
               "https://www.ebi.ac.uk/europepmc/webservices/rest/search?query={q}&format=json&pageSize=5",
               _ACADEMIC_TARGETS, results_path=("resultList", "result")),
    _json_spec(4328, "check_pubmed_ncbi_esearch_api", "scientific_literature",
               "https://eutils.ncbi.nlm.nih.gov/entrez/eutils/esearch.fcgi?db=pubmed&term={q}&retmode=json&retmax=5",
               _ACADEMIC_TARGETS, results_path=("esearchresult", "idlist")),
    _json_spec(4329, "check_inspirehep_physics_api", "scientific_literature",
               "https://inspirehep.net/api/literature?q={q}&size=5",
               _ACADEMIC_TARGETS, results_path=("hits", "hits")),
    _json_spec(4330, "check_dblp_cs_bibliography_api", "scientific_literature",
               "https://dblp.org/search/publ/api?q={q}&format=json&h=5",
               _ACADEMIC_TARGETS, results_path=("result", "hits", "hit")),
    _json_spec(4331, "check_hal_fr_json_api", "scientific_literature",
               "https://api.archives-ouvertes.fr/search/?q={q}&wt=json&rows=5",
               _ACADEMIC_TARGETS, results_path=("response", "docs")),
    _json_spec(4332, "check_nsf_awards_json_api", "research_grants",
               "https://api.nsf.gov/services/v1/awards.json?keyword={q}",
               _ACADEMIC_TARGETS, results_path=("response", "award")),
    _json_spec(4333, "check_osf_open_science_nodes_api", "dataset_repository",
               "https://api.osf.io/v2/nodes/?filter[title]={q}",
               _ACADEMIC_TARGETS, results_path=("data",)),
    _json_spec(4334, "check_met_museum_collection_api", "museum_collection",
               "https://collectionapi.metmuseum.org/public/collection/v1/search?q={q}",
               _CULTURAL_TARGETS, results_path=("objectIDs",)),
    _json_spec(4335, "check_artic_chicago_artworks_api", "museum_collection",
               "https://api.artic.edu/api/v1/artworks/search?q={q}&limit=5",
               _CULTURAL_TARGETS, results_path=("data",)),
    _json_spec(4336, "check_cleveland_museum_art_api", "museum_collection",
               "https://openaccess-api.clevelandart.org/api/artworks/?q={q}&limit=5",
               _CULTURAL_TARGETS, results_path=("data",)),
    _json_spec(4337, "check_vam_london_objects_api", "museum_collection",
               "https://api.vam.ac.uk/v2/objects/search?q={q}&page_size=5",
               _CULTURAL_TARGETS, results_path=("records",)),
    _json_spec(4338, "check_wikimedia_commons_search_api", "cultural_archive",
               "https://commons.wikimedia.org/w/api.php?action=query&list=search&srsearch={q}&srlimit=5&format=json",
               _CULTURAL_TARGETS, results_path=("query", "search")),
    _json_spec(4339, "check_wikidata_entities_search_api", "biographical_graph",
               "https://www.wikidata.org/w/api.php?action=wbsearchentities&search={q}&language=en&limit=5&format=json",
               _CULTURAL_TARGETS, results_path=("search",)),
    _json_spec(4340, "check_internet_archive_search_api", "cultural_archive",
               "https://archive.org/advancedsearch.php?q={q}&output=json&rows=5",
               _CULTURAL_TARGETS, results_path=("response", "docs")),
    _json_spec(4341, "check_openlibrary_books_search_api", "library_catalog",
               "https://openlibrary.org/search.json?q={q}&limit=5",
               _CULTURAL_TARGETS, results_path=("docs",)),
    _json_spec(4342, "check_loc_gov_search_json_api", "library_catalog",
               "https://www.loc.gov/search/?q={q}&fo=json&c=5",
               _CULTURAL_TARGETS, results_path=("results",)),
    _json_spec(4343, "check_chronicling_america_news_api", "historical_archive",
               "https://chroniclingamerica.loc.gov/search/pages/results/?andtext={q}&format=json",
               _CULTURAL_TARGETS, results_path=("items",)),
    _json_spec(4344, "check_gutendex_gutenberg_books_api", "library_catalog",
               "https://gutendex.com/books/?search={q}",
               _CULTURAL_TARGETS, results_path=("results",)),
    _json_spec(4345, "check_nobelprize_laureates_api", "biographical_dictionary",
               "https://api.nobelprize.org/2.1/laureates?name={q}",
               _CULTURAL_TARGETS, results_path=("laureates",)),
    _dork_spec(4346, "check_biorxiv_preprints", "preprint_archive", "biorxiv.org", _ACADEMIC_TARGETS),
    _dork_spec(4347, "check_medrxiv_preprints", "preprint_archive", "medrxiv.org", _ACADEMIC_TARGETS),
    _dork_spec(4348, "check_chemrxiv_preprints", "preprint_archive", "chemrxiv.org", _ACADEMIC_TARGETS),
    _dork_spec(4349, "check_psyarxiv_preprints", "preprint_archive", "psyarxiv.com", _ACADEMIC_TARGETS),
    _dork_spec(4350, "check_socarxiv_preprints", "preprint_archive", "osf.io/preprints/socarxiv", _ACADEMIC_TARGETS),
    _dork_spec(4351, "check_ssrn_elsevier_preprints", "preprint_archive", "papers.ssrn.com", _ACADEMIC_TARGETS),
    _dork_spec(4352, "check_eartharxiv_preprints", "preprint_archive", "eartharxiv.org", _ACADEMIC_TARGETS),
    _dork_spec(4353, "check_engrxiv_engineering_preprints", "preprint_archive", "engrxiv.org", _ACADEMIC_TARGETS),
    _dork_spec(4354, "check_techrxiv_ieee_preprints", "preprint_archive", "techrxiv.org", _ACADEMIC_TARGETS),
    _dork_spec(4355, "check_preprints_org_mdpi", "preprint_archive", "preprints.org", _ACADEMIC_TARGETS),
    _dork_spec(4356, "check_research_square_preprints", "preprint_archive", "researchsquare.com", _ACADEMIC_TARGETS),
    _dork_spec(4357, "check_mendeley_data_repository", "dataset_repository", "data.mendeley.com", _ACADEMIC_TARGETS),
    _dork_spec(4358, "check_pangaea_earth_datasets", "dataset_repository", "pangaea.de", _ACADEMIC_TARGETS),
    _dork_spec(4359, "check_gigadb_genomic_datasets", "dataset_repository", "gigadb.org", _ACADEMIC_TARGETS),
    _dork_spec(4360, "check_codeocean_compute_capsules", "dataset_repository", "codeocean.com", _ACADEMIC_TARGETS),
    _dork_spec(4361, "check_protocols_io_methods", "scientific_literature", "protocols.io", _ACADEMIC_TARGETS),
    _dork_spec(4362, "check_nasa_ads_astrophysics", "scientific_literature", "ui.adsabs.harvard.edu", _ACADEMIC_TARGETS),
    _dork_spec(4363, "check_cordis_eu_research_projects", "research_grants", "cordis.europa.eu", _ACADEMIC_TARGETS),
    _dork_spec(4364, "check_nih_reporter_grants", "research_grants", "reporter.nih.gov", _ACADEMIC_TARGETS),
    _dork_spec(4365, "check_ukri_gtr_research_grants", "research_grants", "gtr.ukri.org", _ACADEMIC_TARGETS),
    _dork_spec(4366, "check_europeana_cultural_heritage", "cultural_archive", "europeana.eu", _CULTURAL_TARGETS),
    _dork_spec(4367, "check_dpla_digital_public_library", "cultural_archive", "dp.la", _CULTURAL_TARGETS),
    _dork_spec(4368, "check_smithsonian_collections", "museum_collection", "collections.si.edu", _CULTURAL_TARGETS),
    _dork_spec(4369, "check_british_museum_collection", "museum_collection", "britishmuseum.org/collection", _CULTURAL_TARGETS),
    _dork_spec(4370, "check_louvre_collections_archive", "museum_collection", "collections.louvre.fr", _CULTURAL_TARGETS),
    _dork_spec(4371, "check_rijksmuseum_collections", "museum_collection", "rijksmuseum.nl", _CULTURAL_TARGETS),
    _dork_spec(4372, "check_prado_museum_collection", "museum_collection", "museodelprado.es", _CULTURAL_TARGETS),
    _dork_spec(4373, "check_tate_uk_art_collection", "museum_collection", "tate.org.uk", _CULTURAL_TARGETS),
    _dork_spec(4374, "check_moma_ny_collection", "museum_collection", "moma.org", _CULTURAL_TARGETS),
    _dork_spec(4375, "check_getty_museum_collection", "museum_collection", "getty.edu/art/collection", _CULTURAL_TARGETS),
    _dork_spec(4376, "check_nga_us_national_gallery", "museum_collection", "nga.gov/collection", _CULTURAL_TARGETS),
    _dork_spec(4377, "check_national_gallery_uk", "museum_collection", "nationalgallery.org.uk", _CULTURAL_TARGETS),
    _dork_spec(4378, "check_mfa_boston_collections", "museum_collection", "collections.mfa.org", _CULTURAL_TARGETS),
    _dork_spec(4379, "check_lacma_collections_archive", "museum_collection", "collections.lacma.org", _CULTURAL_TARGETS),
    _dork_spec(4380, "check_te_papa_nz_collections", "museum_collection", "collections.tepapa.govt.nz", _CULTURAL_TARGETS),
    _dork_spec(4381, "check_gallica_bnf_france_archive", "historical_archive", "gallica.bnf.fr", _CULTURAL_TARGETS),
    _dork_spec(4382, "check_deutsche_digitale_bibliothek", "historical_archive", "deutsche-digitale-bibliothek.de", _CULTURAL_TARGETS),
    _dork_spec(4383, "check_uk_national_archives_discovery", "historical_archive", "discovery.nationalarchives.gov.uk", _CULTURAL_TARGETS),
    _dork_spec(4384, "check_nara_us_national_archives", "historical_archive", "catalog.archives.gov", _CULTURAL_TARGETS),
    _dork_spec(4385, "check_canadiana_heritage_archive", "historical_archive", "canadiana.ca", _CULTURAL_TARGETS),
    _dork_spec(4386, "check_ndl_japan_digital_archive", "historical_archive", "dl.ndl.go.jp", _CULTURAL_TARGETS),
    _dork_spec(4387, "check_hathitrust_digital_library", "library_catalog", "hathitrust.org", _CULTURAL_TARGETS),
    _dork_spec(4388, "check_worldcat_global_library", "library_catalog", "worldcat.org", _CULTURAL_TARGETS),
    _dork_spec(4389, "check_oxford_dnb_biographies", "biographical_dictionary", "oxforddnb.com", _CULTURAL_TARGETS),
    _dork_spec(4390, "check_anb_american_national_bio", "biographical_dictionary", "anb.org", _CULTURAL_TARGETS),
    _dork_spec(4391, "check_biographi_canadian_bio", "biographical_dictionary", "biographi.ca", _CULTURAL_TARGETS),
    _dork_spec(4392, "check_adb_australian_biography", "biographical_dictionary", "adb.anu.edu.au", _CULTURAL_TARGETS),
    _dork_spec(4393, "check_teara_nz_biography", "biographical_dictionary", "teara.govt.nz", _CULTURAL_TARGETS, "biographies"),
    _dork_spec(4394, "check_dib_irish_biography", "biographical_dictionary", "dib.ie", _CULTURAL_TARGETS),
    _dork_spec(4395, "check_deutsche_biographie_portal", "biographical_dictionary", "deutsche-biographie.de", _CULTURAL_TARGETS),
    _dork_spec(4396, "check_hls_swiss_historical_dict", "biographical_dictionary", "hls-dhs-dss.ch", _CULTURAL_TARGETS),
    _dork_spec(4397, "check_sbl_swedish_biography", "biographical_dictionary", "sok.riksarkivet.se/sbl", _CULTURAL_TARGETS),
    _dork_spec(4398, "check_nbl_norwegian_biography", "biographical_dictionary", "nbl.snl.no", _CULTURAL_TARGETS),
    _dork_spec(4399, "check_treccani_italian_biography", "biographical_dictionary", "treccani.it/enciclopedia", _CULTURAL_TARGETS),
    _dork_spec(4400, "check_rah_spanish_biography", "biographical_dictionary", "dbe.rah.es", _CULTURAL_TARGETS),
    _dork_spec(4401, "check_stanford_philosophy_encyc", "biographical_dictionary", "plato.stanford.edu", _CULTURAL_TARGETS),
    _dork_spec(4402, "check_mactutor_math_biographies", "biographical_dictionary", "mathshistory.st-andrews.ac.uk", _CULTURAL_TARGETS),
    _dork_spec(4403, "check_royal_society_bio_memoirs", "biographical_dictionary", "royalsocietypublishing.org", _CULTURAL_TARGETS, "biographical memoirs"),
    _dork_spec(4404, "check_nas_biographical_memoirs", "biographical_dictionary", "nasonline.org", _CULTURAL_TARGETS, "biographical memoir"),
    _dork_spec(4405, "check_google_patents_search", "patent_portal", "patents.google.com", _PATENT_TARGETS),
    _dork_spec(4406, "check_epo_espacenet_patents", "patent_portal", "worldwide.espacenet.com", _PATENT_TARGETS),
    _dork_spec(4407, "check_wipo_patentscope_archive", "patent_portal", "patentscope.wipo.int", _PATENT_TARGETS),
    _dork_spec(4408, "check_lens_org_patent_records", "patent_portal", "lens.org", _PATENT_TARGETS),
    _dork_spec(4409, "check_freepatentsonline_archive", "patent_portal", "freepatentsonline.com", _PATENT_TARGETS),
    _dork_spec(4410, "check_justia_patents_database", "patent_portal", "patents.justia.com", _PATENT_TARGETS),
    _dork_spec(4411, "check_uspto_ppubs_patents", "patent_portal", "ppubs.uspto.gov", _PATENT_TARGETS),
    _dork_spec(4412, "check_cipo_canadian_patents", "patent_portal", "brevets-patents.ic.gc.ca", _PATENT_TARGETS),
    _dork_spec(4413, "check_ip_australia_auspat", "patent_portal", "pericles.ipaustralia.gov.au", _PATENT_TARGETS),
    _dork_spec(4414, "check_jplatpat_japan_patents", "patent_portal", "j-platpat.inpit.go.jp", _PATENT_TARGETS),
    _dork_spec(4415, "check_kipris_korea_patents", "patent_portal", "eng.kipris.or.kr", _PATENT_TARGETS),
    _dork_spec(4416, "check_inpi_france_patents", "patent_portal", "data.inpi.fr", _PATENT_TARGETS),
    _dork_spec(4417, "check_dpma_germany_patents", "patent_portal", "register.dpma.de", _PATENT_TARGETS),
    _dork_spec(4418, "check_ukipo_patent_search", "patent_portal", "ipo.gov.uk", _PATENT_TARGETS, "patent"),
    _dork_spec(4419, "check_india_inpass_patents", "patent_portal", "iprsearch.ipindia.gov.in", _PATENT_TARGETS),
    _dork_spec(4420, "check_euipo_esearch_trademarks", "patent_portal", "euipo.europa.eu", _PATENT_TARGETS),
)


def _make_check_function(spec: dict[str, Any]) -> Callable[[str], dict[str, Any]]:
    mod_id = spec["id"]
    name = spec["name"]
    category = spec["category"]
    kind = spec["kind"]

    if kind == "json":
        url_tpl = spec["url"]
        results_path = spec.get("results_path", ())

        def _check(target_value: str) -> dict[str, Any]:
            return _probe_json_api(
                name,
                category,
                target_value,
                url_tpl,
                results_path=results_path,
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


BATCH_4121_4420_MODULES: dict[str, Callable[[str], dict[str, Any]]] = {}
_SPEC_BY_NAME: dict[str, dict[str, Any]] = {}

for _spec in MODULE_SPECS:
    _fn = _make_check_function(_spec)
    _mod_name = _spec["name"]
    BATCH_4121_4420_MODULES[_mod_name] = _fn
    _SPEC_BY_NAME[_mod_name] = _spec
    globals()[_mod_name] = _fn

BATCH_FUNCTIONS: dict[str, Callable[[str], dict[str, Any]]] = BATCH_4121_4420_MODULES


def run_batch_4121_4420(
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
            executor.submit(BATCH_4121_4420_MODULES[s["name"]], val): s["name"]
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
