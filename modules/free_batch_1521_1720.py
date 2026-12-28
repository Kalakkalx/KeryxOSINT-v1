"""Modules 1521-1720: Worldwide Surname Etymology, Census/Frequency Distribution,
Global Genealogy, Sanctions/PEP, Offshore Leaks & Public People Directories.

All 200 modules are 100% free, zero-API-key checks returning the MODULE_CONTRACT.md schema:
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
    method: str = "GET",
    census_table: bool = False,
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
        resp, err, _meta = safe_post(url, headers=req_headers, timeout=8)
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

    if census_table:
        if isinstance(payload, list) and len(payload) > 1 and isinstance(payload[0], list):
            keys = payload[0]
            rows = [dict(zip(keys, row)) for row in payload[1:6] if isinstance(row, list)]
            return make_result(
                module_name,
                category,
                target_value,
                found=bool(rows),
                url=url,
                data={"count": len(payload) - 1, "results": rows},
            )
        return make_result(module_name, category, target_value, found=False, url=url, data={"count": 0})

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
# Declarative Specification of Modules 1521-1720 (200 Distinct OSINT Modules)
# ---------------------------------------------------------------------------
# Tuple / dict schema:
#   id, name, category, kind ("json" | "html" | "dork"), target_types, priority, spec
_SURNAME_TARGETS = ("surname", "person", "keyword")
_GENEALOGY_TARGETS = ("surname", "person", "keyword")
_PEOPLE_TARGETS = ("person", "surname", "username", "keyword")
_SANCTIONS_TARGETS = ("person", "company", "surname", "keyword")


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
    census_table: bool = False,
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
        "census_table": census_table,
    }


MODULE_SPECS: tuple[dict[str, Any], ...] = (
    # =========================================================================
    # 1521-1570: Global Surname Distribution, Etymology & Census Stats (50)
    # =========================================================================
    _json_spec(1521, "check_us_census_surname_api", "census_distribution",
               "https://api.census.gov/data/2010/surname?get=NAME,COUNT,RANK,PCTWHITE,PCTBLACK,PCTAPI,PCTHISPANIC&NAME={q_upper}",
               _SURNAME_TARGETS, census_table=True),
    _json_spec(1522, "check_wikipedia_surname_etymology_api", "surname_etymology",
               "https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch={q}+surname&format=json",
               _SURNAME_TARGETS, results_path=("query", "search")),
    _json_spec(1523, "check_wiktionary_surname_etymology_api", "surname_etymology",
               "https://en.wiktionary.org/w/api.php?action=query&list=search&srsearch={q}&format=json",
               _SURNAME_TARGETS, results_path=("query", "search")),
    _html_spec(1524, "check_forebears_surname", "census_distribution",
               "https://forebears.io/surnames/{slug}", _SURNAME_TARGETS,
               positive=("surname", "incidence", "rank")),
    _html_spec(1525, "check_behindthename_surname", "surname_etymology",
               "https://surnames.behindthename.com/name/{slug}", _SURNAME_TARGETS,
               positive=("surname", "meaning")),
    _html_spec(1526, "check_houseofnames_surname", "surname_etymology",
               "https://www.houseofnames.com/{slug}-family-crest", _SURNAME_TARGETS,
               positive=("family", "crest")),
    _html_spec(1527, "check_cognomix_italy_surname", "census_distribution",
               "https://www.cognomix.it/mappe-dei-cognomi-italiani/{q_upper}", _SURNAME_TARGETS,
               positive=("cognome", "famiglie")),
    _dork_spec(1528, "check_nomdefamille_france_surname", "census_distribution",
               "nomdefamille.eu", _SURNAME_TARGETS),
    _dork_spec(1529, "check_apellidos_espana_surname", "census_distribution",
               "apellidos.de", _SURNAME_TARGETS),
    _dork_spec(1530, "check_nachnamen_germany_surname", "census_distribution",
               "nachnamen.net", _SURNAME_TARGETS),
    _dork_spec(1531, "check_uk_ons_surname_stats", "census_distribution",
               "ons.gov.uk", _SURNAME_TARGETS, "surname"),
    _dork_spec(1532, "check_insee_france_surname_stats", "census_distribution",
               "insee.fr", _SURNAME_TARGETS, "patronyme"),
    _dork_spec(1533, "check_ine_spain_surname_stats", "census_distribution",
               "ine.es", _SURNAME_TARGETS, "apellido"),
    _dork_spec(1534, "check_scb_sweden_surname_stats", "census_distribution",
               "scb.se", _SURNAME_TARGETS, "efternamn"),
    _dork_spec(1535, "check_ssb_norway_surname_stats", "census_distribution",
               "ssb.no", _SURNAME_TARGETS, "etternavn"),
    _dork_spec(1536, "check_dst_denmark_surname_stats", "census_distribution",
               "dst.dk", _SURNAME_TARGETS, "efternavne"),
    _dork_spec(1537, "check_bfs_switzerland_surname_stats", "census_distribution",
               "bfs.admin.ch", _SURNAME_TARGETS, "nachnamen"),
    _dork_spec(1538, "check_statcan_surname_stats", "census_distribution",
               "statcan.gc.ca", _SURNAME_TARGETS, "surname"),
    _dork_spec(1539, "check_abs_australia_surname_stats", "census_distribution",
               "abs.gov.au", _SURNAME_TARGETS, "surname"),
    _dork_spec(1540, "check_surnamedb_etymology", "surname_etymology",
               "surnamedb.com", _SURNAME_TARGETS),
    _dork_spec(1541, "check_names_org_surname", "surname_etymology",
               "names.org", _SURNAME_TARGETS, "surname"),
    _dork_spec(1542, "check_geopatronyme_france_surname", "census_distribution",
               "geopatronyme.com", _SURNAME_TARGETS),
    _dork_spec(1543, "check_geneanet_surname_origin", "surname_etymology",
               "geneanet.org", _SURNAME_TARGETS, "surname"),
    _dork_spec(1544, "check_mapadeapellidos_spain", "census_distribution",
               "mapadeapellidos.eu", _SURNAME_TARGETS),
    _dork_spec(1545, "check_gens_info_italy_surnames", "census_distribution",
               "gens.info", _SURNAME_TARGETS),
    _dork_spec(1546, "check_cognomi_it_distribution", "census_distribution",
               "cognomi.it", _SURNAME_TARGETS),
    _dork_spec(1547, "check_kartezumnamen_germany", "census_distribution",
               "kartezumnamen.eu", _SURNAME_TARGETS),
    _dork_spec(1548, "check_geogen_stoepel_germany", "census_distribution",
               "geogen.stoepel.net", _SURNAME_TARGETS),
    _dork_spec(1549, "check_cbg_familienamen_netherlands", "census_distribution",
               "cbgfamilienamen.nl", _SURNAME_TARGETS),
    _dork_spec(1550, "check_familienaam_belgium", "census_distribution",
               "familienaam.be", _SURNAME_TARGETS),
    _dork_spec(1551, "check_statistik_austria_surnames", "census_distribution",
               "statistik.at", _SURNAME_TARGETS, "familienname"),
    _dork_spec(1552, "check_nazwiska_poland_pan", "surname_etymology",
               "nazwiska.ijp.pan.pl", _SURNAME_TARGETS),
    _dork_spec(1553, "check_moikrewni_poland_surnames", "census_distribution",
               "moikrewni.pl", _SURNAME_TARGETS),
    _dork_spec(1554, "check_ksh_hungary_surnames", "census_distribution",
               "ksh.hu", _SURNAME_TARGETS, "vezeteknev"),
    _dork_spec(1555, "check_dvv_finland_surnames", "census_distribution",
               "dvv.fi", _SURNAME_TARGETS, "sukunimi"),
    _dork_spec(1556, "check_hagstofa_iceland_names", "census_distribution",
               "hagstofa.is", _SURNAME_TARGETS),
    _dork_spec(1557, "check_barrygriffin_irish_surnames", "census_distribution",
               "barrygriffin.com", _SURNAME_TARGETS),
    _dork_spec(1558, "check_johngrenham_irish_surnames", "census_distribution",
               "johngrenham.com", _SURNAME_TARGETS),
    _dork_spec(1559, "check_scotlandspeople_surnames", "census_distribution",
               "scotlandspeople.gov.uk", _SURNAME_TARGETS, "surname"),
    _dork_spec(1560, "check_cso_ireland_surnames", "census_distribution",
               "cso.ie", _SURNAME_TARGETS, "surname"),
    _dork_spec(1561, "check_ibge_brazil_names", "census_distribution",
               "censo2010.ibge.gov.br", _SURNAME_TARGETS),
    _dork_spec(1562, "check_inegi_mexico_surnames", "census_distribution",
               "inegi.org.mx", _SURNAME_TARGETS, "apellido"),
    _dork_spec(1563, "check_indec_argentina_surnames", "census_distribution",
               "indec.gob.ar", _SURNAME_TARGETS, "apellido"),
    _dork_spec(1564, "check_stats_nz_surnames", "census_distribution",
               "stats.govt.nz", _SURNAME_TARGETS, "surname"),
    _dork_spec(1565, "check_kosis_korea_surnames", "census_distribution",
               "kosis.kr", _SURNAME_TARGETS),
    _dork_spec(1566, "check_myoji_yurai_japan_surnames", "census_distribution",
               "myoji-yurai.net", _SURNAME_TARGETS),
    _dork_spec(1567, "check_mychinaroots_surnames", "surname_etymology",
               "mychinaroots.com", _SURNAME_TARGETS),
    _dork_spec(1568, "check_ancestry_surname_meaning", "surname_etymology",
               "ancestry.com", _SURNAME_TARGETS, "name-origin"),
    _dork_spec(1569, "check_familysearch_surname_wiki", "surname_etymology",
               "familysearch.org", _SURNAME_TARGETS, "surname"),
    _dork_spec(1570, "check_oxford_fann_surnames", "surname_etymology",
               "oxfordreference.com", _SURNAME_TARGETS, "surname"),

    # =========================================================================
    # 1571-1620: Global Genealogy & Family Tree Databases (50)
    # =========================================================================
    _json_spec(1571, "check_wikitree_genealogy_api", "genealogy",
               "https://api.wikitree.com/api.php?action=searchPerson&LastName={q}&format=json",
               _GENEALOGY_TARGETS, results_path=(0, "matches")),
    _json_spec(1572, "check_wikidata_genealogy_api", "genealogy",
               "https://www.wikidata.org/w/api.php?action=wbsearchentities&search={q}&language=en&format=json",
               _GENEALOGY_TARGETS, results_path=("search",)),
    _json_spec(1573, "check_chronicling_america_loc_api", "genealogy",
               "https://chroniclingamerica.loc.gov/search/pages/results/?andtext={q}&format=json",
               _GENEALOGY_TARGETS, results_path=("items",)),
    _dork_spec(1574, "check_geni_genealogy", "genealogy", "geni.com", _GENEALOGY_TARGETS),
    _dork_spec(1575, "check_myheritage_genealogy", "genealogy", "myheritage.com", _GENEALOGY_TARGETS),
    _dork_spec(1576, "check_ancestry_genealogy", "genealogy", "ancestry.com", _GENEALOGY_TARGETS),
    _dork_spec(1577, "check_familysearch_genealogy", "genealogy", "familysearch.org", _GENEALOGY_TARGETS),
    _dork_spec(1578, "check_findmypast_genealogy", "genealogy", "findmypast.co.uk", _GENEALOGY_TARGETS),
    _dork_spec(1579, "check_geneanet_genealogy", "genealogy", "en.geneanet.org", _GENEALOGY_TARGETS),
    _dork_spec(1580, "check_filae_genealogy", "genealogy", "filae.com", _GENEALOGY_TARGETS),
    _dork_spec(1581, "check_roglo_genealogy", "genealogy", "roglo.eu", _GENEALOGY_TARGETS),
    _dork_spec(1582, "check_peerage_news_genealogy", "genealogy", "peeragenews.blogspot.com", _GENEALOGY_TARGETS),
    _dork_spec(1583, "check_thepeerage_genealogy", "genealogy", "thepeerage.com", _GENEALOGY_TARGETS),
    _dork_spec(1584, "check_stirnet_genealogy", "genealogy", "stirnet.com", _GENEALOGY_TARGETS),
    _dork_spec(1585, "check_werelate_genealogy", "genealogy", "werelate.org", _GENEALOGY_TARGETS),
    _dork_spec(1586, "check_tribalpages_genealogy", "genealogy", "tribalpages.com", _GENEALOGY_TARGETS),
    _dork_spec(1587, "check_rootschat_genealogy", "genealogy", "rootschat.com", _GENEALOGY_TARGETS),
    _dork_spec(1588, "check_jewishgen_genealogy", "genealogy", "jewishgen.org", _GENEALOGY_TARGETS),
    _dork_spec(1589, "check_ellis_island_genealogy", "genealogy", "heritage.statueofliberty.org", _GENEALOGY_TARGETS),
    _dork_spec(1590, "check_castlegarden_genealogy", "genealogy", "castlegarden.org", _GENEALOGY_TARGETS),
    _dork_spec(1591, "check_findagrave_genealogy", "genealogy", "findagrave.com", _GENEALOGY_TARGETS),
    _dork_spec(1592, "check_billiongraves_genealogy", "genealogy", "billiongraves.com", _GENEALOGY_TARGETS),
    _dork_spec(1593, "check_interment_net_burials", "genealogy", "interment.net", _GENEALOGY_TARGETS),
    _dork_spec(1594, "check_cwgc_war_graves", "genealogy", "cwgc.org", _GENEALOGY_TARGETS),
    _dork_spec(1595, "check_fold3_military_records", "genealogy", "fold3.com", _GENEALOGY_TARGETS),
    _dork_spec(1596, "check_newspapers_com_obits", "genealogy", "newspapers.com", _GENEALOGY_TARGETS),
    _dork_spec(1597, "check_trove_australia_archives", "genealogy", "trove.nla.gov.au", _GENEALOGY_TARGETS),
    _dork_spec(1598, "check_paperspast_nz_archives", "genealogy", "paperspast.natlib.govt.nz", _GENEALOGY_TARGETS),
    _dork_spec(1599, "check_delpher_nl_archives", "genealogy", "delpher.nl", _GENEALOGY_TARGETS),
    _dork_spec(1600, "check_gallica_bnf_archives", "genealogy", "gallica.bnf.fr", _GENEALOGY_TARGETS),
    _dork_spec(1601, "check_europeana_genealogy", "genealogy", "europeana.eu", _GENEALOGY_TARGETS),
    _dork_spec(1602, "check_archives_portal_europe", "genealogy", "archivesportaleurope.net", _GENEALOGY_TARGETS),
    _dork_spec(1603, "check_national_archives_uk", "genealogy", "discovery.nationalarchives.gov.uk", _GENEALOGY_TARGETS),
    _dork_spec(1604, "check_nara_us_archives", "genealogy", "catalog.archives.gov", _GENEALOGY_TARGETS),
    _dork_spec(1605, "check_bac_lac_canada_archives", "genealogy", "bac-lac.gc.ca", _GENEALOGY_TARGETS),
    _dork_spec(1606, "check_bundesarchiv_germany", "genealogy", "bundesarchiv.de", _GENEALOGY_TARGETS),
    _dork_spec(1607, "check_matricula_online_church", "genealogy", "data.matricula-online.eu", _GENEALOGY_TARGETS),
    _dork_spec(1608, "check_openarchives_netherlands", "genealogy", "openarchieven.nl", _GENEALOGY_TARGETS),
    _dork_spec(1609, "check_wiewaswie_netherlands", "genealogy", "wiewaswie.nl", _GENEALOGY_TARGETS),
    _dork_spec(1610, "check_digitalarkivet_norway", "genealogy", "digitalarkivet.no", _GENEALOGY_TARGETS),
    _dork_spec(1611, "check_riksarkivet_sweden", "genealogy", "sok.riksarkivet.se", _GENEALOGY_TARGETS),
    _dork_spec(1612, "check_sa_denmark_archives", "genealogy", "sa.dk", _GENEALOGY_TARGETS),
    _dork_spec(1613, "check_hls_switzerland_bio", "genealogy", "hls-dhs-dss.ch", _GENEALOGY_TARGETS),
    _dork_spec(1614, "check_yad_vashem_names", "genealogy", "collections.yadvashem.org", _GENEALOGY_TARGETS),
    _dork_spec(1615, "check_ushmm_holocaust_db", "genealogy", "ushmm.org", _GENEALOGY_TARGETS),
    _dork_spec(1616, "check_arolsen_archives_db", "genealogy", "collections.arolsen-archives.org", _GENEALOGY_TARGETS),
    _dork_spec(1617, "check_rootsweb_ancestry", "genealogy", "rootsweb.com", _GENEALOGY_TARGETS),
    _dork_spec(1618, "check_freebmd_uk_records", "genealogy", "freebmd.org.uk", _GENEALOGY_TARGETS),
    _dork_spec(1619, "check_freereg_uk_parish", "genealogy", "freereg.org.uk", _GENEALOGY_TARGETS),
    _dork_spec(1620, "check_freecen_uk_census", "genealogy", "freecen.org.uk", _GENEALOGY_TARGETS),

    # =========================================================================
    # 1621-1670: Global Public People, Address & Phone Directories (50)
    # =========================================================================
    _dork_spec(1621, "check_192com_uk_directory", "people_directory", "192.com", _PEOPLE_TARGETS),
    _dork_spec(1622, "check_whitepages_us_directory", "people_directory", "whitepages.com", _PEOPLE_TARGETS),
    _dork_spec(1623, "check_truepeoplesearch_directory", "people_directory", "truepeoplesearch.com", _PEOPLE_TARGETS),
    _dork_spec(1624, "check_fastpeoplesearch_directory", "people_directory", "fastpeoplesearch.com", _PEOPLE_TARGETS),
    _dork_spec(1625, "check_spokeo_directory", "people_directory", "spokeo.com", _PEOPLE_TARGETS),
    _dork_spec(1626, "check_radaris_directory", "people_directory", "radaris.com", _PEOPLE_TARGETS),
    _dork_spec(1627, "check_nuwber_directory", "people_directory", "nuwber.com", _PEOPLE_TARGETS),
    _dork_spec(1628, "check_peekyou_directory", "people_directory", "peekyou.com", _PEOPLE_TARGETS),
    _dork_spec(1629, "check_thatsthem_directory", "people_directory", "thatsthem.com", _PEOPLE_TARGETS),
    _dork_spec(1630, "check_cyberbackgroundchecks_dir", "people_directory", "cyberbackgroundchecks.com", _PEOPLE_TARGETS),
    _dork_spec(1631, "check_pagesjaunes_france_dir", "people_directory", "pagesjaunes.fr", _PEOPLE_TARGETS),
    _dork_spec(1632, "check_dastelefonbuch_germany_dir", "people_directory", "dastelefonbuch.de", _PEOPLE_TARGETS),
    _dork_spec(1633, "check_paginebianche_italy_dir", "people_directory", "paginebianche.it", _PEOPLE_TARGETS),
    _dork_spec(1634, "check_paginasblancas_spain_dir", "people_directory", "paginasblancas.es", _PEOPLE_TARGETS),
    _dork_spec(1635, "check_yellowpages_canada_dir", "people_directory", "yellowpages.ca", _PEOPLE_TARGETS),
    _dork_spec(1636, "check_whitepages_australia_dir", "people_directory", "whitepages.com.au", _PEOPLE_TARGETS),
    _dork_spec(1637, "check_eniro_sweden_directory", "people_directory", "eniro.se", _PEOPLE_TARGETS),
    _dork_spec(1638, "check_gulesider_norway_directory", "people_directory", "gulesider.no", _PEOPLE_TARGETS),
    _dork_spec(1639, "check_krak_denmark_directory", "people_directory", "krak.dk", _PEOPLE_TARGETS),
    _dork_spec(1640, "check_localch_switzerland_dir", "people_directory", "local.ch", _PEOPLE_TARGETS),
    _dork_spec(1641, "check_canada411_directory", "people_directory", "canada411.ca", _PEOPLE_TARGETS),
    _dork_spec(1642, "check_411_us_directory", "people_directory", "411.com", _PEOPLE_TARGETS),
    _dork_spec(1643, "check_zabasearch_directory", "people_directory", "zabasearch.com", _PEOPLE_TARGETS),
    _dork_spec(1644, "check_anywho_directory", "people_directory", "anywho.com", _PEOPLE_TARGETS),
    _dork_spec(1645, "check_peoplefinders_directory", "people_directory", "peoplefinders.com", _PEOPLE_TARGETS),
    _dork_spec(1646, "check_intelius_directory", "people_directory", "intelius.com", _PEOPLE_TARGETS),
    _dork_spec(1647, "check_beenverified_directory", "people_directory", "beenverified.com", _PEOPLE_TARGETS),
    _dork_spec(1648, "check_truthfinder_directory", "people_directory", "truthfinder.com", _PEOPLE_TARGETS),
    _dork_spec(1649, "check_instantcheckmate_dir", "people_directory", "instantcheckmate.com", _PEOPLE_TARGETS),
    _dork_spec(1650, "check_familytreenow_people_dir", "people_directory", "familytreenow.com", _PEOPLE_TARGETS),
    _dork_spec(1651, "check_voterrecords_us_dir", "people_directory", "voterrecords.com", _PEOPLE_TARGETS),
    _dork_spec(1652, "check_clustrmaps_address_dir", "people_directory", "clustrmaps.com", _PEOPLE_TARGETS),
    _dork_spec(1653, "check_usphonebook_directory", "people_directory", "usphonebook.com", _PEOPLE_TARGETS),
    _dork_spec(1654, "check_publicrecordsnow_dir", "people_directory", "publicrecordsnow.com", _PEOPLE_TARGETS),
    _dork_spec(1655, "check_companies_house_officers_uk", "people_directory", "find-and-update.company-information.service.gov.uk", _PEOPLE_TARGETS, "officers"),
    _dork_spec(1656, "check_endole_uk_directors", "people_directory", "suite.endole.co.uk", _PEOPLE_TARGETS),
    _dork_spec(1657, "check_11880_germany_directory", "people_directory", "11880.com", _PEOPLE_TARGETS),
    _dork_spec(1658, "check_dasoertliche_germany_dir", "people_directory", "dasoertliche.de", _PEOPLE_TARGETS),
    _dork_spec(1659, "check_klicktel_germany_dir", "people_directory", "klicktel.de", _PEOPLE_TARGETS),
    _dork_spec(1660, "check_herold_austria_directory", "people_directory", "herold.at", _PEOPLE_TARGETS),
    _dork_spec(1661, "check_pagesblanches_belgium_dir", "people_directory", "pagesblanches.be", _PEOPLE_TARGETS),
    _dork_spec(1662, "check_detelefoongids_nl_dir", "people_directory", "detelefoongids.nl", _PEOPLE_TARGETS),
    _dork_spec(1663, "check_telefoonboek_nl_dir", "people_directory", "telefoonboek.nl", _PEOPLE_TARGETS),
    _dork_spec(1664, "check_fonecta_finland_dir", "people_directory", "fonecta.fi", _PEOPLE_TARGETS),
    _dork_spec(1665, "check_118712_france_dir", "people_directory", "118712.fr", _PEOPLE_TARGETS),
    _dork_spec(1666, "check_infobel_global_directory", "people_directory", "infobel.com", _PEOPLE_TARGETS),
    _dork_spec(1667, "check_whitepages_nz_directory", "people_directory", "whitepages.co.nz", _PEOPLE_TARGETS),
    _dork_spec(1668, "check_eircomphonebook_ireland", "people_directory", "goldenpages.ie", _PEOPLE_TARGETS),
    _dork_spec(1669, "check_hitta_sweden_directory", "people_directory", "hitta.se", _PEOPLE_TARGETS),
    _dork_spec(1670, "check_ratsit_sweden_people", "people_directory", "ratsit.se", _PEOPLE_TARGETS),

    # =========================================================================
    # 1671-1720: Global Sanctions, PEP, Most Wanted & Offshore Leaks (50)
    # =========================================================================
    _json_spec(1671, "check_interpol_red_notices_api", "most_wanted",
               "https://ws-public.interpol.int/notices/v1/red?name={q}",
               _SANCTIONS_TARGETS, results_path=("_embedded", "notices")),
    _json_spec(1672, "check_interpol_yellow_notices_api", "most_wanted",
               "https://ws-public.interpol.int/notices/v1/yellow?name={q}",
               _SANCTIONS_TARGETS, results_path=("_embedded", "notices")),
    _json_spec(1673, "check_interpol_un_notices_api", "sanctions_pep",
               "https://ws-public.interpol.int/notices/v1/un?name={q}",
               _SANCTIONS_TARGETS, results_path=("_embedded", "notices")),
    _json_spec(1674, "check_fbi_most_wanted_api", "most_wanted",
               "https://api.fbi.gov/wanted/v1/list?title={q}",
               _SANCTIONS_TARGETS, results_path=("items",)),
    _json_spec(1675, "check_occrp_aleph_api", "offshore_leaks",
               "https://aleph.occrp.org/api/2/entities?q={q}",
               _SANCTIONS_TARGETS, results_path=("results",)),
    _json_spec(1676, "check_littlesis_api", "sanctions_pep",
               "https://littlesis.org/api/entities/search?q={q}",
               _SANCTIONS_TARGETS, results_path=("data",)),
    _dork_spec(1677, "check_opensanctions_pep", "sanctions_pep", "opensanctions.org", _SANCTIONS_TARGETS),
    _dork_spec(1678, "check_ofac_sdn_sanctions", "sanctions_pep", "sanctionssearch.ofac.treas.gov", _SANCTIONS_TARGETS),
    _dork_spec(1679, "check_ofac_treasury_press", "sanctions_pep", "home.treasury.gov", _SANCTIONS_TARGETS, "sanctions"),
    _dork_spec(1680, "check_un_sanctions_list", "sanctions_pep", "main.un.org", _SANCTIONS_TARGETS, "sanctions"),
    _dork_spec(1681, "check_eu_sanctions_map", "sanctions_pep", "sanctionsmap.eu", _SANCTIONS_TARGETS),
    _dork_spec(1682, "check_uk_ofsi_sanctions", "sanctions_pep", "gov.uk", _SANCTIONS_TARGETS, "OFSI sanctions"),
    _dork_spec(1683, "check_uk_fcdo_sanctions_list", "sanctions_pep", "sanctionssearchapp.ofsi.hmtreasury.gov.uk", _SANCTIONS_TARGETS),
    _dork_spec(1684, "check_australia_dfat_sanctions", "sanctions_pep", "dfat.gov.au", _SANCTIONS_TARGETS, "sanctions"),
    _dork_spec(1685, "check_canada_sema_sanctions", "sanctions_pep", "international.gc.ca", _SANCTIONS_TARGETS, "sanctions"),
    _dork_spec(1686, "check_switzerland_seco_sanctions", "sanctions_pep", "seco.admin.ch", _SANCTIONS_TARGETS, "sanktionen"),
    _dork_spec(1687, "check_icij_offshore_leaks", "offshore_leaks", "offshoreleaks.icij.org", _SANCTIONS_TARGETS),
    _dork_spec(1688, "check_icij_panama_papers", "offshore_leaks", "offshoreleaks.icij.org", _SANCTIONS_TARGETS, "Panama Papers"),
    _dork_spec(1689, "check_icij_paradise_papers", "offshore_leaks", "offshoreleaks.icij.org", _SANCTIONS_TARGETS, "Paradise Papers"),
    _dork_spec(1690, "check_icij_pandora_papers", "offshore_leaks", "offshoreleaks.icij.org", _SANCTIONS_TARGETS, "Pandora Papers"),
    _dork_spec(1691, "check_icij_bahamas_leaks", "offshore_leaks", "offshoreleaks.icij.org", _SANCTIONS_TARGETS, "Bahamas Leaks"),
    _dork_spec(1692, "check_opensecrets_pep", "sanctions_pep", "opensecrets.org", _SANCTIONS_TARGETS),
    _dork_spec(1693, "check_followthemoney_pep", "sanctions_pep", "followthemoney.org", _SANCTIONS_TARGETS),
    _dork_spec(1694, "check_europol_most_wanted", "most_wanted", "eumostwanted.eu", _SANCTIONS_TARGETS),
    _dork_spec(1695, "check_nca_uk_most_wanted", "most_wanted", "nationalcrimeagency.gov.uk", _SANCTIONS_TARGETS, "wanted"),
    _dork_spec(1696, "check_worldbank_debarred_firms", "sanctions_pep", "worldbank.org", _SANCTIONS_TARGETS, "debarred"),
    _dork_spec(1697, "check_us_marshals_most_wanted", "most_wanted", "usmarshals.gov", _SANCTIONS_TARGETS, "wanted"),
    _dork_spec(1698, "check_dea_most_wanted", "most_wanted", "dea.gov", _SANCTIONS_TARGETS, "fugitives"),
    _dork_spec(1699, "check_us_secret_service_wanted", "most_wanted", "secretservice.gov", _SANCTIONS_TARGETS, "wanted"),
    _dork_spec(1700, "check_ice_most_wanted", "most_wanted", "ice.gov", _SANCTIONS_TARGETS, "most-wanted"),
    _dork_spec(1701, "check_atf_most_wanted", "most_wanted", "atf.gov", _SANCTIONS_TARGETS, "wanted"),
    _dork_spec(1702, "check_rcmp_most_wanted", "most_wanted", "rcmp-grc.gc.ca", _SANCTIONS_TARGETS, "wanted"),
    _dork_spec(1703, "check_afp_australia_wanted", "most_wanted", "afp.gov.au", _SANCTIONS_TARGETS, "wanted"),
    _dork_spec(1704, "check_bka_germany_most_wanted", "most_wanted", "bka.de", _SANCTIONS_TARGETS, "fahndung"),
    _dork_spec(1705, "check_fbi_cyber_most_wanted", "most_wanted", "fbi.gov", _SANCTIONS_TARGETS, "cyber most wanted"),
    _dork_spec(1706, "check_adb_debarred_firms", "sanctions_pep", "lnadbg4.adb.org", _SANCTIONS_TARGETS, "sanctions"),
    _dork_spec(1707, "check_afdb_debarred_entities", "sanctions_pep", "afdb.org", _SANCTIONS_TARGETS, "debarred"),
    _dork_spec(1708, "check_ebrd_debarred_entities", "sanctions_pep", "ebrd.com", _SANCTIONS_TARGETS, "ineligible"),
    _dork_spec(1709, "check_iadb_sanctioned_firms", "sanctions_pep", "iadb.org", _SANCTIONS_TARGETS, "sanctioned"),
    _dork_spec(1710, "check_japan_mof_sanctions", "sanctions_pep", "mof.go.jp", _SANCTIONS_TARGETS, "sanctions"),
    _dork_spec(1711, "check_mas_singapore_sanctions", "sanctions_pep", "mas.gov.sg", _SANCTIONS_TARGETS, "sanctions"),
    _dork_spec(1712, "check_hk_jfiu_sanctions", "sanctions_pep", "jfiu.gov.hk", _SANCTIONS_TARGETS, "sanctions"),
    _dork_spec(1713, "check_fara_us_foreign_agents", "sanctions_pep", "efile.fara.gov", _SANCTIONS_TARGETS),
    _dork_spec(1714, "check_us_senate_lobbying_lda", "sanctions_pep", "lda.senate.gov", _SANCTIONS_TARGETS),
    _dork_spec(1715, "check_eu_transparency_register", "sanctions_pep", "ec.europa.eu", _SANCTIONS_TARGETS, "transparencyregister"),
    _dork_spec(1716, "check_opencorporates_officers", "offshore_leaks", "opencorporates.com", _SANCTIONS_TARGETS, "officers"),
    _dork_spec(1717, "check_sec_edgar_insiders", "sanctions_pep", "sec.gov", _SANCTIONS_TARGETS, "edgar"),
    _dork_spec(1718, "check_every_politician_pep", "sanctions_pep", "everypolitician.org", _SANCTIONS_TARGETS),
    _dork_spec(1719, "check_wikidata_politicians_pep", "sanctions_pep", "wikidata.org", _SANCTIONS_TARGETS, "politician"),
    _dork_spec(1720, "check_wikileaks_public_library", "offshore_leaks", "search.wikileaks.org", _SANCTIONS_TARGETS),
)


def _make_check_function(spec: dict[str, Any]) -> Callable[[str], dict[str, Any]]:
    name = spec["name"]
    category = spec["category"]
    kind = spec["kind"]
    mod_id = spec["id"]

    if kind == "json":
        url_tpl = spec["url"]
        results_path = spec.get("results_path", ())
        census_table = bool(spec.get("census_table", False))

        def _check(target_value: str) -> dict[str, Any]:
            return _probe_json_api(
                name,
                category,
                target_value,
                url_tpl,
                results_path=results_path,
                census_table=census_table,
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


BATCH_1521_1720_MODULES: dict[str, Callable[[str], dict[str, Any]]] = {}
_SPEC_BY_NAME: dict[str, dict[str, Any]] = {}

for _spec in MODULE_SPECS:
    _fn = _make_check_function(_spec)
    _mod_name = _spec["name"]
    BATCH_1521_1720_MODULES[_mod_name] = _fn
    _SPEC_BY_NAME[_mod_name] = _spec
    globals()[_mod_name] = _fn

BATCH_FUNCTIONS: dict[str, Callable[[str], dict[str, Any]]] = BATCH_1521_1720_MODULES


def run_batch_1521_1720(
    target_type: str,
    target_value: str,
    limit: int = 12,
) -> list[dict[str, Any]]:
    """Run eligible checks within the original batch limit, excluding search and link probes."""
    norm_type = (target_type or "").strip().lower()
    val = _clean_query(target_value)
    if not val or norm_type not in {"surname", "person", "company", "keyword", "username"}:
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
            executor.submit(BATCH_1521_1720_MODULES[s["name"]], val): s["name"]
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
