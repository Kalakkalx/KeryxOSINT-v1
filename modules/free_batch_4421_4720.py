"""Modules 4421-4720: Geospatial, Maritime, Aviation, Radio, Crypto/Web3 & Civic/Environmental Open Data.

Zero-API-key, privacy-respecting, 100% free OSINT modules using a declarative
``MODULE_SPECS`` table and shared HTTP/JSON/HTML/decoder/dork probe helpers.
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
            return hits, []


SUPPORTED_TARGET_TYPES = (
    "crypto",
    "location",
    "icao24",
    "mmsi",
    "vin",
    "phone",
    "domain",
    "company",
    "keyword",
)

_AVIATION_TYPES = ("icao24", "company", "keyword")
_MARITIME_TYPES = ("mmsi", "location", "company", "keyword")
_RADIO_TYPES = ("location", "company", "keyword", "domain")
_TELECOM_TYPES = ("phone", "domain", "company", "keyword")
_VIN_TYPES = ("vin", "keyword")
_CRYPTO_TYPES = ("crypto", "domain", "keyword")
_GEO_TYPES = ("location", "keyword")
_CIVIC_TYPES = ("location", "company", "keyword")

# ITU Maritime Identification Digits (MID) -> Flag State (selected major & regional codes)
_MMSI_MID_MAP: dict[str, str] = {
    "201": "Albania", "202": "Andorra", "203": "Austria", "204": "Portugal (Azores)",
    "205": "Belgium", "206": "Belarus", "207": "Bulgaria", "208": "Vatican City",
    "209": "Cyprus", "210": "Cyprus", "211": "Germany", "212": "Cyprus",
    "213": "Georgia", "214": "Moldova", "215": "Malta", "216": "Armenia",
    "218": "Germany", "219": "Denmark", "220": "Denmark", "224": "Spain",
    "225": "Spain", "226": "France", "227": "France", "228": "France",
    "229": "Malta", "230": "Finland", "231": "Faroe Islands", "232": "United Kingdom",
    "233": "United Kingdom", "234": "United Kingdom", "235": "United Kingdom",
    "236": "Gibraltar", "237": "Greece", "238": "Croatia", "239": "Greece",
    "240": "Greece", "241": "Greece", "242": "Morocco", "243": "Hungary",
    "244": "Netherlands", "245": "Netherlands", "246": "Netherlands", "247": "Italy",
    "248": "Malta", "249": "Malta", "250": "Ireland", "251": "Iceland",
    "252": "Liechtenstein", "253": "Luxembourg", "254": "Monaco", "255": "Portugal (Madeira)",
    "256": "Malta", "257": "Norway", "258": "Norway", "259": "Norway",
    "261": "Poland", "263": "Portugal", "264": "Romania", "265": "Sweden",
    "266": "Sweden", "267": "Slovakia", "268": "San Marino", "269": "Switzerland",
    "270": "Czechia", "271": "Turkey", "272": "Ukraine", "273": "Russia",
    "274": "North Macedonia", "275": "Latvia", "276": "Estonia", "277": "Lithuania",
    "278": "Slovenia", "279": "Serbia", "301": "Anguilla", "303": "United States (Alaska)",
    "304": "Antigua and Barbuda", "305": "Antigua and Barbuda", "306": "Curacao / Bonaire",
    "307": "Aruba", "308": "Bahamas", "309": "Bahamas", "310": "Bermuda",
    "311": "Bahamas", "312": "Belize", "314": "Barbados", "316": "Canada",
    "319": "Cayman Islands", "321": "Costa Rica", "323": "Cuba", "325": "Dominica",
    "327": "Dominican Republic", "329": "Guadeloupe", "330": "Grenada",
    "331": "Greenland", "332": "Guatemala", "334": "Honduras", "336": "Haiti",
    "338": "United States", "339": "Jamaica", "341": "Saint Kitts and Nevis",
    "343": "Saint Lucia", "345": "Mexico", "347": "Martinique", "348": "Montserrat",
    "350": "Nicaragua", "351": "Panama", "352": "Panama", "353": "Panama",
    "354": "Panama", "355": "Panama", "356": "Panama", "357": "Panama",
    "358": "Puerto Rico", "359": "El Salvador", "361": "Saint Pierre and Miquelon",
    "362": "Trinidad and Tobago", "364": "Turks and Caicos", "366": "United States",
    "367": "United States", "368": "United States", "369": "United States",
    "370": "Panama", "371": "Panama", "372": "Panama", "373": "Panama",
    "374": "Panama", "375": "Saint Vincent and the Grenadines",
    "376": "Saint Vincent and the Grenadines", "377": "Saint Vincent and the Grenadines",
    "378": "British Virgin Islands", "379": "US Virgin Islands",
    "401": "Afghanistan", "403": "Saudi Arabia", "405": "Bangladesh", "408": "Bahrain",
    "410": "Bhutan", "412": "China", "413": "China", "414": "China",
    "416": "Taiwan", "417": "Sri Lanka", "419": "India", "422": "Iran",
    "423": "Azerbaijan", "425": "Iraq", "428": "Israel", "431": "Japan",
    "432": "Japan", "434": "Turkmenistan", "436": "Kazakhstan", "437": "Uzbekistan",
    "438": "Jordan", "440": "South Korea", "441": "South Korea", "443": "Palestine",
    "445": "North Korea", "447": "Kuwait", "450": "Lebanon", "451": "Kyrgyzstan",
    "453": "Macao", "455": "Maldives", "457": "Mongolia", "459": "Nepal",
    "461": "Oman", "463": "Pakistan", "466": "Qatar", "468": "Syria",
    "470": "UAE", "471": "UAE", "472": "Tajikistan", "473": "Yemen",
    "475": "Yemen", "477": "Hong Kong", "478": "Bosnia and Herzegovina",
    "501": "Antarctica (Adelie Land)", "503": "Australia", "506": "Myanmar",
    "508": "Brunei", "510": "Micronesia", "511": "Palau", "512": "New Zealand",
    "514": "Cambodia", "515": "Cambodia", "516": "Christmas Island",
    "518": "Cook Islands", "520": "Fiji", "523": "Cocos Islands",
    "525": "Indonesia", "529": "Kiribati", "531": "Laos", "533": "Malaysia",
    "536": "Northern Mariana Islands", "538": "Marshall Islands", "540": "New Caledonia",
    "542": "Niue", "544": "Nauru", "546": "French Polynesia", "548": "Philippines",
    "553": "Papua New Guinea", "555": "Pitcairn Island", "557": "Solomon Islands",
    "559": "American Samoa", "561": "Samoa", "563": "Singapore", "564": "Singapore",
    "565": "Singapore", "566": "Singapore", "567": "Thailand", "570": "Tonga",
    "572": "Tuvalu", "574": "Vietnam", "576": "Vanuatu", "577": "Vanuatu",
    "578": "Wallis and Futuna", "601": "South Africa", "603": "Angola",
    "605": "Algeria", "607": "Saint Paul and Amsterdam Islands", "608": "Ascension Island",
    "609": "Burundi", "610": "Benin", "611": "Botswana", "612": "Central African Republic",
    "613": "Cameroon", "615": "Republic of the Congo", "616": "Comoros",
    "617": "Cabo Verde", "618": "Crozet Archipelago", "619": "Cote d'Ivoire",
    "620": "Comoros", "621": "Djibouti", "622": "Egypt", "624": "Ethiopia",
    "625": "Eritrea", "626": "Gabon", "627": "Ghana", "629": "Gambia",
    "630": "Guinea-Bissau", "631": "Equatorial Guinea", "632": "Guinea",
    "633": "Burkina Faso", "634": "Kenya", "635": "Kerguelen Islands",
    "636": "Liberia", "637": "Liberia", "638": "South Sudan", "642": "Libya",
    "644": "Lesotho", "645": "Mauritius", "647": "Madagascar", "649": "Mali",
    "650": "Mozambique", "654": "Mauritania", "655": "Malawi", "656": "Niger",
    "657": "Nigeria", "659": "Namibia", "660": "Reunion", "661": "Rwanda",
    "662": "Sudan", "663": "Senegal", "664": "Seychelles", "665": "Saint Helena",
    "666": "Somalia", "667": "Sierra Leone", "668": "Sao Tome and Principe",
    "669": "Eswatini", "670": "Chad", "671": "Togo", "672": "Tunisia",
    "674": "Tanzania", "675": "Uganda", "676": "DR Congo", "677": "Tanzania",
    "678": "Zambia", "679": "Zimbabwe", "701": "Argentina", "710": "Brazil",
    "720": "Bolivia", "725": "Chile", "730": "Colombia", "735": "Ecuador",
    "740": "Falkland Islands", "745": "French Guiana", "750": "Guyana",
    "755": "Paraguay", "760": "Peru", "765": "Suriname", "770": "Uruguay",
    "775": "Venezuela",
}


def _parse_lat_lon(raw_q: str) -> tuple[str, str] | None:
    """Parse 'lat,lon' or 'lat lon' coordinates if present."""
    m = re.fullmatch(r"\s*(-?\d+(?:\.\d+)?)\s*[,;\s]\s*(-?\d+(?:\.\d+)?)\s*", raw_q)
    if not m:
        return None
    lat, lon = float(m.group(1)), float(m.group(2))
    if -90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0:
        return f"{lat:.4f}", f"{lon:.4f}"
    return None


def _extract_nested(payload: Any, path: str | None) -> Any:
    """Extract a nested value from a JSON dict/list using a dotted path."""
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


def _format_template(obj: Any, raw_q: str, coords: tuple[str, str] | None = None) -> Any:
    """Recursively substitute {q}, {q_url}, {q_path}, {q_upper}, {q_lower}, {lat}, {lon}."""
    q_url = quote_plus(raw_q)
    q_path = quote(raw_q, safe="")
    q_upper = raw_q.upper()
    q_lower = raw_q.lower()
    lat, lon = coords if coords else ("0.0", "0.0")
    if isinstance(obj, str):
        return (
            obj.replace("{q_url}", q_url)
            .replace("{q_path}", q_path)
            .replace("{q_upper}", q_upper)
            .replace("{q_lower}", q_lower)
            .replace("{lat}", lat)
            .replace("{lon}", lon)
            .replace("{q}", raw_q)
        )
    if isinstance(obj, dict):
        return {k: _format_template(v, raw_q, coords) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_format_template(v, raw_q, coords) for v in obj]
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


def _validate_target(spec: dict[str, Any], q: str) -> str | None:
    """Validate format constraints before issuing network calls; returns skip note or None."""
    fmt = spec.get("requires_format")
    if not fmt:
        return None
    if fmt == "icao24" and not re.fullmatch(r"[0-9a-fA-F]{6}", q):
        return "Requires 6-character hex ICAO24 address"
    if fmt == "mmsi" and not re.fullmatch(r"\d{9}", q):
        return "Requires 9-digit MMSI number"
    if fmt == "vin" and not re.fullmatch(r"[A-HJ-NPR-Z0-9]{17}", q.upper()):
        return "Requires 17-character VIN"
    if fmt == "evm" and not re.fullmatch(r"0x[0-9a-fA-F]{40}", q):
        return "Requires 0x-prefixed 40-hex EVM address"
    if fmt == "btc" and not re.fullmatch(r"(1|3|bc1)[a-zA-HJ-NP-Z0-9]{25,60}", q):
        return "Requires Bitcoin address"
    if fmt == "latlon" and _parse_lat_lon(q) is None:
        return "Requires 'lat,lon' coordinates"
    if fmt == "digits" and not re.fullmatch(r"\d{3,15}", q):
        return "Requires numeric identifier"
    if fmt == "ens" and "." not in q:
        return "Requires domain-style Web3 name (e.g. name.eth)"
    return None


def _probe_json_api(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    """Query a public JSON API endpoint and return a normalized KeryxOSINT result."""
    module_name = spec["name"]
    category = spec["category"]
    q = (target_value or "").strip()
    if not q:
        return make_result(module_name, category, target_value, found=False, error="Empty target value")

    skip_reason = _validate_target(spec, q)
    if skip_reason:
        return make_result(
            module_name,
            category,
            q,
            found=False,
            url=spec.get("home_url"),
            data={"note": skip_reason},
        )

    coords = _parse_lat_lon(q)
    url = _format_template(spec["url"], q, coords)
    method = spec.get("method", "GET").upper()
    params = _format_template(spec.get("params"), q, coords) if spec.get("params") else None
    json_body = _format_template(spec.get("json_body"), q, coords) if spec.get("json_body") else None
    headers = {"Accept": "application/json"}
    if spec.get("headers"):
        headers.update(spec["headers"])

    if method == "POST":
        resp, err, _ = safe_post(url, params=params, json_body=json_body, headers=headers, timeout=10)
    else:
        resp, err, _ = safe_get(url, params=params, headers=headers, timeout=10)

    display_url = spec.get("display_url")
    display_url = _format_template(display_url, q, coords) if display_url else url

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
        return make_result(module_name, category, q, found=False, url=display_url, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or payload is None:
        return make_result(module_name, category, q, found=False, url=display_url, error=j_err or "Invalid JSON")

    result_key = spec.get("result_key")
    items = _extract_nested(payload, result_key) if result_key else payload

    if isinstance(items, dict):
        if items.get("error") or items.get("errors") or items.get("status") == "fail":
            return make_result(
                module_name,
                category,
                q,
                found=False,
                url=display_url,
                error=str(items.get("error") or items.get("errors") or items.get("message") or "API error")[:160],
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
        for tk in ("total", "total_results", "totalCount", "count", "Total", "Count"):
            if isinstance(payload, dict) and isinstance(payload.get(tk), int):
                total = payload[tk]
                break
        return make_result(
            module_name,
            category,
            q,
            found=True,
            url=display_url,
            data={"count": total if total is not None else len(items), "results": summarized},
        )

    return make_result(module_name, category, q, found=False, url=display_url)


def _probe_html_endpoint(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    """Query a public HTML/XML endpoint and check for real entity matches."""
    module_name = spec["name"]
    category = spec["category"]
    q = (target_value or "").strip()
    if not q:
        return make_result(module_name, category, target_value, found=False, error="Empty target value")

    skip_reason = _validate_target(spec, q)
    if skip_reason:
        return make_result(module_name, category, q, found=False, url=spec.get("home_url"), data={"note": skip_reason})

    url = _format_template(spec["url"], q, _parse_lat_lon(q))
    resp, err, _ = safe_get(
        url,
        headers={"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
        timeout=10,
    )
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
    if any(m in low for m in ("no results found", "0 results", "not found", "no records found")):
        return make_result(module_name, category, q, found=False, url=url)

    pattern = spec.get("match_regex")
    matches: list[str] = []
    if pattern:
        matches = [re.sub(r"<[^>]+>", " ", m).strip()[:160] for m in re.findall(pattern, body, re.I | re.S)[:10]]
    token = q.split()[0].lower()
    if matches and (token in low or len(token) < 3):
        return make_result(module_name, category, q, found=True, url=url, data={"count": len(matches), "matches": matches})
    return make_result(module_name, category, q, found=False, url=url)


def _probe_dork(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    """Run a scoped site/keyword dork via DuckDuckGo & Bing without CAPTCHA bypass."""
    module_name = spec["name"]
    category = spec["category"]
    q = (target_value or "").strip()
    if not q:
        return make_result(module_name, category, target_value, found=False, error="Empty target value")

    skip_reason = _validate_target(spec, q)
    if skip_reason:
        return make_result(module_name, category, q, found=False, url=spec.get("home_url"), data={"note": skip_reason})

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
                "domain_group": spec["domain_group"],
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


def _probe_decoder(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    """Run deterministic offline registry decoders (MMSI MID, VIN WMI, ICAO24 block)."""
    module_name = spec["name"]
    category = spec["category"]
    q = (target_value or "").strip()
    if not q:
        return make_result(module_name, category, target_value, found=False, error="Empty target value")

    decoder_id = spec.get("decoder_id")
    if decoder_id == "mmsi_mid":
        digits = re.sub(r"\D", "", q)
        if len(digits) != 9:
            return make_result(module_name, category, q, found=False, url=spec.get("home_url"), data={"note": "Requires 9-digit MMSI"})
        mid = digits[:3]
        if digits.startswith("00"):
            mid = digits[2:5]
            station_type = "Coast Station"
        elif digits.startswith("0"):
            mid = digits[1:4]
            station_type = "Group of Ships"
        elif digits.startswith("111"):
            mid = digits[3:6]
            station_type = "SAR Aircraft"
        elif digits.startswith("99"):
            mid = digits[2:5]
            station_type = "Aids to Navigation (AtoN)"
        elif digits.startswith("98"):
            mid = digits[2:5]
            station_type = "Auxiliary Craft"
        else:
            station_type = "Ship Station"
        flag = _MMSI_MID_MAP.get(mid)
        if not flag:
            return make_result(module_name, category, q, found=False, url=spec.get("home_url"), data={"mid": mid})
        return make_result(
            module_name,
            category,
            q,
            found=True,
            url=spec.get("home_url"),
            data={"mmsi": digits, "mid": mid, "flag_state": flag, "station_type": station_type},
        )

    if decoder_id == "icao24_block":
        hx = q.upper()
        if not re.fullmatch(r"[0-9A-F]{6}", hx):
            return make_result(module_name, category, q, found=False, url=spec.get("home_url"), data={"note": "Requires 6-hex ICAO24"})
        val = int(hx, 16)
        blocks = (
            (0xA00000, 0xAFFFFF, "United States (FAA)"),
            (0x400000, 0x43FFFF, "United Kingdom (CAA)"),
            (0xC00000, 0xC3FFFF, "Canada (Transport Canada)"),
            (0x3C0000, 0x3FFFFF, "Germany (LBA)"),
            (0x380000, 0x3BFFFF, "France (DGAC)"),
            (0x7C0000, 0x7FFFFF, "Australia (CASA)"),
            (0x800000, 0x83FFFF, "India (DGCA)"),
            (0x840000, 0x87FFFF, "Japan (JCAB)"),
            (0x780000, 0x7BFFFF, "China (CAAC)"),
            (0xE40000, 0xE7FFFF, "Brazil (ANAC)"),
            (0x480000, 0x487FFF, "Netherlands"),
            (0x4B0000, 0x4B7FFF, "Switzerland (FOCA)"),
            (0x300000, 0x33FFFF, "Italy (ENAC)"),
            (0x340000, 0x37FFFF, "Spain (AESA)"),
        )
        country = next((c for lo, hi, c in blocks if lo <= val <= hi), "Other ICAO Allocation")
        return make_result(
            module_name,
            category,
            q,
            found=True,
            url=spec.get("home_url"),
            data={"icao24": hx, "decimal": val, "allocation": country},
        )

    return make_result(module_name, category, q, found=False, url=spec.get("home_url"))


def _run_spec(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    """Dispatch a module specification to the appropriate probe helper."""
    try:
        kind = spec["kind"]
        if kind == "json_api":
            return _probe_json_api(spec, target_value)
        if kind == "html":
            return _probe_html_endpoint(spec, target_value)
        if kind == "decoder":
            return _probe_decoder(spec, target_value)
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


def _api_spec(
    mod_id: int,
    name: str,
    domain_group: str,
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
    requires_format: str | None = None,
    target_types: tuple[str, ...] = ("keyword",),
) -> dict[str, Any]:
    """Create a declarative JSON API module specification."""
    return {
        "id": mod_id,
        "name": name,
        "domain_group": domain_group,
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
        "requires_format": requires_format,
        "target_types": target_types,
    }


def _html_spec(
    mod_id: int,
    name: str,
    domain_group: str,
    category: str,
    label: str,
    url: str,
    match_regex: str,
    *,
    home_url: str | None = None,
    requires_format: str | None = None,
    target_types: tuple[str, ...] = ("keyword",),
) -> dict[str, Any]:
    """Create a declarative HTML/XML endpoint module specification."""
    return {
        "id": mod_id,
        "name": name,
        "domain_group": domain_group,
        "category": category,
        "label": label,
        "kind": "html",
        "priority": 2,
        "url": url,
        "match_regex": match_regex,
        "home_url": home_url or url,
        "requires_format": requires_format,
        "target_types": target_types,
    }


def _dork_spec(
    mod_id: int,
    name: str,
    domain_group: str,
    category: str,
    label: str,
    dork: str,
    home_url: str,
    *,
    requires_format: str | None = None,
    target_types: tuple[str, ...] = ("keyword",),
) -> dict[str, Any]:
    """Create a declarative dork module specification."""
    return {
        "id": mod_id,
        "name": name,
        "domain_group": domain_group,
        "category": category,
        "label": label,
        "kind": "dork",
        "priority": 3,
        "dork": dork,
        "home_url": home_url,
        "requires_format": requires_format,
        "target_types": target_types,
    }


def _decoder_spec(
    mod_id: int,
    name: str,
    domain_group: str,
    category: str,
    label: str,
    decoder_id: str,
    home_url: str,
    *,
    target_types: tuple[str, ...],
) -> dict[str, Any]:
    """Create a declarative offline registry decoder module specification."""
    return {
        "id": mod_id,
        "name": name,
        "domain_group": domain_group,
        "category": category,
        "label": label,
        "kind": "decoder",
        "priority": 1,
        "decoder_id": decoder_id,
        "home_url": home_url,
        "target_types": target_types,
    }


MODULE_SPECS: tuple[dict[str, Any], ...] = (
    # =========================================================================
    # 1. AVIATION & MARITIME PUBLIC REGISTRIES (4421-4495, 75 modules)
    # =========================================================================
    _api_spec(
        4421, "opensky_state_icao24", "Aviation", "aviation_registry",
        "OpenSky Network Live State Vector (ICAO24)",
        "https://opensky-network.org/api/states/all?icao24={q_lower}",
        result_key="states", requires_format="icao24",
        home_url="https://opensky-network.org/", target_types=("icao24",),
    ),
    _api_spec(
        4422, "opensky_flights_aircraft", "Aviation", "aviation_registry",
        "OpenSky Network Historical Flights by Aircraft",
        "https://opensky-network.org/api/flights/aircraft?icao24={q_lower}&begin=1700000000&end=1700604800",
        requires_format="icao24", home_url="https://opensky-network.org/", target_types=("icao24",),
    ),
    _api_spec(
        4423, "opensky_tracks_icao24", "Aviation", "aviation_registry",
        "OpenSky Network Aircraft Track",
        "https://opensky-network.org/api/tracks/all?icao24={q_lower}&time=0",
        requires_format="icao24", home_url="https://opensky-network.org/", target_types=("icao24",),
    ),
    _api_spec(
        4424, "adsbdb_aircraft_icao24", "Aviation", "aviation_registry",
        "ADSBdb Aircraft Registry (ICAO24)",
        "https://api.adsbdb.com/v0/aircraft/{q_upper}",
        result_key="response.aircraft", requires_format="icao24",
        home_url="https://www.adsbdb.com/", target_types=("icao24",),
    ),
    _api_spec(
        4425, "adsbdb_callsign_route", "Aviation", "aviation_registry",
        "ADSBdb Callsign & Route Lookup",
        "https://api.adsbdb.com/v0/callsign/{q_upper}",
        result_key="response.flightroute",
        home_url="https://www.adsbdb.com/", target_types=("icao24", "keyword"),
    ),
    _api_spec(
        4426, "adsbdb_airline_code", "Aviation", "aviation_registry",
        "ADSBdb Airline Lookup",
        "https://api.adsbdb.com/v0/airline/{q_upper}",
        result_key="response", home_url="https://www.adsbdb.com/", target_types=("company", "keyword"),
    ),
    _decoder_spec(
        4427, "icao24_hex_block_decoder", "Aviation", "aviation_registry",
        "ICAO 24-bit Aircraft Address Block Decoder",
        "icao24_block", "https://www.icao.int/", target_types=("icao24",),
    ),
    _api_spec(
        4428, "awc_metar_airport", "Aviation", "aviation_registry",
        "NOAA Aviation Weather Center METAR API",
        "https://aviationweather.gov/api/data/metar?ids={q_upper}&format=json",
        home_url="https://aviationweather.gov/", target_types=("location", "keyword"),
    ),
    _api_spec(
        4429, "awc_taf_airport", "Aviation", "aviation_registry",
        "NOAA Aviation Weather Center TAF API",
        "https://aviationweather.gov/api/data/taf?ids={q_upper}&format=json",
        home_url="https://aviationweather.gov/", target_types=("location", "keyword"),
    ),
    _api_spec(
        4430, "awc_airport_info", "Aviation", "aviation_registry",
        "NOAA Aviation Weather Center Airport Info API",
        "https://aviationweather.gov/api/data/airport?ids={q_upper}&format=json",
        home_url="https://aviationweather.gov/", target_types=("location", "keyword"),
    ),
    _api_spec(
        4431, "awc_navaid_info", "Aviation", "aviation_registry",
        "NOAA Aviation Weather Center Navaid API",
        "https://aviationweather.gov/api/data/navaid?ids={q_upper}&format=json",
        home_url="https://aviationweather.gov/", target_types=("location", "keyword"),
    ),
    _api_spec(
        4432, "awc_airsigmet_feed", "Aviation", "aviation_registry",
        "NOAA Aviation Weather Center AIRMET/SIGMET",
        "https://aviationweather.gov/api/data/airsigmet?format=json",
        home_url="https://aviationweather.gov/", target_types=("location", "keyword"),
    ),
    _api_spec(
        4433, "faa_airport_status", "Aviation", "aviation_registry",
        "FAA NAS Airport Status JSON API",
        "https://nasstatus.faa.gov/api/airport-status-information",
        home_url="https://nasstatus.faa.gov/", target_types=("location", "keyword"),
    ),
    _html_spec(
        4434, "faa_n_number_registry", "Aviation", "aviation_registry",
        "FAA Civil Aviation N-Number Registry",
        "https://registry.faa.gov/AircraftInquiry/Search/NNumberResult?nNumberTxt={q_upper}",
        r"(Manufacturer Name|Serial Number|Owner Name|N\d{1,5}[A-Z]{0,2})",
        home_url="https://registry.faa.gov/AircraftInquiry/", target_types=("icao24", "keyword"),
    ),
    _dork_spec(
        4435, "faa_sdr_service_difficulty", "Aviation", "aviation_registry",
        "FAA Service Difficulty Reports (SDR)",
        'site:av-info.faa.gov "{q}"',
        "https://av-info.faa.gov/", target_types=_AVIATION_TYPES,
    ),
    _dork_spec(
        4436, "faa_part107_uas_registry", "Aviation", "aviation_registry",
        "FAA UAS & Part 107 Waivers",
        'site:faa.gov/uas "{q}"',
        "https://www.faa.gov/uas", target_types=_AVIATION_TYPES,
    ),
    _dork_spec(
        4437, "uk_caa_ginfo_registry", "Aviation", "aviation_registry",
        "UK CAA G-INFO Aircraft Register",
        'site:caa.co.uk/aircraft-register "{q}"',
        "https://www.caa.co.uk/aircraft-register/g-info/", target_types=_AVIATION_TYPES,
    ),
    _dork_spec(
        4438, "transport_canada_ccar", "Aviation", "aviation_registry",
        "Transport Canada Civil Aircraft Register (CCAR)",
        'site:wwwapps.tc.gc.ca/Saf-Sec-Sur/2/ccarcs-riacc "{q}"',
        "https://wwwapps.tc.gc.ca/Saf-Sec-Sur/2/ccarcs-riacc/", target_types=_AVIATION_TYPES,
    ),
    _dork_spec(
        4439, "easa_type_certificates", "Aviation", "aviation_registry",
        "EASA Type Certificate Data Sheets",
        'site:easa.europa.eu "{q}"',
        "https://www.easa.europa.eu/", target_types=_AVIATION_TYPES,
    ),
    _dork_spec(
        4440, "casa_australia_vh_register", "Aviation", "aviation_registry",
        "CASA Australia VH Aircraft Register",
        'site:casa.gov.au "{q}"',
        "https://www.casa.gov.au/", target_types=_AVIATION_TYPES,
    ),
    _dork_spec(
        4441, "nz_caa_zk_register", "Aviation", "aviation_registry",
        "New Zealand CAA ZK Aircraft Register",
        'site:aviation.govt.nz "{q}"',
        "https://www.aviation.govt.nz/", target_types=_AVIATION_TYPES,
    ),
    _dork_spec(
        4442, "irish_iaa_aircraft_register", "Aviation", "aviation_registry",
        "Irish Aviation Authority (IAA) Register",
        'site:iaa.ie "{q}"',
        "https://www.iaa.ie/", target_types=_AVIATION_TYPES,
    ),
    _dork_spec(
        4443, "swiss_foca_aircraft_register", "Aviation", "aviation_registry",
        "Swiss FOCA Aircraft Register",
        'site:bazl.admin.ch "{q}"',
        "https://www.bazl.admin.ch/", target_types=_AVIATION_TYPES,
    ),
    _dork_spec(
        4444, "german_lba_aviation", "Aviation", "aviation_registry",
        "German Luftfahrt-Bundesamt (LBA)",
        'site:lba.de "{q}"',
        "https://www.lba.de/", target_types=_AVIATION_TYPES,
    ),
    _dork_spec(
        4445, "french_dgac_immatriculation", "Aviation", "aviation_registry",
        "French DGAC Immatriculation Aeronefs",
        'site:immat.aviation-civile.gouv.fr "{q}"',
        "https://immat.aviation-civile.gouv.fr/", target_types=_AVIATION_TYPES,
    ),
    _dork_spec(
        4446, "italian_enac_register", "Aviation", "aviation_registry",
        "Italian ENAC Civil Aviation Registry",
        'site:enac.gov.it "{q}"',
        "https://www.enac.gov.it/", target_types=_AVIATION_TYPES,
    ),
    _dork_spec(
        4447, "spanish_aesa_register", "Aviation", "aviation_registry",
        "Spanish AESA Aviation Safety Agency",
        'site:seguridadaerea.gob.es "{q}"',
        "https://www.seguridadaerea.gob.es/", target_types=_AVIATION_TYPES,
    ),
    _dork_spec(
        4448, "brazil_anac_rab", "Aviation", "aviation_registry",
        "Brazil ANAC Registro Aeronautico Brasileiro (RAB)",
        'site:anac.gov.br "{q}"',
        "https://www.gov.br/anac/", target_types=_AVIATION_TYPES,
    ),
    _dork_spec(
        4449, "india_dgca_aircraft", "Aviation", "aviation_registry",
        "India DGCA Civil Aviation Register",
        'site:dgca.gov.in "{q}"',
        "https://www.dgca.gov.in/", target_types=_AVIATION_TYPES,
    ),
    _dork_spec(
        4450, "singapore_caas_register", "Aviation", "aviation_registry",
        "Singapore CAAS Aviation Registry",
        'site:caas.gov.sg "{q}"',
        "https://www.caas.gov.sg/", target_types=_AVIATION_TYPES,
    ),
    _dork_spec(
        4451, "ntsb_aviation_accidents", "Aviation", "aviation_registry",
        "US NTSB Aviation Accident Database",
        'site:ntsb.gov "{q}"',
        "https://www.ntsb.gov/", target_types=_AVIATION_TYPES,
    ),
    _dork_spec(
        4452, "aviation_safety_network", "Aviation", "aviation_registry",
        "Aviation Safety Network (ASN) Occurrences",
        'site:asn.flightsafety.org "{q}"',
        "https://asn.flightsafety.org/", target_types=_AVIATION_TYPES,
    ),
    _dork_spec(
        4453, "avherald_incidents", "Aviation", "aviation_registry",
        "The Aviation Herald Incident Reports",
        'site:avherald.com "{q}"',
        "https://avherald.com/", target_types=_AVIATION_TYPES,
    ),
    _dork_spec(
        4454, "planespotters_fleet", "Aviation", "aviation_registry",
        "Planespotters.net Airframe History",
        'site:planespotters.net "{q}"',
        "https://www.planespotters.net/", target_types=_AVIATION_TYPES,
    ),
    _dork_spec(
        4455, "airfleets_database", "Aviation", "aviation_registry",
        "Airfleets.net Aircraft Production List",
        'site:airfleets.net "{q}"',
        "https://www.airfleets.net/", target_types=_AVIATION_TYPES,
    ),
    _dork_spec(
        4456, "jetphotos_airframe", "Aviation", "aviation_registry",
        "JetPhotos Aircraft Sightings",
        'site:jetphotos.com "{q}"',
        "https://www.jetphotos.com/", target_types=_AVIATION_TYPES,
    ),
    _dork_spec(
        4457, "ourairports_directory", "Aviation", "aviation_registry",
        "OurAirports Open Airport Directory",
        'site:ourairports.com "{q}"',
        "https://ourairports.com/", target_types=("location", "keyword"),
    ),
    _dork_spec(
        4458, "skyvector_aeronautical", "Aviation", "aviation_registry",
        "SkyVector Aeronautical Charts & Airports",
        'site:skyvector.com "{q}"',
        "https://skyvector.com/", target_types=("location", "keyword"),
    ),
    _decoder_spec(
        4459, "mmsi_mid_flag_decoder", "Maritime", "maritime_registry",
        "ITU Maritime MMSI MID Flag State Decoder",
        "mmsi_mid", "https://www.itu.int/en/ITU-R/terrestrial/fms/Pages/mid.aspx",
        target_types=("mmsi",),
    ),
    _api_spec(
        4460, "noaa_tides_station", "Maritime", "maritime_registry",
        "NOAA Tides & Currents Station Metadata API",
        "https://api.tidesandcurrents.noaa.gov/mdapi/prod/webapi/stations/{q}.json",
        result_key="stations", requires_format="digits",
        home_url="https://tidesandcurrents.noaa.gov/", target_types=("location", "keyword"),
    ),
    _api_spec(
        4461, "unlocode_port_wikidata", "Maritime", "maritime_registry",
        "UN/LOCODE & Maritime Port Lookup (Wikidata)",
        "https://www.wikidata.org/w/api.php?action=wbsearchentities&search={q_url}%20port&language=en&format=json",
        result_key="search", home_url="https://unece.org/trade/cefact/unlocode-code-list-country-and-territory",
        target_types=("location", "keyword"),
    ),
    _dork_spec(
        4462, "equasis_ship_registry", "Maritime", "maritime_registry",
        "Equasis Public Ship & Safety Registry",
        'site:equasis.org "{q}"',
        "https://www.equasis.org/", target_types=_MARITIME_TYPES,
    ),
    _dork_spec(
        4463, "imo_gisis_maritime", "Maritime", "maritime_registry",
        "IMO GISIS Global Integrated Shipping Information",
        'site:gisis.imo.org "{q}"',
        "https://gisis.imo.org/", target_types=_MARITIME_TYPES,
    ),
    _dork_spec(
        4464, "uscg_psix_vessel", "Maritime", "maritime_registry",
        "USCG Port State Information Exchange (PSIX)",
        'site:cgmix.uscg.mil/psix "{q}"',
        "https://cgmix.uscg.mil/psix/", target_types=_MARITIME_TYPES,
    ),
    _dork_spec(
        4465, "paris_mou_psc", "Maritime", "maritime_registry",
        "Paris MoU Port State Control Inspections",
        'site:parismou.org "{q}"',
        "https://www.parismou.org/", target_types=_MARITIME_TYPES,
    ),
    _dork_spec(
        4466, "tokyo_mou_psc", "Maritime", "maritime_registry",
        "Tokyo MoU Asia-Pacific Port State Control",
        'site:tokyo-mou.org "{q}"',
        "https://www.tokyo-mou.org/", target_types=_MARITIME_TYPES,
    ),
    _dork_spec(
        4467, "lloyds_register_class", "Maritime", "maritime_registry",
        "Lloyd's Register Class Direct",
        'site:lr.org "{q}"',
        "https://www.lr.org/", target_types=_MARITIME_TYPES,
    ),
    _dork_spec(
        4468, "dnv_vessel_register", "Maritime", "maritime_registry",
        "DNV Vessel Register",
        'site:vesselregister.dnv.com "{q}"',
        "https://vesselregister.dnv.com/", target_types=_MARITIME_TYPES,
    ),
    _dork_spec(
        4469, "abs_eagle_record", "Maritime", "maritime_registry",
        "American Bureau of Shipping (ABS) Record",
        'site:eagle.org "{q}"',
        "https://ww2.eagle.org/", target_types=_MARITIME_TYPES,
    ),
    _dork_spec(
        4470, "bureau_veritas_marine", "Maritime", "maritime_registry",
        "Bureau Veritas Marine & Offshore Register",
        'site:marine-offshore.bureauveritas.com "{q}"',
        "https://marine-offshore.bureauveritas.com/", target_types=_MARITIME_TYPES,
    ),
    _dork_spec(
        4471, "classnk_register", "Maritime", "maritime_registry",
        "ClassNK Register of Ships",
        'site:classnk.or.jp "{q}"',
        "https://www.classnk.or.jp/", target_types=_MARITIME_TYPES,
    ),
    _dork_spec(
        4472, "rina_marine_register", "Maritime", "maritime_registry",
        "RINA Naval & Merchant Vessel Register",
        'site:rina.org "{q}"',
        "https://www.rina.org/", target_types=_MARITIME_TYPES,
    ),
    _dork_spec(
        4473, "korean_register_ships", "Maritime", "maritime_registry",
        "Korean Register (KR) Fleet Database",
        'site:krs.co.kr "{q}"',
        "https://www.krs.co.kr/", target_types=_MARITIME_TYPES,
    ),
    _dork_spec(
        4474, "marinetraffic_vessel", "Maritime", "maritime_registry",
        "MarineTraffic Public Vessel Directory",
        'site:marinetraffic.com "{q}"',
        "https://www.marinetraffic.com/", target_types=_MARITIME_TYPES,
    ),
    _dork_spec(
        4475, "vesselfinder_public", "Maritime", "maritime_registry",
        "VesselFinder AIS Vessel Profiles",
        'site:vesselfinder.com "{q}"',
        "https://www.vesselfinder.com/", target_types=_MARITIME_TYPES,
    ),
    _dork_spec(
        4476, "myshiptracking_ais", "Maritime", "maritime_registry",
        "MyShipTracking AIS Vessel Database",
        'site:myshiptracking.com "{q}"',
        "https://www.myshiptracking.com/", target_types=_MARITIME_TYPES,
    ),
    _dork_spec(
        4477, "fleetmon_vessels", "Maritime", "maritime_registry",
        "FleetMon Maritime Vessel Database",
        'site:fleetmon.com "{q}"',
        "https://www.fleetmon.com/", target_types=_MARITIME_TYPES,
    ),
    _dork_spec(
        4478, "shipspotting_archive", "Maritime", "maritime_registry",
        "ShipSpotting Vessel Photo Archive",
        'site:shipspotting.com "{q}"',
        "https://www.shipspotting.com/", target_types=_MARITIME_TYPES,
    ),
    _dork_spec(
        4479, "balticshipping_vessels", "Maritime", "maritime_registry",
        "BalticShipping Vessel & Crew Directory",
        'site:balticshipping.com "{q}"',
        "https://www.balticshipping.com/", target_types=_MARITIME_TYPES,
    ),
    _dork_spec(
        4480, "panama_maritime_registry", "Maritime", "maritime_registry",
        "Panama Maritime Authority (AMP) Ship Registry",
        'site:amp.gob.pa "{q}"',
        "https://amp.gob.pa/", target_types=_MARITIME_TYPES,
    ),
    _dork_spec(
        4481, "liberia_liscr_registry", "Maritime", "maritime_registry",
        "Liberian Registry (LISCR) Vessel Lookup",
        'site:liscr.com "{q}"',
        "https://www.liscr.com/", target_types=_MARITIME_TYPES,
    ),
    _dork_spec(
        4482, "marshall_islands_iri", "Maritime", "maritime_registry",
        "Marshall Islands Maritime Registry (IRI)",
        'site:register-iri.com "{q}"',
        "https://www.register-iri.com/", target_types=_MARITIME_TYPES,
    ),
    _dork_spec(
        4483, "bahamas_maritime_authority", "Maritime", "maritime_registry",
        "Bahamas Maritime Authority (BMA)",
        'site:bahamasmaritime.com "{q}"',
        "https://www.bahamasmaritime.com/", target_types=_MARITIME_TYPES,
    ),
    _dork_spec(
        4484, "malta_ship_registry", "Maritime", "maritime_registry",
        "Transport Malta Merchant Shipping Directorate",
        'site:transport.gov.mt "{q}"',
        "https://www.transport.gov.mt/", target_types=_MARITIME_TYPES,
    ),
    _dork_spec(
        4485, "cyprus_shipping_registry", "Maritime", "maritime_registry",
        "Cyprus Shipping Deputy Ministry",
        'site:dms.gov.cy "{q}"',
        "https://www.dms.gov.cy/", target_types=_MARITIME_TYPES,
    ),
    _dork_spec(
        4486, "uk_ship_register", "Maritime", "maritime_registry",
        "UK Ship Register (MCA)",
        'site:ukshipregister.co.uk "{q}"',
        "https://www.ukshipregister.co.uk/", target_types=_MARITIME_TYPES,
    ),
    _dork_spec(
        4487, "norway_nis_nor_register", "Maritime", "maritime_registry",
        "Norwegian International Ship Register (NIS/NOR)",
        'site:sdir.no "{q}"',
        "https://www.sdir.no/", target_types=_MARITIME_TYPES,
    ),
    _dork_spec(
        4488, "denmark_dma_ships", "Maritime", "maritime_registry",
        "Danish Maritime Authority (DMA) Ship Register",
        'site:dma.dk "{q}"',
        "https://www.dma.dk/", target_types=_MARITIME_TYPES,
    ),
    _dork_spec(
        4489, "singapore_mpa_registry", "Maritime", "maritime_registry",
        "Maritime and Port Authority of Singapore (MPA)",
        'site:mpa.gov.sg "{q}"',
        "https://www.mpa.gov.sg/", target_types=_MARITIME_TYPES,
    ),
    _dork_spec(
        4490, "hong_kong_mardep", "Maritime", "maritime_registry",
        "Hong Kong Marine Department Ship Register",
        'site:mardep.gov.hk "{q}"',
        "https://www.mardep.gov.hk/", target_types=_MARITIME_TYPES,
    ),
    _dork_spec(
        4491, "australia_amsa_ships", "Maritime", "maritime_registry",
        "Australian Maritime Safety Authority (AMSA)",
        'site:amsa.gov.au "{q}"',
        "https://www.amsa.gov.au/", target_types=_MARITIME_TYPES,
    ),
    _dork_spec(
        4492, "canada_vessel_registry", "Maritime", "maritime_registry",
        "Transport Canada Vessel Registration Query",
        'site:tc.canada.ca "{q}" vessel',
        "https://tc.canada.ca/", target_types=_MARITIME_TYPES,
    ),
    _dork_spec(
        4493, "nga_world_port_index", "Maritime", "maritime_registry",
        "NGA Maritime Safety World Port Index",
        'site:msi.nga.mil "{q}"',
        "https://msi.nga.mil/", target_types=("location", "keyword"),
    ),
    _dork_spec(
        4494, "uscg_navcen_ais", "Maritime", "maritime_registry",
        "USCG Navigation Center (NAVCEN)",
        'site:navcen.uscg.gov "{q}"',
        "https://www.navcen.uscg.gov/", target_types=_MARITIME_TYPES,
    ),
    _dork_spec(
        4495, "global_fishing_watch", "Maritime", "maritime_registry",
        "Global Fishing Watch Public Vessel Registry",
        'site:globalfishingwatch.org "{q}"',
        "https://globalfishingwatch.org/", target_types=_MARITIME_TYPES,
    ),

    # =========================================================================
    # 2. RADIO, SPECTRUM, TELECOM & VEHICLE/VIN REGISTRIES (4496-4570, 75 modules)
    # =========================================================================
    _api_spec(
        4496, "fcc_uls_license_search", "Radio & Spectrum", "radio_spectrum",
        "FCC ULS Public License Search JSON API",
        "https://data.fcc.gov/api/license-view/basicSearch/getLicenses?searchValue={q_url}&format=json",
        result_key="Licenses.License", home_url="https://wireless2.fcc.gov/UlsApp/UlsSearch/searchLicense.jsp",
        target_types=_RADIO_TYPES,
    ),
    _api_spec(
        4497, "callook_fcc_ham", "Radio & Spectrum", "radio_spectrum",
        "Callook.info FCC Amateur Callsign JSON API",
        "https://callook.info/{q_upper}/json",
        home_url="https://callook.info/", target_types=("keyword",),
    ),
    _api_spec(
        4498, "hamdb_callsign_api", "Radio & Spectrum", "radio_spectrum",
        "HamDB Amateur Radio Callsign JSON API",
        "https://api.hamdb.org/{q_upper}/json/keryxosint",
        result_key="hamdb.callsign", home_url="https://hamdb.org/", target_types=("keyword",),
    ),
    _api_spec(
        4499, "satnogs_satellites_api", "Radio & Spectrum", "radio_spectrum",
        "SatNOGS DB Satellites API",
        "https://db.satnogs.org/api/satellites/?format=json&search={q_url}",
        home_url="https://db.satnogs.org/", target_types=("keyword",),
    ),
    _api_spec(
        4500, "satnogs_transmitters_api", "Radio & Spectrum", "radio_spectrum",
        "SatNOGS DB RF Transmitters API",
        "https://db.satnogs.org/api/transmitters/?format=json&search={q_url}",
        home_url="https://db.satnogs.org/", target_types=("keyword",),
    ),
    _api_spec(
        4501, "satnogs_stations_api", "Radio & Spectrum", "radio_spectrum",
        "SatNOGS Network Ground Stations API",
        "https://network.satnogs.org/api/stations/?format=json&name={q_url}",
        home_url="https://network.satnogs.org/", target_types=("location", "keyword"),
    ),
    _api_spec(
        4502, "celestrak_gp_name", "Radio & Spectrum", "radio_spectrum",
        "CelesTrak NORAD GP Orbital Elements API",
        "https://celestrak.org/NORAD/elements/gp.php?NAME={q_url}&FORMAT=json",
        home_url="https://celestrak.org/", target_types=("keyword",),
    ),
    _api_spec(
        4503, "celestrak_satcat_name", "Radio & Spectrum", "radio_spectrum",
        "CelesTrak SATCAT Satellite Catalog API",
        "https://celestrak.org/satcat/records.php?NAME={q_url}&FORMAT=json",
        home_url="https://celestrak.org/", target_types=("keyword",),
    ),
    _api_spec(
        4504, "peeringdb_net_search", "Telecom & Network", "telecom_infra",
        "PeeringDB Network / ASN Search API",
        "https://www.peeringdb.com/api/net?name__icontains={q_url}",
        result_key="data", home_url="https://www.peeringdb.com/", target_types=("domain", "company", "keyword"),
    ),
    _api_spec(
        4505, "peeringdb_org_search", "Telecom & Network", "telecom_infra",
        "PeeringDB Organization Search API",
        "https://www.peeringdb.com/api/org?name__icontains={q_url}",
        result_key="data", home_url="https://www.peeringdb.com/", target_types=("company", "keyword"),
    ),
    _api_spec(
        4506, "peeringdb_ix_search", "Telecom & Network", "telecom_infra",
        "PeeringDB Internet Exchange (IXP) Search API",
        "https://www.peeringdb.com/api/ix?name__icontains={q_url}",
        result_key="data", home_url="https://www.peeringdb.com/", target_types=("location", "company", "keyword"),
    ),
    _api_spec(
        4507, "peeringdb_fac_search", "Telecom & Network", "telecom_infra",
        "PeeringDB Colocation Facility Search API",
        "https://www.peeringdb.com/api/fac?name__icontains={q_url}",
        result_key="data", home_url="https://www.peeringdb.com/", target_types=("location", "company", "keyword"),
    ),
    _api_spec(
        4508, "ripestat_searchcomplete", "Telecom & Network", "telecom_infra",
        "RIPEstat Resource Searchcomplete API",
        "https://stat.ripe.net/data/searchcomplete/data.json?resource={q_url}",
        result_key="data.categories", home_url="https://stat.ripe.net/", target_types=("domain", "company", "keyword"),
    ),
    _api_spec(
        4509, "ripestat_whois_resource", "Telecom & Network", "telecom_infra",
        "RIPEstat WHOIS Registry API",
        "https://stat.ripe.net/data/whois/data.json?resource={q_url}",
        result_key="data.records", home_url="https://stat.ripe.net/", target_types=("domain", "keyword"),
    ),
    _api_spec(
        4510, "ripe_atlas_probes_country", "Telecom & Network", "telecom_infra",
        "RIPE Atlas Probes Directory API",
        "https://atlas.ripe.net/api/v2/probes/?description__icontains={q_url}",
        result_key="results", home_url="https://atlas.ripe.net/", target_types=("location", "keyword"),
    ),
    _api_spec(
        4511, "ripe_atlas_measurements", "Telecom & Network", "telecom_infra",
        "RIPE Atlas Public Measurements API",
        "https://atlas.ripe.net/api/v2/measurements/?target={q_url}",
        result_key="results", home_url="https://atlas.ripe.net/", target_types=("domain", "keyword"),
    ),
    _api_spec(
        4512, "nhtsa_vpic_vin_decoder", "Vehicle & VIN", "vehicle_registry",
        "NHTSA vPIC VIN Decoder JSON API",
        "https://vpic.nhtsa.dot.gov/api/vehicles/DecodeVinValues/{q_upper}?format=json",
        result_key="Results", requires_format="vin",
        home_url="https://vpic.nhtsa.dot.gov/decoder/", target_types=_VIN_TYPES,
    ),
    _api_spec(
        4513, "nhtsa_vpic_vin_extended", "Vehicle & VIN", "vehicle_registry",
        "NHTSA vPIC Extended VIN Decoder API",
        "https://vpic.nhtsa.dot.gov/api/vehicles/DecodeVinValuesExtended/{q_upper}?format=json",
        result_key="Results", requires_format="vin",
        home_url="https://vpic.nhtsa.dot.gov/decoder/", target_types=_VIN_TYPES,
    ),
    _api_spec(
        4514, "nhtsa_wmi_manufacturer", "Vehicle & VIN", "vehicle_registry",
        "NHTSA World Manufacturer Identifier (WMI) API",
        "https://vpic.nhtsa.dot.gov/api/vehicles/GetWMIsForManufacturer/{q_url}?format=json",
        result_key="Results", home_url="https://vpic.nhtsa.dot.gov/", target_types=("company", "keyword"),
    ),
    _api_spec(
        4515, "rdw_netherlands_vehicles", "Vehicle & VIN", "vehicle_registry",
        "RDW Netherlands Open Vehicle Data (Socrata API)",
        "https://opendata.rdw.nl/resource/m9d7-ebf2.json?$q={q_url}&$limit=10",
        home_url="https://opendata.rdw.nl/", target_types=("vin", "keyword"),
    ),
    _dork_spec(
        4516, "fcc_asr_antenna_towers", "Radio & Spectrum", "radio_spectrum",
        "FCC Antenna Structure Registration (ASR)",
        'site:wireless2.fcc.gov/UlsApp/AsrSearch "{q}"',
        "https://wireless2.fcc.gov/UlsApp/AsrSearch/asrRegistrationSearch.jsp", target_types=_RADIO_TYPES,
    ),
    _dork_spec(
        4517, "fcc_oet_equipment_id", "Radio & Spectrum", "radio_spectrum",
        "FCC OET Equipment Authorization (FCC ID)",
        'site:apps.fcc.gov/oetcf/eas "{q}"',
        "https://apps.fcc.gov/oetcf/eas/reports/GenericSearch.cfm", target_types=("company", "keyword"),
    ),
    _dork_spec(
        4518, "fccid_io_registry", "Radio & Spectrum", "radio_spectrum",
        "FCCID.io RF Hardware & Filings",
        'site:fccid.io "{q}"',
        "https://fccid.io/", target_types=("company", "keyword"),
    ),
    _dork_spec(
        4519, "ofcom_uk_spectrum", "Radio & Spectrum", "radio_spectrum",
        "Ofcom UK Spectrum & Wireless Telegraphy Register",
        'site:ofcom.org.uk "{q}"',
        "https://www.ofcom.org.uk/", target_types=_RADIO_TYPES,
    ),
    _dork_spec(
        4520, "ised_canada_spectrum", "Radio & Spectrum", "radio_spectrum",
        "ISED Canada Spectrum & Radio Licence Search",
        'site:ised-isde.canada.ca "{q}"',
        "https://ised-isde.canada.ca/", target_types=_RADIO_TYPES,
    ),
    _dork_spec(
        4521, "acma_australia_rrl", "Radio & Spectrum", "radio_spectrum",
        "ACMA Australia Register of Radiocommunications Licences",
        'site:web.acma.gov.au "{q}"',
        "https://web.acma.gov.au/", target_types=_RADIO_TYPES,
    ),
    _dork_spec(
        4522, "nz_rsm_spectrum", "Radio & Spectrum", "radio_spectrum",
        "New Zealand Radio Spectrum Management (RSM)",
        'site:rsm.govt.nz "{q}"',
        "https://www.rsm.govt.nz/", target_types=_RADIO_TYPES,
    ),
    _dork_spec(
        4523, "itu_mars_maritime_radio", "Radio & Spectrum", "radio_spectrum",
        "ITU MARS Maritime Mobile Access & Retrieval System",
        'site:itu.int/mmsapp "{q}"',
        "https://www.itu.int/mmsapp/", target_types=("mmsi", "keyword"),
    ),
    _dork_spec(
        4524, "itu_space_network_sns", "Radio & Spectrum", "radio_spectrum",
        "ITU Space Network Systems (SNS) Filings",
        'site:itu.int/sns "{q}"',
        "https://www.itu.int/sns/", target_types=("company", "keyword"),
    ),
    _dork_spec(
        4525, "qrz_amateur_callsigns", "Radio & Spectrum", "radio_spectrum",
        "QRZ.com Amateur Radio Callsign Directory",
        'site:qrz.com/db "{q}"',
        "https://www.qrz.com/", target_types=("keyword",),
    ),
    _dork_spec(
        4526, "hamqth_callsign_db", "Radio & Spectrum", "radio_spectrum",
        "HamQTH Amateur Radio Directory",
        'site:hamqth.com "{q}"',
        "https://www.hamqth.com/", target_types=("keyword",),
    ),
    _dork_spec(
        4527, "repeaterbook_directory", "Radio & Spectrum", "radio_spectrum",
        "RepeaterBook Amateur Repeater Directory",
        'site:repeaterbook.com "{q}"',
        "https://www.repeaterbook.com/", target_types=("location", "keyword"),
    ),
    _dork_spec(
        4528, "radioreference_freqs", "Radio & Spectrum", "radio_spectrum",
        "RadioReference Public Safety & Trunked Frequencies",
        'site:radioreference.com "{q}"',
        "https://www.radioreference.com/", target_types=("location", "keyword"),
    ),
    _dork_spec(
        4529, "kiwisdr_public_receivers", "Radio & Spectrum", "radio_spectrum",
        "KiwiSDR Public HF Receiver Network",
        'site:kiwisdr.com "{q}"',
        "http://kiwisdr.com/public/", target_types=("location", "keyword"),
    ),
    _dork_spec(
        4530, "sigidwiki_rf_signals", "Radio & Spectrum", "radio_spectrum",
        "Signal Identification Wiki (SigIDWiki)",
        'site:sigidwiki.com "{q}"',
        "https://www.sigidwiki.com/", target_types=("keyword",),
    ),
    _dork_spec(
        4531, "aprs_fi_telemetry", "Radio & Spectrum", "radio_spectrum",
        "APRS.fi Packet Radio & Telemetry",
        'site:aprs.fi "{q}"',
        "https://aprs.fi/", target_types=("keyword", "location"),
    ),
    _dork_spec(
        4532, "shortwave_info_schedules", "Radio & Spectrum", "radio_spectrum",
        "Short-Wave.info Broadcast Schedules",
        'site:short-wave.info "{q}"',
        "https://www.short-wave.info/", target_types=("location", "keyword"),
    ),
    _dork_spec(
        4533, "arrl_amateur_radio", "Radio & Spectrum", "radio_spectrum",
        "ARRL Amateur Radio Association",
        'site:arrl.org "{q}"',
        "https://www.arrl.org/", target_types=("keyword",),
    ),
    _dork_spec(
        4534, "anfr_france_spectrum", "Radio & Spectrum", "radio_spectrum",
        "France ANFR Spectrum & Antenna Cartoradio",
        'site:anfr.fr "{q}"',
        "https://www.anfr.fr/", target_types=_RADIO_TYPES,
    ),
    _dork_spec(
        4535, "bnetza_germany_spectrum", "Radio & Spectrum", "radio_spectrum",
        "Germany Bundesnetzagentur (BNetzA) Spectrum",
        'site:bundesnetzagentur.de "{q}"',
        "https://www.bundesnetzagentur.de/", target_types=_RADIO_TYPES,
    ),
    _dork_spec(
        4536, "bakom_switzerland_radio", "Radio & Spectrum", "radio_spectrum",
        "Switzerland OFCOM/BAKOM Radio & Telecom",
        'site:bakom.admin.ch "{q}"',
        "https://www.bakom.admin.ch/", target_types=_RADIO_TYPES,
    ),
    _dork_spec(
        4537, "he_bgp_toolkit", "Telecom & Network", "telecom_infra",
        "Hurricane Electric BGP Toolkit",
        'site:bgp.he.net "{q}"',
        "https://bgp.he.net/", target_types=("domain", "company", "keyword"),
    ),
    _dork_spec(
        4538, "telegeography_submarine_cables", "Telecom & Network", "telecom_infra",
        "TeleGeography Submarine Cable & IXP Map",
        'site:submarinecablemap.com "{q}"',
        "https://www.submarinecablemap.com/", target_types=("location", "company", "keyword"),
    ),
    _dork_spec(
        4539, "telegeography_ixp_map", "Telecom & Network", "telecom_infra",
        "TeleGeography Internet Exchange Map",
        'site:internetexchangemap.com "{q}"',
        "https://www.internetexchangemap.com/", target_types=("location", "company", "keyword"),
    ),
    _dork_spec(
        4540, "fcc_broadband_map", "Telecom & Network", "telecom_infra",
        "FCC National Broadband Map",
        'site:broadbandmap.fcc.gov "{q}"',
        "https://broadbandmap.fcc.gov/", target_types=("location", "company", "keyword"),
    ),
    _dork_spec(
        4541, "nanpa_us_numbering", "Telecom & Network", "telecom_infra",
        "NANPA North American Numbering Plan",
        'site:nationalnanpa.com "{q}"',
        "https://www.nationalnanpa.com/", target_types=_TELECOM_TYPES,
    ),
    _dork_spec(
        4542, "cnac_canada_numbering", "Telecom & Network", "telecom_infra",
        "Canadian Numbering Administrator (CNAC)",
        'site:cnac.ca "{q}"',
        "https://cnac.ca/", target_types=_TELECOM_TYPES,
    ),
    _dork_spec(
        4543, "uk_ofcom_numbering", "Telecom & Network", "telecom_infra",
        "Ofcom UK Telephone Numbering Allocations",
        'site:ofcom.org.uk/phones-telecoms-and-internet "{q}"',
        "https://www.ofcom.org.uk/", target_types=_TELECOM_TYPES,
    ),
    _dork_spec(
        4544, "trai_india_telecom", "Telecom & Network", "telecom_infra",
        "TRAI India Telecom Regulatory Authority",
        'site:trai.gov.in "{q}"',
        "https://www.trai.gov.in/", target_types=_TELECOM_TYPES,
    ),
    _dork_spec(
        4545, "dot_india_numbering", "Telecom & Network", "telecom_infra",
        "India DoT Telecom & MSC Allocations",
        'site:dot.gov.in "{q}"',
        "https://dot.gov.in/", target_types=_TELECOM_TYPES,
    ),
    _dork_spec(
        4546, "arin_whois_directory", "Telecom & Network", "telecom_infra",
        "ARIN IP & ASN Registry",
        'site:search.arin.net "{q}"',
        "https://search.arin.net/", target_types=("domain", "company", "keyword"),
    ),
    _dork_spec(
        4547, "apnic_whois_directory", "Telecom & Network", "telecom_infra",
        "APNIC Asia-Pacific IP & ASN Registry",
        'site:wq.apnic.net "{q}"',
        "https://wq.apnic.net/", target_types=("domain", "company", "keyword"),
    ),
    _dork_spec(
        4548, "lacnic_whois_directory", "Telecom & Network", "telecom_infra",
        "LACNIC Latin America IP & ASN Registry",
        'site:lacnic.net "{q}"',
        "https://www.lacnic.net/", target_types=("domain", "company", "keyword"),
    ),
    _dork_spec(
        4549, "afrinic_whois_directory", "Telecom & Network", "telecom_infra",
        "AFRINIC Africa IP & ASN Registry",
        'site:afrinic.net "{q}"',
        "https://afrinic.net/", target_types=("domain", "company", "keyword"),
    ),
    _dork_spec(
        4550, "mlab_network_measurement", "Telecom & Network", "telecom_infra",
        "Measurement Lab (M-Lab) Open Internet Data",
        'site:measurementlab.net "{q}"',
        "https://www.measurementlab.net/", target_types=("location", "domain", "keyword"),
    ),
    _dork_spec(
        4551, "caida_as_rank", "Telecom & Network", "telecom_infra",
        "CAIDA AS Rank Autonomous System Topology",
        'site:asrank.caida.org "{q}"',
        "https://asrank.caida.org/", target_types=("domain", "company", "keyword"),
    ),
    _dork_spec(
        4552, "cellmapper_towers", "Telecom & Network", "telecom_infra",
        "CellMapper Cellular Tower & Coverage Map",
        'site:cellmapper.net "{q}"',
        "https://www.cellmapper.net/", target_types=("location", "keyword"),
    ),
    _dork_spec(
        4553, "opencellid_towers", "Telecom & Network", "telecom_infra",
        "OpenCelliD Open Cellular Tower Database",
        'site:opencellid.org "{q}"',
        "https://www.opencellid.org/", target_types=("location", "keyword"),
    ),
    _dork_spec(
        4554, "antennasearch_towers", "Telecom & Network", "telecom_infra",
        "AntennaSearch US Cell Tower Directory",
        'site:antennasearch.com "{q}"',
        "https://www.antennasearch.com/", target_types=("location", "keyword"),
    ),
    _dork_spec(
        4555, "nhtsa_recalls_safety", "Vehicle & VIN", "vehicle_registry",
        "NHTSA Vehicle Recalls & Safety Ratings",
        'site:nhtsa.gov/recalls "{q}"',
        "https://www.nhtsa.gov/recalls", target_types=_VIN_TYPES,
    ),
    _dork_spec(
        4556, "nicb_vincheck_theft", "Vehicle & VIN", "vehicle_registry",
        "NICB VINCheck Theft & Salvage Lookup",
        'site:nicb.org "{q}"',
        "https://www.nicb.org/vincheck", target_types=_VIN_TYPES,
    ),
    _dork_spec(
        4557, "uk_dvla_mot_history", "Vehicle & VIN", "vehicle_registry",
        "UK DVLA / GOV.UK MOT History",
        'site:check-mot.service.gov.uk "{q}"',
        "https://www.gov.uk/check-mot-history", target_types=_VIN_TYPES,
    ),
    _dork_spec(
        4558, "epa_fueleconomy_vehicles", "Vehicle & VIN", "vehicle_registry",
        "US EPA FuelEconomy.gov Vehicle Specs",
        'site:fueleconomy.gov "{q}"',
        "https://www.fueleconomy.gov/", target_types=("keyword", "company"),
    ),
    _dork_spec(
        4559, "transportstyrelsen_sweden_vehicles", "Vehicle & VIN", "vehicle_registry",
        "Sweden Transportstyrelsen Vehicle Registry",
        'site:transportstyrelsen.se "{q}"',
        "https://www.transportstyrelsen.se/", target_types=_VIN_TYPES,
    ),
    _dork_spec(
        4560, "vegvesen_norway_vehicles", "Vehicle & VIN", "vehicle_registry",
        "Norway Statens Vegvesen Vehicle Lookup",
        'site:vegvesen.no "{q}"',
        "https://www.vegvesen.no/", target_types=_VIN_TYPES,
    ),
    _dork_spec(
        4561, "kba_germany_vehicles", "Vehicle & VIN", "vehicle_registry",
        "Germany Kraftfahrt-Bundesamt (KBA)",
        'site:kba.de "{q}"',
        "https://www.kba.de/", target_types=("vin", "company", "keyword"),
    ),
    _dork_spec(
        4562, "dgt_spain_vehicles", "Vehicle & VIN", "vehicle_registry",
        "Spain DGT Vehicle Registry",
        'site:dgt.es "{q}"',
        "https://www.dgt.es/", target_types=_VIN_TYPES,
    ),
    _dork_spec(
        4563, "vahan_india_parivahan", "Vehicle & VIN", "vehicle_registry",
        "India MoRTH Parivahan / Vahan Portal",
        'site:parivahan.gov.in "{q}"',
        "https://parivahan.gov.in/", target_types=_VIN_TYPES,
    ),
    _dork_spec(
        4564, "nevdis_australia_vehicles", "Vehicle & VIN", "vehicle_registry",
        "Australia NEVDIS / PPSR Vehicle Registry",
        'site:ppsr.gov.au "{q}"',
        "https://www.ppsr.gov.au/", target_types=_VIN_TYPES,
    ),
    _dork_spec(
        4565, "carjam_nz_vehicles", "Vehicle & VIN", "vehicle_registry",
        "New Zealand CarJam Public Vehicle History",
        'site:carjam.co.nz "{q}"',
        "https://www.carjam.co.nz/", target_types=_VIN_TYPES,
    ),
    _dork_spec(
        4566, "vindecoderz_public", "Vehicle & VIN", "vehicle_registry",
        "VINDecoderz Public VIN Specs",
        'site:vindecoderz.com "{q}"',
        "https://www.vindecoderz.com/", target_types=_VIN_TYPES,
    ),
    _dork_spec(
        4567, "euro_ncap_safety", "Vehicle & VIN", "vehicle_registry",
        "Euro NCAP Vehicle Safety Ratings",
        'site:euroncap.com "{q}"',
        "https://www.euroncap.com/", target_types=("company", "keyword"),
    ),
    _dork_spec(
        4568, "iihs_vehicle_safety", "Vehicle & VIN", "vehicle_registry",
        "IIHS Highway Loss Data Institute",
        'site:iihs.org "{q}"',
        "https://www.iihs.org/", target_types=("company", "keyword"),
    ),
    _dork_spec(
        4569, "fmcsa_usdot_carriers", "Vehicle & VIN", "vehicle_registry",
        "US FMCSA SAFER Motor Carrier Registry",
        'site:safer.fmcsa.dot.gov "{q}"',
        "https://safer.fmcsa.dot.gov/", target_types=("company", "keyword"),
    ),
    _dork_spec(
        4570, "fra_railroad_safety", "Vehicle & VIN", "vehicle_registry",
        "US Federal Railroad Administration Safety Data",
        'site:railroads.dot.gov "{q}"',
        "https://railroads.dot.gov/", target_types=("company", "location", "keyword"),
    ),

    # =========================================================================
    # 3. MULTI-CHAIN CRYPTO/WEB3 EXPLORERS & NAMING SERVICES (4571-4645, 75 modules)
    # =========================================================================
    _api_spec(
        4571, "ens_ensdata_resolver", "Crypto & Web3", "crypto_web3",
        "ENSData Public ENS Resolver",
        "https://api.ensdata.net/{q_path}",
        requires_format="ens", home_url="https://app.ens.domains/", target_types=_CRYPTO_TYPES,
    ),
    _api_spec(
        4572, "ens_ideas_reverse", "Crypto & Web3", "crypto_web3",
        "ENS Ideas Reverse Address/Name Resolver",
        "https://api.ensideas.com/ens/resolve/{q_path}",
        home_url="https://app.ens.domains/", target_types=_CRYPTO_TYPES,
    ),
    _api_spec(
        4573, "web3_bio_identity", "Crypto & Web3", "crypto_web3",
        "Web3.bio Multi-Platform Identity Graph",
        "https://api.web3.bio/profile/{q_path}",
        home_url="https://web3.bio/", target_types=_CRYPTO_TYPES,
    ),
    _api_spec(
        4574, "unstoppable_domains_public", "Crypto & Web3", "crypto_web3",
        "Unstoppable Domains Public Resolution",
        "https://api.unstoppabledomains.com/resolve/domains/{q_path}",
        requires_format="ens", home_url="https://unstoppabledomains.com/", target_types=_CRYPTO_TYPES,
    ),
    _api_spec(
        4575, "bonfida_sns_solana", "Crypto & Web3", "crypto_web3",
        "Bonfida Solana Name Service (.sol) API",
        "https://sns-sdk-proxy.bonfida.workers.dev/resolve/{q_path}",
        requires_format="ens", home_url="https://www.sns.id/", target_types=_CRYPTO_TYPES,
    ),
    _api_spec(
        4576, "ton_dns_tonapi", "Crypto & Web3", "crypto_web3",
        "TON DNS & Account Resolver (TonAPI)",
        "https://tonapi.io/v2/dns/{q_path}/resolve",
        requires_format="ens", home_url="https://dns.ton.org/", target_types=_CRYPTO_TYPES,
    ),
    _api_spec(
        4577, "ton_account_tonapi", "Crypto & Web3", "crypto_web3",
        "TON Blockchain Account Lookup (TonAPI)",
        "https://tonapi.io/v2/accounts/{q_path}",
        home_url="https://tonviewer.com/", target_types=("crypto",),
    ),
    _api_spec(
        4578, "blockscout_eth_address", "Crypto & Web3", "crypto_web3",
        "Ethereum Mainnet Blockscout Explorer API",
        "https://eth.blockscout.com/api/v2/addresses/{q}",
        requires_format="evm", home_url="https://eth.blockscout.com/", target_types=("crypto",),
    ),
    _api_spec(
        4579, "blockscout_base_address", "Crypto & Web3", "crypto_web3",
        "Base L2 Blockscout Explorer API",
        "https://base.blockscout.com/api/v2/addresses/{q}",
        requires_format="evm", home_url="https://base.blockscout.com/", target_types=("crypto",),
    ),
    _api_spec(
        4580, "blockscout_optimism_address", "Crypto & Web3", "crypto_web3",
        "Optimism Blockscout Explorer API",
        "https://optimism.blockscout.com/api/v2/addresses/{q}",
        requires_format="evm", home_url="https://optimism.blockscout.com/", target_types=("crypto",),
    ),
    _api_spec(
        4581, "blockscout_arbitrum_address", "Crypto & Web3", "crypto_web3",
        "Arbitrum One Blockscout Explorer API",
        "https://arbitrum.blockscout.com/api/v2/addresses/{q}",
        requires_format="evm", home_url="https://arbitrum.blockscout.com/", target_types=("crypto",),
    ),
    _api_spec(
        4582, "blockscout_polygon_address", "Crypto & Web3", "crypto_web3",
        "Polygon PoS Blockscout Explorer API",
        "https://polygon.blockscout.com/api/v2/addresses/{q}",
        requires_format="evm", home_url="https://polygon.blockscout.com/", target_types=("crypto",),
    ),
    _api_spec(
        4583, "blockscout_gnosis_address", "Crypto & Web3", "crypto_web3",
        "Gnosis Chain Blockscout Explorer API",
        "https://gnosis.blockscout.com/api/v2/addresses/{q}",
        requires_format="evm", home_url="https://gnosis.blockscout.com/", target_types=("crypto",),
    ),
    _api_spec(
        4584, "blockscout_scroll_address", "Crypto & Web3", "crypto_web3",
        "Scroll Blockscout Explorer API",
        "https://scroll.blockscout.com/api/v2/addresses/{q}",
        requires_format="evm", home_url="https://scroll.blockscout.com/", target_types=("crypto",),
    ),
    _api_spec(
        4585, "blockscout_zksync_address", "Crypto & Web3", "crypto_web3",
        "zkSync Era Blockscout Explorer API",
        "https://zksync.blockscout.com/api/v2/addresses/{q}",
        requires_format="evm", home_url="https://zksync.blockscout.com/", target_types=("crypto",),
    ),
    _api_spec(
        4586, "blockscout_celo_address", "Crypto & Web3", "crypto_web3",
        "Celo Blockscout Explorer API",
        "https://celo.blockscout.com/api/v2/addresses/{q}",
        requires_format="evm", home_url="https://celo.blockscout.com/", target_types=("crypto",),
    ),
    _api_spec(
        4587, "blockscout_rootstock_address", "Crypto & Web3", "crypto_web3",
        "Rootstock (RSK) Blockscout Explorer API",
        "https://rootstock.blockscout.com/api/v2/addresses/{q}",
        requires_format="evm", home_url="https://rootstock.blockscout.com/", target_types=("crypto",),
    ),
    _api_spec(
        4588, "blockscout_flare_address", "Crypto & Web3", "crypto_web3",
        "Flare Network Blockscout Explorer API",
        "https://flare-explorer.flare.network/api/v2/addresses/{q}",
        requires_format="evm", home_url="https://flare-explorer.flare.network/", target_types=("crypto",),
    ),
    _api_spec(
        4589, "blockscout_blast_address", "Crypto & Web3", "crypto_web3",
        "Blast L2 Blockscout Explorer API",
        "https://blast.blockscout.com/api/v2/addresses/{q}",
        requires_format="evm", home_url="https://blast.blockscout.com/", target_types=("crypto",),
    ),
    _api_spec(
        4590, "blockscout_mode_address", "Crypto & Web3", "crypto_web3",
        "Mode Network Blockscout Explorer API",
        "https://explorer.mode.network/api/v2/addresses/{q}",
        requires_format="evm", home_url="https://explorer.mode.network/", target_types=("crypto",),
    ),
    _api_spec(
        4591, "blockscout_eth_tokens", "Crypto & Web3", "crypto_web3",
        "Ethereum Blockscout Token Holdings API",
        "https://eth.blockscout.com/api/v2/addresses/{q}/tokens",
        result_key="items", requires_format="evm",
        home_url="https://eth.blockscout.com/", target_types=("crypto",),
    ),
    _api_spec(
        4592, "blockscout_eth_txs", "Crypto & Web3", "crypto_web3",
        "Ethereum Blockscout Address Transactions API",
        "https://eth.blockscout.com/api/v2/addresses/{q}/transactions",
        result_key="items", requires_format="evm",
        home_url="https://eth.blockscout.com/", target_types=("crypto",),
    ),
    _api_spec(
        4593, "mempool_space_btc_address", "Crypto & Web3", "crypto_web3",
        "Mempool.space Bitcoin Address API",
        "https://mempool.space/api/address/{q}",
        requires_format="btc", home_url="https://mempool.space/", target_types=("crypto",),
    ),
    _api_spec(
        4594, "mempool_space_btc_utxo", "Crypto & Web3", "crypto_web3",
        "Mempool.space Bitcoin UTXO API",
        "https://mempool.space/api/address/{q}/utxo",
        requires_format="btc", home_url="https://mempool.space/", target_types=("crypto",),
    ),
    _api_spec(
        4595, "mempool_space_btc_txs", "Crypto & Web3", "crypto_web3",
        "Mempool.space Bitcoin Address Transactions API",
        "https://mempool.space/api/address/{q}/txs",
        requires_format="btc", home_url="https://mempool.space/", target_types=("crypto",),
    ),
    _api_spec(
        4596, "blockstream_btc_address", "Crypto & Web3", "crypto_web3",
        "Blockstream.info Bitcoin Esplora API",
        "https://blockstream.info/api/address/{q}",
        requires_format="btc", home_url="https://blockstream.info/", target_types=("crypto",),
    ),
    _api_spec(
        4597, "blockstream_liquid_address", "Crypto & Web3", "crypto_web3",
        "Blockstream Liquid Network Esplora API",
        "https://blockstream.info/liquid/api/address/{q}",
        home_url="https://blockstream.info/liquid/", target_types=("crypto",),
    ),
    _api_spec(
        4598, "blockchain_info_btc_raw", "Crypto & Web3", "crypto_web3",
        "Blockchain.info Bitcoin Raw Address API",
        "https://blockchain.info/rawaddr/{q}?limit=10",
        requires_format="btc", home_url="https://www.blockchain.com/explorer", target_types=("crypto",),
    ),
    _api_spec(
        4599, "blockcypher_btc_address", "Crypto & Web3", "crypto_web3",
        "BlockCypher Bitcoin Balance API",
        "https://api.blockcypher.com/v1/btc/main/addrs/{q}/balance",
        requires_format="btc", home_url="https://live.blockcypher.com/", target_types=("crypto",),
    ),
    _api_spec(
        4600, "blockcypher_ltc_address", "Crypto & Web3", "crypto_web3",
        "BlockCypher Litecoin Balance API",
        "https://api.blockcypher.com/v1/ltc/main/addrs/{q}/balance",
        home_url="https://live.blockcypher.com/ltc/", target_types=("crypto",),
    ),
    _api_spec(
        4601, "blockcypher_doge_address", "Crypto & Web3", "crypto_web3",
        "BlockCypher Dogecoin Balance API",
        "https://api.blockcypher.com/v1/doge/main/addrs/{q}/balance",
        home_url="https://live.blockcypher.com/doge/", target_types=("crypto",),
    ),
    _api_spec(
        4602, "litecoinspace_ltc_address", "Crypto & Web3", "crypto_web3",
        "Litecoinspace.org Esplora API",
        "https://litecoinspace.org/api/address/{q}",
        home_url="https://litecoinspace.org/", target_types=("crypto",),
    ),
    _api_spec(
        4603, "safe_multisig_eth", "Crypto & Web3", "crypto_web3",
        "Safe (Gnosis) Multisig Ethereum Transaction Service",
        "https://safe-transaction-mainnet.safe.global/api/v1/safes/{q}/",
        requires_format="evm", home_url="https://app.safe.global/", target_types=("crypto",),
    ),
    _api_spec(
        4604, "safe_multisig_owners_eth", "Crypto & Web3", "crypto_web3",
        "Safe Multisig Owner Safes Lookup",
        "https://safe-transaction-mainnet.safe.global/api/v1/owners/{q}/safes/",
        result_key="safes", requires_format="evm",
        home_url="https://app.safe.global/", target_types=("crypto",),
    ),
    _api_spec(
        4605, "safe_multisig_arbitrum", "Crypto & Web3", "crypto_web3",
        "Safe Multisig Arbitrum Transaction Service",
        "https://safe-transaction-arbitrum.safe.global/api/v1/safes/{q}/",
        requires_format="evm", home_url="https://app.safe.global/", target_types=("crypto",),
    ),
    _api_spec(
        4606, "safe_multisig_base", "Crypto & Web3", "crypto_web3",
        "Safe Multisig Base L2 Transaction Service",
        "https://safe-transaction-base.safe.global/api/v1/safes/{q}/",
        requires_format="evm", home_url="https://app.safe.global/", target_types=("crypto",),
    ),
    _api_spec(
        4607, "safe_multisig_polygon", "Crypto & Web3", "crypto_web3",
        "Safe Multisig Polygon Transaction Service",
        "https://safe-transaction-polygon.safe.global/api/v1/safes/{q}/",
        requires_format="evm", home_url="https://app.safe.global/", target_types=("crypto",),
    ),
    _api_spec(
        4608, "poap_collector_badges", "Crypto & Web3", "crypto_web3",
        "POAP Proof of Attendance Collector API",
        "https://api.poap.tech/actions/scan/{q}",
        home_url="https://app.poap.xyz/", target_types=("crypto",),
    ),
    _api_spec(
        4609, "snapshot_dao_votes", "Crypto & Web3", "crypto_web3",
        "Snapshot DAO Governance Votes GraphQL API",
        "https://hub.snapshot.org/graphql",
        method="POST",
        json_body={
            "query": "query($v: String!) { votes(first: 10, where: {voter: $v}) { id created choice space { id name } proposal { id title } } }",
            "variables": {"v": "{q}"},
        },
        result_key="data.votes", requires_format="evm",
        home_url="https://snapshot.org/", target_types=("crypto",),
    ),
    _api_spec(
        4610, "snapshot_dao_spaces", "Crypto & Web3", "crypto_web3",
        "Snapshot DAO Spaces Search GraphQL API",
        "https://hub.snapshot.org/graphql",
        method="POST",
        json_body={
            "query": "query($s: String!) { spaces(first: 10, where: {id_contains: $s}) { id name about network } }",
            "variables": {"s": "{q_lower}"},
        },
        result_key="data.spaces", home_url="https://snapshot.org/", target_types=("domain", "company", "keyword"),
    ),
    _api_spec(
        4611, "xrpscan_account_info", "Crypto & Web3", "crypto_web3",
        "XRPScan Ledger Account API",
        "https://api.xrpscan.com/api/v1/account/{q}",
        home_url="https://xrpscan.com/", target_types=("crypto",),
    ),
    _api_spec(
        4612, "nearblocks_account_api", "Crypto & Web3", "crypto_web3",
        "NearBlocks NEAR Account API",
        "https://api.nearblocks.io/v1/account/{q_path}",
        result_key="account", home_url="https://nearblocks.io/", target_types=("crypto",),
    ),
    _api_spec(
        4613, "aptos_mainnet_account", "Crypto & Web3", "crypto_web3",
        "Aptos Mainnet Fullnode Account REST API",
        "https://fullnode.mainnet.aptoslabs.com/v1/accounts/{q}",
        home_url="https://explorer.aptoslabs.com/", target_types=("crypto",),
    ),
    _api_spec(
        4614, "tronscan_account_api", "Crypto & Web3", "crypto_web3",
        "Tronscan Public Account API",
        "https://apilist.tronscanapi.com/api/accountv2?address={q}",
        home_url="https://tronscan.org/", target_types=("crypto",),
    ),
    _api_spec(
        4615, "stellar_horizon_account", "Crypto & Web3", "crypto_web3",
        "Stellar Horizon Public Account API",
        "https://horizon.stellar.org/accounts/{q}",
        home_url="https://stellar.expert/", target_types=("crypto",),
    ),
    _api_spec(
        4616, "hedera_mirror_account", "Crypto & Web3", "crypto_web3",
        "Hedera Mainnet Mirror Node Account API",
        "https://mainnet-public.mirrornode.hedera.com/api/v1/accounts/{q}",
        home_url="https://hashscan.io/", target_types=("crypto",),
    ),
    _api_spec(
        4617, "tezos_tzkt_account", "Crypto & Web3", "crypto_web3",
        "Tezos TzKT Public Account API",
        "https://api.tzkt.io/v1/accounts/{q}",
        home_url="https://tzkt.io/", target_types=("crypto",),
    ),
    _api_spec(
        4618, "algorand_algonode_account", "Crypto & Web3", "crypto_web3",
        "Algorand AlgoNode Mainnet Account API",
        "https://mainnet-api.algonode.cloud/v2/accounts/{q}",
        home_url="https://allo.info/", target_types=("crypto",),
    ),
    _api_spec(
        4619, "cardano_koios_address", "Crypto & Web3", "crypto_web3",
        "Cardano Koios Public Address API",
        "https://api.koios.rest/api/v1/address_info",
        method="POST", json_body={"_addresses": ["{q}"]},
        home_url="https://cardanoscan.io/", target_types=("crypto",),
    ),
    _api_spec(
        4620, "solana_mainnet_rpc_balance", "Crypto & Web3", "crypto_web3",
        "Solana Public Mainnet RPC Account Info",
        "https://api.mainnet-beta.solana.com",
        method="POST",
        json_body={"jsonrpc": "2.0", "id": 1, "method": "getAccountInfo", "params": ["{q}", {"encoding": "jsonParsed"}]},
        result_key="result.value", home_url="https://solscan.io/", target_types=("crypto",),
    ),
    _api_spec(
        4621, "defillama_protocols_search", "Crypto & Web3", "crypto_web3",
        "DeFiLlama Protocols & TVL API",
        "https://api.llama.fi/protocol/{q_lower}",
        home_url="https://defillama.com/", target_types=("domain", "company", "keyword"),
    ),
    _api_spec(
        4622, "coingecko_search_api", "Crypto & Web3", "crypto_web3",
        "CoinGecko Public Coin & Exchange Search API",
        "https://api.coingecko.com/api/v3/search?query={q_url}",
        result_key="coins", home_url="https://www.coingecko.com/", target_types=("company", "keyword"),
    ),
    _api_spec(
        4623, "coinpaprika_search_api", "Crypto & Web3", "crypto_web3",
        "CoinPaprika Public Crypto Search API",
        "https://api.coinpaprika.com/v1/search?q={q_url}&limit=10",
        result_key="currencies", home_url="https://coinpaprika.com/", target_types=("company", "keyword"),
    ),
    _api_spec(
        4624, "sourcify_contract_verify", "Crypto & Web3", "crypto_web3",
        "Sourcify Ethereum Smart Contract Verification API",
        "https://sourcify.dev/server/check-by-addresses?addresses={q}&chainIds=1",
        requires_format="evm", home_url="https://sourcify.dev/", target_types=("crypto",),
    ),
    _api_spec(
        4625, "fourbyte_signature_lookup", "Crypto & Web3", "crypto_web3",
        "4byte.directory EVM Function Signature API",
        "https://www.4byte.directory/api/v1/signatures/?hex_signature={q}",
        result_key="results", home_url="https://www.4byte.directory/", target_types=("crypto", "keyword"),
    ),
    _dork_spec(
        4626, "etherscan_public_dork", "Crypto & Web3", "crypto_web3",
        "Etherscan Ethereum Explorer",
        'site:etherscan.io "{q}"',
        "https://etherscan.io/", target_types=_CRYPTO_TYPES,
    ),
    _dork_spec(
        4627, "bscscan_public_dork", "Crypto & Web3", "crypto_web3",
        "BscScan BNB Smart Chain Explorer",
        'site:bscscan.com "{q}"',
        "https://bscscan.com/", target_types=_CRYPTO_TYPES,
    ),
    _dork_spec(
        4628, "polygonscan_public_dork", "Crypto & Web3", "crypto_web3",
        "PolygonScan Explorer",
        'site:polygonscan.com "{q}"',
        "https://polygonscan.com/", target_types=_CRYPTO_TYPES,
    ),
    _dork_spec(
        4629, "arbiscan_public_dork", "Crypto & Web3", "crypto_web3",
        "Arbiscan Arbitrum Explorer",
        'site:arbiscan.io "{q}"',
        "https://arbiscan.io/", target_types=_CRYPTO_TYPES,
    ),
    _dork_spec(
        4630, "basescan_public_dork", "Crypto & Web3", "crypto_web3",
        "BaseScan Explorer",
        'site:basescan.org "{q}"',
        "https://basescan.org/", target_types=_CRYPTO_TYPES,
    ),
    _dork_spec(
        4631, "snowtrace_avax_dork", "Crypto & Web3", "crypto_web3",
        "Snowtrace Avalanche C-Chain Explorer",
        'site:snowtrace.io "{q}"',
        "https://snowtrace.io/", target_types=_CRYPTO_TYPES,
    ),
    _dork_spec(
        4632, "solscan_solana_dork", "Crypto & Web3", "crypto_web3",
        "Solscan Solana Explorer",
        'site:solscan.io "{q}"',
        "https://solscan.io/", target_types=_CRYPTO_TYPES,
    ),
    _dork_spec(
        4633, "chainabuse_scam_reports", "Crypto & Web3", "crypto_web3",
        "Chainabuse Crypto Scam & Fraud Reports",
        'site:chainabuse.com "{q}"',
        "https://www.chainabuse.com/", target_types=_CRYPTO_TYPES,
    ),
    _dork_spec(
        4634, "bitcoinabuse_reports", "Crypto & Web3", "crypto_web3",
        "BitcoinWhoisWho / Abuse Reports",
        'site:bitcoinwhoswho.com "{q}"',
        "https://www.bitcoinwhoswho.com/", target_types=("crypto",),
    ),
    _dork_spec(
        4635, "arkham_intel_entities", "Crypto & Web3", "crypto_web3",
        "Arkham Intelligence Entity Labels",
        'site:platform.arkhamintelligence.com "{q}"',
        "https://platform.arkhamintelligence.com/", target_types=_CRYPTO_TYPES,
    ),
    _dork_spec(
        4636, "debank_web3_portfolio", "Crypto & Web3", "crypto_web3",
        "DeBank Web3 Wallet Profile",
        'site:debank.com/profile "{q}"',
        "https://debank.com/", target_types=("crypto",),
    ),
    _dork_spec(
        4637, "opensea_nft_profiles", "Crypto & Web3", "crypto_web3",
        "OpenSea NFT Collector & Collection Profiles",
        'site:opensea.io "{q}"',
        "https://opensea.io/", target_types=_CRYPTO_TYPES,
    ),
    _dork_spec(
        4638, "lens_protocol_profiles", "Crypto & Web3", "crypto_web3",
        "Lens Protocol Decentralized Social Profiles",
        'site:hey.xyz "{q}"',
        "https://hey.xyz/", target_types=_CRYPTO_TYPES,
    ),
    _dork_spec(
        4639, "warpcast_farcaster_profiles", "Crypto & Web3", "crypto_web3",
        "Warpcast / Farcaster Social Graph",
        'site:warpcast.com "{q}"',
        "https://warpcast.com/", target_types=_CRYPTO_TYPES,
    ),
    _dork_spec(
        4640, "mirror_xyz_web3_publishing", "Crypto & Web3", "crypto_web3",
        "Mirror.xyz Web3 Publications",
        'site:mirror.xyz "{q}"',
        "https://mirror.xyz/", target_types=_CRYPTO_TYPES,
    ),
    _dork_spec(
        4641, "tally_dao_governance", "Crypto & Web3", "crypto_web3",
        "Tally On-Chain DAO Governance",
        'site:tally.xyz "{q}"',
        "https://www.tally.xyz/", target_types=_CRYPTO_TYPES,
    ),
    _dork_spec(
        4642, "guild_xyz_communities", "Crypto & Web3", "crypto_web3",
        "Guild.xyz Token-Gated Communities",
        'site:guild.xyz "{q}"',
        "https://guild.xyz/", target_types=_CRYPTO_TYPES,
    ),
    _dork_spec(
        4643, "mintscan_cosmos_ibc", "Crypto & Web3", "crypto_web3",
        "Mintscan Cosmos & IBC Explorer",
        'site:mintscan.io "{q}"',
        "https://www.mintscan.io/", target_types=_CRYPTO_TYPES,
    ),
    _dork_spec(
        4644, "subscan_polkadot_substrate", "Crypto & Web3", "crypto_web3",
        "Subscan Polkadot & Kusama Explorer",
        'site:subscan.io "{q}"',
        "https://www.subscan.io/", target_types=_CRYPTO_TYPES,
    ),
    _dork_spec(
        4645, "suivision_sui_explorer", "Crypto & Web3", "crypto_web3",
        "SuiVision Sui Blockchain Explorer",
        'site:suivision.xyz "{q}"',
        "https://suivision.xyz/", target_types=_CRYPTO_TYPES,
    ),

    # =========================================================================
    # 4. GEOSPATIAL, ENVIRONMENTAL & CIVIC OPEN-DATA APIS (4646-4720, 75 modules)
    # =========================================================================
    _api_spec(
        4646, "osm_nominatim_search", "Geospatial & Earth", "geospatial_earth",
        "OpenStreetMap Nominatim Geocoder API",
        "https://nominatim.openstreetmap.org/search?q={q_url}&format=json&addressdetails=1&limit=5",
        home_url="https://nominatim.openstreetmap.org/", target_types=_GEO_TYPES,
    ),
    _api_spec(
        4647, "osm_nominatim_reverse", "Geospatial & Earth", "geospatial_earth",
        "OpenStreetMap Nominatim Reverse Geocoder",
        "https://nominatim.openstreetmap.org/reverse?lat={lat}&lon={lon}&format=json",
        requires_format="latlon", home_url="https://nominatim.openstreetmap.org/", target_types=("location",),
    ),
    _api_spec(
        4648, "photon_komoot_geocoder", "Geospatial & Earth", "geospatial_earth",
        "Photon (Komoot) OpenStreetMap Geocoder API",
        "https://photon.komoot.io/api/?q={q_url}&limit=8",
        result_key="features", home_url="https://photon.komoot.io/", target_types=_GEO_TYPES,
    ),
    _api_spec(
        4649, "overpass_osm_poi_query", "Geospatial & Earth", "geospatial_earth",
        "Overpass API OpenStreetMap POI Query",
        "https://overpass-api.de/api/interpreter",
        method="POST",
        params={"data": '[out:json][timeout:8];node["name"~"{q}",i];out 10;'},
        result_key="elements", home_url="https://overpass-api.de/", target_types=_GEO_TYPES,
    ),
    _api_spec(
        4650, "open_meteo_geocoding", "Geospatial & Earth", "geospatial_earth",
        "Open-Meteo Geocoding & Elevation API",
        "https://geocoding-api.open-meteo.com/v1/search?name={q_url}&count=5&language=en&format=json",
        result_key="results", home_url="https://open-meteo.com/", target_types=_GEO_TYPES,
    ),
    _api_spec(
        4651, "open_meteo_forecast_coords", "Geospatial & Earth", "geospatial_earth",
        "Open-Meteo Current Weather & Forecast API",
        "https://api.open-meteo.com/v1/forecast?latitude={lat}&longitude={lon}&current_weather=true",
        requires_format="latlon", home_url="https://open-meteo.com/", target_types=("location",),
    ),
    _api_spec(
        4652, "open_meteo_air_quality", "Geospatial & Earth", "geospatial_earth",
        "Open-Meteo Air Quality & Aerosol API",
        "https://air-quality-api.open-meteo.com/v1/air-quality?latitude={lat}&longitude={lon}&hourly=pm2_5,pm10",
        requires_format="latlon", home_url="https://open-meteo.com/", target_types=("location",),
    ),
    _api_spec(
        4653, "open_meteo_marine_coords", "Geospatial & Earth", "geospatial_earth",
        "Open-Meteo Marine & Wave Forecast API",
        "https://marine-api.open-meteo.com/v1/marine?latitude={lat}&longitude={lon}&hourly=wave_height",
        requires_format="latlon", home_url="https://open-meteo.com/", target_types=("location", "mmsi"),
    ),
    _api_spec(
        4654, "open_meteo_flood_coords", "Geospatial & Earth", "geospatial_earth",
        "Open-Meteo GloFAS River Flood API",
        "https://flood-api.open-meteo.com/v1/flood?latitude={lat}&longitude={lon}&daily=river_discharge",
        requires_format="latlon", home_url="https://open-meteo.com/", target_types=("location",),
    ),
    _api_spec(
        4655, "open_elevation_coords", "Geospatial & Earth", "geospatial_earth",
        "Open-Elevation Terrain Altitude API",
        "https://api.open-elevation.com/api/v1/lookup?locations={lat},{lon}",
        result_key="results", requires_format="latlon",
        home_url="https://open-elevation.com/", target_types=("location",),
    ),
    _api_spec(
        4656, "usgs_earthquake_coords", "Geospatial & Earth", "geospatial_earth",
        "USGS Earthquake Hazards Radius Search API",
        "https://earthquake.usgs.gov/fdsnws/event/1/query?format=geojson&latitude={lat}&longitude={lon}&maxradiuskm=250&limit=10",
        result_key="features", requires_format="latlon",
        home_url="https://earthquake.usgs.gov/", target_types=("location",),
    ),
    _api_spec(
        4657, "usgs_earthquake_recent_significant", "Geospatial & Earth", "geospatial_earth",
        "USGS Significant Earthquakes Feed (GeoJSON)",
        "https://earthquake.usgs.gov/earthquakes/feed/v1.0/summary/significant_month.geojson",
        result_key="features", home_url="https://earthquake.usgs.gov/", target_types=("location", "keyword"),
    ),
    _api_spec(
        4658, "nasa_eonet_events_api", "Geospatial & Earth", "geospatial_earth",
        "NASA EONET Natural Events Tracker API",
        "https://eonet.gsfc.nasa.gov/api/v3/events?limit=10&status=open",
        result_key="events", home_url="https://eonet.gsfc.nasa.gov/", target_types=("location", "keyword"),
    ),
    _api_spec(
        4659, "nasa_cmr_datasets_api", "Geospatial & Earth", "geospatial_earth",
        "NASA Common Metadata Repository (CMR) Earthdata",
        "https://cmr.earthdata.nasa.gov/search/collections.json?keyword={q_url}&page_size=10",
        result_key="feed.entry", home_url="https://cmr.earthdata.nasa.gov/", target_types=_GEO_TYPES,
    ),
    _api_spec(
        4660, "noaa_weather_points", "Geospatial & Earth", "geospatial_earth",
        "NOAA Weather.gov Gridpoint Metadata API",
        "https://api.weather.gov/points/{lat},{lon}",
        result_key="properties", requires_format="latlon",
        home_url="https://www.weather.gov/", target_types=("location",),
    ),
    _api_spec(
        4661, "noaa_weather_alerts", "Geospatial & Earth", "geospatial_earth",
        "NOAA Weather.gov Active Alerts API",
        "https://api.weather.gov/alerts/active?limit=10",
        result_key="features", home_url="https://www.weather.gov/", target_types=("location", "keyword"),
    ),
    _api_spec(
        4662, "noaa_swpc_space_weather", "Geospatial & Earth", "geospatial_earth",
        "NOAA Space Weather Prediction Center Alerts",
        "https://services.swpc.noaa.gov/products/alerts.json",
        home_url="https://www.swpc.noaa.gov/", target_types=("keyword",),
    ),
    _api_spec(
        4663, "wikipedia_geosearch_coords", "Geospatial & Earth", "geospatial_earth",
        "Wikipedia GeoSearch Nearby Landmarks API",
        "https://en.wikipedia.org/w/api.php?action=query&list=geosearch&gscoord={lat}|{lon}&gsradius=10000&gslimit=10&format=json",
        result_key="query.geosearch", requires_format="latlon",
        home_url="https://en.wikipedia.org/", target_types=("location",),
    ),
    _api_spec(
        4664, "wikidata_geo_entities", "Geospatial & Earth", "geospatial_earth",
        "Wikidata Geographic Entity Search API",
        "https://www.wikidata.org/w/api.php?action=wbsearchentities&search={q_url}&language=en&format=json",
        result_key="search", home_url="https://www.wikidata.org/", target_types=("location", "company", "keyword"),
    ),
    _api_spec(
        4665, "sunrise_sunset_solar_api", "Geospatial & Earth", "geospatial_earth",
        "Sunrise-Sunset Solar Ephemeris JSON API",
        "https://api.sunrise-sunset.org/json?lat={lat}&lng={lon}&formatted=0",
        result_key="results", requires_format="latlon",
        home_url="https://sunrise-sunset.org/", target_types=("location",),
    ),
    _api_spec(
        4666, "openaq_locations_api", "Geospatial & Earth", "geospatial_earth",
        "OpenAQ Global Air Quality Locations API",
        "https://api.openaq.org/v2/locations?city={q_url}&limit=10",
        result_key="results", home_url="https://openaq.org/", target_types=_GEO_TYPES,
    ),
    _api_spec(
        4667, "gbif_species_occurrence", "Geospatial & Earth", "geospatial_earth",
        "GBIF Global Biodiversity Information Facility API",
        "https://api.gbif.org/v1/species/search?q={q_url}&limit=10",
        result_key="results", home_url="https://www.gbif.org/", target_types=_GEO_TYPES,
    ),
    _api_spec(
        4668, "obis_ocean_biodiversity", "Geospatial & Earth", "geospatial_earth",
        "OBIS Ocean Biodiversity Information System API",
        "https://api.obis.org/v3/taxon/complete/verbose/{q_url}",
        home_url="https://obis.org/", target_types=("location", "keyword"),
    ),
    _api_spec(
        4669, "inaturalist_places_api", "Geospatial & Earth", "geospatial_earth",
        "iNaturalist Places & Ecological Regions API",
        "https://api.inaturalist.org/v1/places/autocomplete?q={q_url}",
        result_key="results", home_url="https://www.inaturalist.org/", target_types=_GEO_TYPES,
    ),
    _api_spec(
        4670, "worldbank_countries_api", "Civic & Environmental", "civic_open_data",
        "World Bank Countries & Income Metadata API",
        "https://api.worldbank.org/v2/country?format=json&per_page=300",
        home_url="https://data.worldbank.org/", target_types=_CIVIC_TYPES,
    ),
    _api_spec(
        4671, "worldbank_indicators_search", "Civic & Environmental", "civic_open_data",
        "World Bank Open Data Indicators API",
        "https://api.worldbank.org/v2/indicator?format=json&per_page=10",
        home_url="https://data.worldbank.org/", target_types=("keyword",),
    ),
    _api_spec(
        4672, "reliefweb_disasters_api", "Civic & Environmental", "civic_open_data",
        "UN OCHA ReliefWeb Disasters JSON API",
        "https://api.reliefweb.int/v1/disasters?appname=keryxosint&query[value]={q_url}&limit=10",
        result_key="data", home_url="https://reliefweb.int/", target_types=_CIVIC_TYPES,
    ),
    _api_spec(
        4673, "reliefweb_reports_api", "Civic & Environmental", "civic_open_data",
        "UN OCHA ReliefWeb Humanitarian Reports API",
        "https://api.reliefweb.int/v1/reports?appname=keryxosint&query[value]={q_url}&limit=10",
        result_key="data", home_url="https://reliefweb.int/", target_types=_CIVIC_TYPES,
    ),
    _api_spec(
        4674, "hdx_humanitarian_ckan", "Civic & Environmental", "civic_open_data",
        "UN Humanitarian Data Exchange (HDX) CKAN API",
        "https://data.humdata.org/api/3/action/package_search?q={q_url}&rows=10",
        result_key="result.results", home_url="https://data.humdata.org/", target_types=_CIVIC_TYPES,
    ),
    _api_spec(
        4675, "who_gho_indicators", "Civic & Environmental", "civic_open_data",
        "WHO Global Health Observatory OData API",
        "https://ghoapi.azureedge.net/api/Indicator?$filter=contains(IndicatorName,'{q_url}')&$top=10",
        result_key="value", home_url="https://www.who.int/data/gho", target_types=("keyword",),
    ),
    _api_spec(
        4676, "eurostat_data_toc", "Civic & Environmental", "civic_open_data",
        "Eurostat Statistical Datasets API",
        "https://ec.europa.eu/eurostat/api/dissemination/catalogue/toc/txt?lang=en",
        home_url="https://ec.europa.eu/eurostat/", target_types=("location", "keyword"),
    ),
    _api_spec(
        4677, "datagov_us_ckan", "Civic & Environmental", "civic_open_data",
        "US Data.gov Open Data Catalog (CKAN API)",
        "https://catalog.data.gov/api/3/action/package_search?q={q_url}&rows=10",
        result_key="result.results", home_url="https://data.gov/", target_types=_CIVIC_TYPES,
    ),
    _api_spec(
        4678, "datagov_uk_ckan", "Civic & Environmental", "civic_open_data",
        "UK Data.gov.uk Open Data Catalog (CKAN API)",
        "https://ckan.publishing.service.gov.uk/api/3/action/package_search?q={q_url}&rows=10",
        result_key="result.results", home_url="https://www.data.gov.uk/", target_types=_CIVIC_TYPES,
    ),
    _api_spec(
        4679, "canada_open_data_ckan", "Civic & Environmental", "civic_open_data",
        "Government of Canada Open Data (CKAN API)",
        "https://open.canada.ca/data/en/api/3/action/package_search?q={q_url}&rows=10",
        result_key="result.results", home_url="https://open.canada.ca/", target_types=_CIVIC_TYPES,
    ),
    _api_spec(
        4680, "australia_datagov_ckan", "Civic & Environmental", "civic_open_data",
        "Australia Data.gov.au Open Data (CKAN API)",
        "https://data.gov.au/data/api/3/action/package_search?q={q_url}&rows=10",
        result_key="result.results", home_url="https://data.gov.au/", target_types=_CIVIC_TYPES,
    ),
    _api_spec(
        4681, "france_datagouv_datasets", "Civic & Environmental", "civic_open_data",
        "France data.gouv.fr Open Data API",
        "https://www.data.gouv.fr/api/1/datasets/?q={q_url}&page_size=10",
        result_key="data", home_url="https://www.data.gouv.fr/", target_types=_CIVIC_TYPES,
    ),
    _api_spec(
        4682, "eu_open_data_ckan", "Civic & Environmental", "civic_open_data",
        "European Union Open Data Portal API",
        "https://data.europa.eu/api/hub/search/search?q={q_url}&limit=10",
        result_key="result.results", home_url="https://data.europa.eu/", target_types=_CIVIC_TYPES,
    ),
    _api_spec(
        4683, "switzerland_opendata_ckan", "Civic & Environmental", "civic_open_data",
        "Switzerland Opendata.swiss CKAN API",
        "https://opendata.swiss/api/3/action/package_search?q={q_url}&rows=10",
        result_key="result.results", home_url="https://opendata.swiss/", target_types=_CIVIC_TYPES,
    ),
    _api_spec(
        4684, "brazil_ibge_localidades", "Civic & Environmental", "civic_open_data",
        "Brazil IBGE Municipalities & Localities API",
        "https://servicodados.ibge.gov.br/api/v1/localidades/municipios",
        home_url="https://servicodados.ibge.gov.br/", target_types=("location", "keyword"),
    ),
    _api_spec(
        4685, "hotosm_tasking_manager", "Geospatial & Earth", "geospatial_earth",
        "Humanitarian OpenStreetMap Team (HOT) Projects API",
        "https://tasking-manager-tm4-production-api.hotosm.org/api/v2/projects/?textSearch={q_url}&page=1",
        result_key="results", home_url="https://tasks.hotosm.org/", target_types=_GEO_TYPES,
    ),
    _api_spec(
        4686, "restcountries_geo_api", "Civic & Environmental", "civic_open_data",
        "REST Countries Sovereign & Territory Metadata",
        "https://restcountries.com/v3.1/name/{q_path}",
        home_url="https://restcountries.com/", target_types=("location", "keyword"),
    ),
    _api_spec(
        4687, "osm_changesets_api", "Geospatial & Earth", "geospatial_earth",
        "OpenStreetMap Public Changesets API",
        "https://api.openstreetmap.org/api/0.6/changesets.json?display_name={q_url}",
        result_key="changesets", home_url="https://www.openstreetmap.org/", target_types=("keyword",),
    ),
    _dork_spec(
        4688, "mapillary_street_imagery", "Geospatial & Earth", "geospatial_earth",
        "Mapillary Street-Level Imagery",
        'site:mapillary.com "{q}"',
        "https://www.mapillary.com/", target_types=_GEO_TYPES,
    ),
    _dork_spec(
        4689, "kartaview_street_imagery", "Geospatial & Earth", "geospatial_earth",
        "KartaView Open Street Imagery",
        'site:kartaview.org "{q}"',
        "https://kartaview.org/", target_types=_GEO_TYPES,
    ),
    _dork_spec(
        4690, "geonames_placenames", "Geospatial & Earth", "geospatial_earth",
        "GeoNames Geographical Database",
        'site:geonames.org "{q}"',
        "https://www.geonames.org/", target_types=_GEO_TYPES,
    ),
    _dork_spec(
        4691, "wikivoyage_travel_intel", "Geospatial & Earth", "geospatial_earth",
        "Wikivoyage Regional & Infrastructure Guides",
        'site:en.wikivoyage.org "{q}"',
        "https://en.wikivoyage.org/", target_types=_GEO_TYPES,
    ),
    _dork_spec(
        4692, "global_forest_watch", "Geospatial & Earth", "geospatial_earth",
        "Global Forest Watch Deforestation & Land Use",
        'site:globalforestwatch.org "{q}"',
        "https://www.globalforestwatch.org/", target_types=_GEO_TYPES,
    ),
    _dork_spec(
        4693, "copernicus_earth_obs", "Geospatial & Earth", "geospatial_earth",
        "EU Copernicus Earth Observation & Climate",
        'site:copernicus.eu "{q}"',
        "https://www.copernicus.eu/", target_types=_GEO_TYPES,
    ),
    _dork_spec(
        4694, "gdacs_disaster_alerts", "Geospatial & Earth", "geospatial_earth",
        "GDACS Global Disaster Alert & Coordination System",
        'site:gdacs.org "{q}"',
        "https://www.gdacs.org/", target_types=_CIVIC_TYPES,
    ),
    _dork_spec(
        4695, "smithsonian_volcanism", "Geospatial & Earth", "geospatial_earth",
        "Smithsonian Global Volcanism Program",
        'site:volcano.si.edu "{q}"',
        "https://volcano.si.edu/", target_types=_GEO_TYPES,
    ),
    _dork_spec(
        4696, "usgs_gnis_placenames", "Geospatial & Earth", "geospatial_earth",
        "USGS Geographic Names Information System (GNIS)",
        'site:usgs.gov/us-board-on-geographic-names "{q}"',
        "https://www.usgs.gov/", target_types=_GEO_TYPES,
    ),
    _dork_spec(
        4697, "usgs_water_data", "Geospatial & Earth", "geospatial_earth",
        "USGS National Water Information System",
        'site:waterdata.usgs.gov "{q}"',
        "https://waterdata.usgs.gov/", target_types=_GEO_TYPES,
    ),
    _dork_spec(
        4698, "unesco_world_heritage", "Civic & Environmental", "civic_open_data",
        "UNESCO World Heritage List",
        'site:whc.unesco.org "{q}"',
        "https://whc.unesco.org/", target_types=_GEO_TYPES,
    ),
    _dork_spec(
        4699, "iucn_red_list", "Civic & Environmental", "civic_open_data",
        "IUCN Red List of Threatened Species",
        'site:iucnredlist.org "{q}"',
        "https://www.iucnredlist.org/", target_types=("location", "keyword"),
    ),
    _dork_spec(
        4700, "un_data_portal", "Civic & Environmental", "civic_open_data",
        "UNdata United Nations Statistical Portal",
        'site:data.un.org "{q}"',
        "https://data.un.org/", target_types=_CIVIC_TYPES,
    ),
    _dork_spec(
        4701, "unhcr_refugee_data", "Civic & Environmental", "civic_open_data",
        "UNHCR Operational Data Portal",
        'site:data.unhcr.org "{q}"',
        "https://data.unhcr.org/", target_types=_CIVIC_TYPES,
    ),
    _dork_spec(
        4702, "un_comtrade_stats", "Civic & Environmental", "civic_open_data",
        "UN Comtrade International Trade Statistics",
        'site:comtradeplus.un.org "{q}"',
        "https://comtradeplus.un.org/", target_types=_CIVIC_TYPES,
    ),
    _dork_spec(
        4703, "oecd_data_portal", "Civic & Environmental", "civic_open_data",
        "OECD Economic & Civic Statistics",
        'site:data.oecd.org "{q}"',
        "https://data.oecd.org/", target_types=_CIVIC_TYPES,
    ),
    _dork_spec(
        4704, "imf_economic_data", "Civic & Environmental", "civic_open_data",
        "IMF Macroeconomic Data Portal",
        'site:data.imf.org "{q}"',
        "https://data.imf.org/", target_types=_CIVIC_TYPES,
    ),
    _dork_spec(
        4705, "ilo_labor_stats", "Civic & Environmental", "civic_open_data",
        "ILOSTAT International Labour Organization Data",
        'site:ilostat.ilo.org "{q}"',
        "https://ilostat.ilo.org/", target_types=_CIVIC_TYPES,
    ),
    _dork_spec(
        4706, "fao_agriculture_data", "Civic & Environmental", "civic_open_data",
        "FAOSTAT Food & Agriculture Organization Data",
        'site:fao.org/faostat "{q}"',
        "https://www.fao.org/faostat/", target_types=_CIVIC_TYPES,
    ),
    _dork_spec(
        4707, "us_census_data", "Civic & Environmental", "civic_open_data",
        "US Census Bureau Open Data",
        'site:data.census.gov "{q}"',
        "https://data.census.gov/", target_types=_CIVIC_TYPES,
    ),
    _dork_spec(
        4708, "india_data_gov_in", "Civic & Environmental", "civic_open_data",
        "India Open Government Data (OGD) Platform",
        'site:data.gov.in "{q}"',
        "https://data.gov.in/", target_types=_CIVIC_TYPES,
    ),
    _dork_spec(
        4709, "germany_govdata_de", "Civic & Environmental", "civic_open_data",
        "Germany GovData Open Data Portal",
        'site:govdata.de "{q}"',
        "https://www.govdata.de/", target_types=_CIVIC_TYPES,
    ),
    _dork_spec(
        4710, "japan_estat_portal", "Civic & Environmental", "civic_open_data",
        "Japan e-Stat Official Statistics Portal",
        'site:e-stat.go.jp "{q}"',
        "https://www.e-stat.go.jp/", target_types=_CIVIC_TYPES,
    ),
    _dork_spec(
        4711, "netherlands_pdok_geo", "Geospatial & Earth", "geospatial_earth",
        "Netherlands PDOK Public Geospatial Services",
        'site:pdok.nl "{q}"',
        "https://www.pdok.nl/", target_types=_GEO_TYPES,
    ),
    _dork_spec(
        4712, "climate_trace_emissions", "Civic & Environmental", "civic_open_data",
        "Climate TRACE Global Emissions Inventory",
        'site:climatetrace.org "{q}"',
        "https://climatetrace.org/", target_types=_CIVIC_TYPES,
    ),
    _dork_spec(
        4713, "global_energy_monitor", "Civic & Environmental", "civic_open_data",
        "Global Energy Monitor Infrastructure Tracker",
        'site:globalenergymonitor.org "{q}"',
        "https://globalenergymonitor.org/", target_types=_CIVIC_TYPES,
    ),
    _dork_spec(
        4714, "open_power_system_data", "Civic & Environmental", "civic_open_data",
        "Open Power System Data (OPSD)",
        'site:open-power-system-data.org "{q}"',
        "https://open-power-system-data.org/", target_types=_CIVIC_TYPES,
    ),
    _dork_spec(
        4715, "irena_renewable_energy", "Civic & Environmental", "civic_open_data",
        "IRENA Renewable Energy Statistics",
        'site:irena.org "{q}"',
        "https://www.irena.org/", target_types=_CIVIC_TYPES,
    ),
    _dork_spec(
        4716, "wri_aqueduct_water_risk", "Civic & Environmental", "civic_open_data",
        "World Resources Institute (WRI) Open Data",
        'site:wri.org "{q}"',
        "https://www.wri.org/", target_types=_CIVIC_TYPES,
    ),
    _dork_spec(
        4717, "transparency_intl_cpi", "Civic & Environmental", "civic_open_data",
        "Transparency International Corruption Index",
        'site:transparency.org "{q}"',
        "https://www.transparency.org/", target_types=_CIVIC_TYPES,
    ),
    _dork_spec(
        4718, "acled_conflict_data", "Civic & Environmental", "civic_open_data",
        "ACLED Armed Conflict Location & Event Data",
        'site:acleddata.com "{q}"',
        "https://acleddata.com/", target_types=_CIVIC_TYPES,
    ),
    _dork_spec(
        4719, "geoboundaries_admin", "Geospatial & Earth", "geospatial_earth",
        "geoBoundaries Global Administrative Boundaries",
        'site:geoboundaries.org "{q}"',
        "https://www.geoboundaries.org/", target_types=_GEO_TYPES,
    ),
    _dork_spec(
        4720, "openaddresses_global", "Geospatial & Earth", "geospatial_earth",
        "OpenAddresses Global Address Repository",
        'site:openaddresses.io "{q}"',
        "https://openaddresses.io/", target_types=_GEO_TYPES,
    ),
)


def _make_check_fn(spec: dict[str, Any]) -> Callable[[str], dict[str, Any]]:
    """Build a named OSINT check function bound to a single module spec."""
    def _check(target_value: str) -> dict[str, Any]:
        return _run_spec(spec, target_value)

    _check.__name__ = f"check_{spec['name']}"
    _check.__doc__ = f"Module {spec['id']}: {spec['label']} ({spec['domain_group']})."
    return _check


BATCH_4421_4720_MODULES: dict[str, Callable[[str], dict[str, Any]]] = {}
for _spec in MODULE_SPECS:
    _fn = _make_check_fn(_spec)
    _fn_name = _fn.__name__
    globals()[_fn_name] = _fn
    BATCH_4421_4720_MODULES[_fn_name] = _fn

BATCH_FUNCTIONS = BATCH_4421_4720_MODULES


def run_batch_4421_4720(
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

    from core.finding_quality import eligible_spec

    selected = [spec for spec in selected if eligible_spec(spec)]
    if not selected:
        return []
    with ThreadPoolExecutor(max_workers=6) as pool:
        future_map = {
            pool.submit(BATCH_4421_4720_MODULES[f"check_{s['name']}"], t_val): s["id"]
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
                            "geospatial_maritime_aviation_radio_crypto_civic",
                            t_val,
                            found=False,
                            error=f"Execution error: {exc}",
                        ),
                    )
                )
        ordered.sort(key=lambda item: item[0])
        return [item[1] for item in ordered]
