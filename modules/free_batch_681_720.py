"""Modules 681-720: Corporate/KYB, Sanctions, Crypto/Web3, GEOINT & Telecom/Identity OSINT.

All 40 modules are 100% free, zero-API-key checks returning the MODULE_CONTRACT.md schema:
  {"module": str, "category": str, "found": bool, "identifier": str,
   "url": str | None, "data": dict, "error": str | None}
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import html
import re
from typing import Any, Callable
from urllib.parse import quote, urlparse

try:
    from modules.free_batch_01 import (
        make_result,
        resolve_dns_records,
        safe_get,
        safe_head,
        safe_json,
        safe_post,
        safe_xml,
    )
except ImportError:  # pragma: no cover
    from free_batch_01 import (  # type: ignore
        make_result,
        resolve_dns_records,
        safe_get,
        safe_head,
        safe_json,
        safe_post,
        safe_xml,
    )

try:
    from modules.free_batch_321_370 import _dork_ddg_bing
except ImportError:  # pragma: no cover
    try:
        from free_batch_321_370 import _dork_ddg_bing  # type: ignore
    except ImportError:  # pragma: no cover
        def _dork_ddg_bing(query: str, limit: int = 10) -> tuple[list[dict[str, str]], list[str]]:
            return [], ["_dork_ddg_bing unavailable"]

try:
    import phonenumbers
    from phonenumbers import carrier as pn_carrier
    from phonenumbers import geocoder as pn_geocoder
    from phonenumbers import timezone as pn_timezone
    HAS_PHONENUMBERS = True
except ImportError:  # pragma: no cover
    HAS_PHONENUMBERS = False


# =============================================================================
# Shared Helpers & Offline Reference Tables
# =============================================================================

_GSTIN_STATES: dict[str, str] = {
    "01": "Jammu and Kashmir", "02": "Himachal Pradesh", "03": "Punjab",
    "04": "Chandigarh", "05": "Uttarakhand", "06": "Haryana", "07": "Delhi",
    "08": "Rajasthan", "09": "Uttar Pradesh", "10": "Bihar", "11": "Sikkim",
    "12": "Arunachal Pradesh", "13": "Nagaland", "14": "Manipur", "15": "Mizoram",
    "16": "Tripura", "17": "Meghalaya", "18": "Assam", "19": "West Bengal",
    "20": "Jharkhand", "21": "Odisha", "22": "Chhattisgarh", "23": "Madhya Pradesh",
    "24": "Gujarat", "25": "Daman and Diu", "26": "Dadra and Nagar Haveli",
    "27": "Maharashtra", "28": "Andhra Pradesh (Old)", "29": "Karnataka",
    "30": "Goa", "31": "Lakshadweep", "32": "Kerala", "33": "Tamil Nadu",
    "34": "Puducherry", "35": "Andaman and Nicobar Islands", "36": "Telangana",
    "37": "Andhra Pradesh", "38": "Ladakh", "97": "Other Territory",
    "99": "Centre Jurisdiction",
}

_PAN_ENTITY_TYPES: dict[str, str] = {
    "P": "Individual",
    "C": "Company",
    "H": "Hindu Undivided Family (HUF)",
    "A": "Association of Persons (AOP)",
    "B": "Body of Individuals (BOI)",
    "G": "Government Agency",
    "J": "Artificial Juridical Person",
    "L": "Local Authority",
    "F": "Firm / Limited Liability Partnership (LLP)",
    "T": "Trust",
}

_RTO_STATES: dict[str, str] = {
    "AN": "Andaman and Nicobar Islands", "AP": "Andhra Pradesh", "AR": "Arunachal Pradesh",
    "AS": "Assam", "BR": "Bihar", "CG": "Chhattisgarh", "CH": "Chandigarh",
    "DD": "Dadra and Nagar Haveli and Daman and Diu", "DL": "Delhi", "GA": "Goa",
    "GJ": "Gujarat", "HP": "Himachal Pradesh", "HR": "Haryana", "JH": "Jharkhand",
    "JK": "Jammu and Kashmir", "KA": "Karnataka", "KL": "Kerala", "LA": "Ladakh",
    "LD": "Lakshadweep", "MH": "Maharashtra", "ML": "Meghalaya", "MN": "Manipur",
    "MP": "Madhya Pradesh", "MZ": "Mizoram", "NL": "Nagaland", "OD": "Odisha",
    "OR": "Odisha (Legacy)", "PB": "Punjab", "PY": "Puducherry", "RJ": "Rajasthan",
    "SK": "Sikkim", "TN": "Tamil Nadu", "TR": "Tripura", "TS": "Telangana",
    "TG": "Telangana", "UK": "Uttarakhand", "UA": "Uttarakhand (Legacy)",
    "UP": "Uttar Pradesh", "WB": "West Bengal",
}

_RTO_DISTRICTS: dict[str, str] = {
    "DL01": "Delhi North (Mall Road)", "DL02": "New Delhi (Tilak Marg)",
    "DL03": "Delhi South (Sheikh Sarai)", "DL04": "Delhi West (Janakpuri)",
    "DL05": "Delhi North East (Loni Road)", "DL06": "Delhi Central (Sarai Kale Khan)",
    "DL07": "Delhi East (Mayur Vihar)", "DL08": "Delhi North West (Wazirpur)",
    "DL09": "Delhi South West (Dwarka)", "DL10": "Delhi West II (Raja Garden)",
    "MH01": "Mumbai South (Tardeo)", "MH02": "Mumbai West (Andheri)",
    "MH03": "Mumbai East (Wadala)", "MH04": "Thane", "MH12": "Pune",
    "MH14": "Pimpri-Chinchwad", "MH20": "Chhatrapati Sambhajinagar (Aurangabad)",
    "MH31": "Nagpur", "MH43": "Navi Mumbai (Vashi)", "MH47": "Mumbai North (Borivali)",
    "KA01": "Bengaluru Central (Koramangala)", "KA02": "Bengaluru West (Rajajinagar)",
    "KA03": "Bengaluru East (Indiranagar)", "KA04": "Bengaluru North (Yeshwanthpur)",
    "KA05": "Bengaluru South (Jayanagar)", "KA09": "Mysuru West",
    "KA19": "Mangaluru", "KA51": "Bengaluru Electronic City",
    "TN01": "Chennai Central (Ayanavaram)", "TN02": "Chennai North West (Anna Nagar)",
    "TN03": "Chennai North East (Tondiarpet)", "TN04": "Chennai East (Royapuram)",
    "TN05": "Chennai North (Kolathur)", "TN06": "Chennai South East (Mandaveli)",
    "TN07": "Chennai South (Thiruvanmiyur)", "TN09": "Chennai West (KK Nagar)",
    "TN10": "Chennai South West (Virugambakkam)", "TN22": "Meenambakkam",
    "TN37": "Coimbatore South", "TN38": "Coimbatore North", "TN58": "Madurai South",
    "TS09": "Hyderabad Central (Khairatabad)", "TS07": "Rangareddy (Kondapur)",
    "TG09": "Hyderabad Central (Khairatabad)", "GJ01": "Ahmedabad",
    "GJ03": "Rajkot", "GJ05": "Surat", "GJ06": "Vadodara",
    "UP14": "Ghaziabad", "UP16": "Gautam Buddha Nagar (Noida)", "UP32": "Lucknow",
    "UP70": "Prayagraj", "UP80": "Agra", "HR26": "Gurugram", "HR51": "Faridabad",
    "RJ14": "Jaipur South", "WB02": "Kolkata (Beltala)", "KL01": "Thiruvananthapuram",
    "KL07": "Ernakulam (Kochi)", "CH01": "Chandigarh", "PB10": "Ludhiana",
}

_INDIA_TELECOM_PREFIXES: dict[str, tuple[str, str]] = {
    "9810": ("Airtel", "Delhi NCR"), "9811": ("Vodafone Idea (Vi)", "Delhi NCR"),
    "9818": ("Airtel", "Delhi NCR"), "9871": ("Airtel", "Delhi NCR"),
    "9899": ("Vodafone Idea (Vi)", "Delhi NCR"), "9820": ("Vodafone Idea (Vi)", "Mumbai"),
    "9821": ("Vodafone Idea (Vi)", "Mumbai"), "9819": ("Vodafone Idea (Vi)", "Mumbai"),
    "9867": ("Airtel", "Mumbai"), "9892": ("Airtel", "Mumbai"),
    "9840": ("Airtel", "Chennai"), "9841": ("Vodafone Idea (Vi)", "Chennai"),
    "9845": ("Airtel", "Karnataka"), "9880": ("Airtel", "Karnataka"),
    "9886": ("Vodafone Idea (Vi)", "Karnataka"), "9900": ("Airtel", "Karnataka"),
    "9849": ("Airtel", "Andhra Pradesh & Telangana"), "9848": ("Vodafone Idea (Vi)", "Andhra Pradesh & Telangana"),
    "9822": ("Vodafone Idea (Vi)", "Maharashtra & Goa"), "9823": ("Vodafone Idea (Vi)", "Maharashtra & Goa"),
    "9890": ("Airtel", "Maharashtra & Goa"), "9830": ("Vodafone Idea (Vi)", "Kolkata"),
    "9831": ("Airtel", "Kolkata"), "9825": ("Vodafone Idea (Vi)", "Gujarat"),
    "9898": ("Airtel", "Gujarat"), "9829": ("Airtel", "Rajasthan"),
    "9828": ("Vodafone Idea (Vi)", "Rajasthan"), "9847": ("Vodafone Idea (Vi)", "Kerala"),
    "9895": ("Airtel", "Kerala"), "9814": ("Vodafone Idea (Vi)", "Punjab"),
    "9815": ("Airtel", "Punjab"), "9412": ("BSNL", "UP West"),
    "9415": ("BSNL", "UP East"), "9444": ("BSNL", "Chennai"),
    "9448": ("BSNL", "Karnataka"), "9422": ("BSNL", "Maharashtra & Goa"),
    "7000": ("Reliance Jio", "Madhya Pradesh & Chhattisgarh"),
    "7011": ("Reliance Jio", "Delhi NCR"), "7021": ("Reliance Jio", "Mumbai"),
    "7042": ("Reliance Jio", "Delhi NCR"), "7977": ("Reliance Jio", "Mumbai"),
    "8080": ("Vodafone Idea (Vi)", "Mumbai"), "8108": ("Reliance Jio", "Mumbai"),
    "8800": ("Airtel", "Delhi NCR"), "8826": ("Airtel", "Delhi NCR"),
    "9004": ("Airtel", "Mumbai"), "9167": ("Airtel", "Mumbai"),
    "9560": ("Airtel", "Delhi NCR"), "9650": ("Airtel", "Delhi NCR"),
    "9711": ("Vodafone Idea (Vi)", "Delhi NCR"), "9910": ("Airtel", "Delhi NCR"),
    "9920": ("Vodafone Idea (Vi)", "Mumbai"), "9930": ("Vodafone Idea (Vi)", "Mumbai"),
    "9958": ("Airtel", "Delhi NCR"), "9999": ("Vodafone Idea (Vi)", "Delhi NCR"),
    "6200": ("Reliance Jio", "Bihar & Jharkhand"), "6260": ("Reliance Jio", "Madhya Pradesh & Chhattisgarh"),
    "6350": ("Reliance Jio", "Rajasthan"), "6360": ("Reliance Jio", "Karnataka"),
    "6370": ("Reliance Jio", "Odisha"), "6380": ("Reliance Jio", "Tamil Nadu"),
}

_MMSI_MID_COUNTRIES: dict[str, tuple[str, str]] = {
    "201": ("Albania", "AL"), "205": ("Belgium", "BE"), "209": ("Cyprus", "CY"),
    "210": ("Cyprus", "CY"), "211": ("Germany", "DE"), "212": ("Cyprus", "CY"),
    "215": ("Malta", "MT"), "218": ("Germany", "DE"), "219": ("Denmark", "DK"),
    "220": ("Denmark", "DK"), "224": ("Spain", "ES"), "225": ("Spain", "ES"),
    "226": ("France", "FR"), "227": ("France", "FR"), "228": ("France", "FR"),
    "229": ("Malta", "MT"), "230": ("Finland", "FI"), "232": ("United Kingdom", "GB"),
    "233": ("United Kingdom", "GB"), "234": ("United Kingdom", "GB"),
    "235": ("United Kingdom", "GB"), "236": ("Gibraltar", "GI"),
    "237": ("Greece", "GR"), "238": ("Croatia", "HR"), "239": ("Greece", "GR"),
    "240": ("Greece", "GR"), "241": ("Greece", "GR"), "244": ("Netherlands", "NL"),
    "245": ("Netherlands", "NL"), "246": ("Netherlands", "NL"),
    "247": ("Italy", "IT"), "248": ("Malta", "MT"), "249": ("Malta", "MT"),
    "250": ("Ireland", "IE"), "255": ("Portugal (Madeira)", "PT"),
    "256": ("Malta", "MT"), "257": ("Norway", "NO"), "258": ("Norway", "NO"),
    "259": ("Norway", "NO"), "261": ("Poland", "PL"), "263": ("Portugal", "PT"),
    "265": ("Sweden", "SE"), "266": ("Sweden", "SE"), "271": ("Turkey", "TR"),
    "272": ("Ukraine", "UA"), "273": ("Russia", "RU"), "303": ("United States (Alaska)", "US"),
    "304": ("Antigua and Barbuda", "AG"), "305": ("Antigua and Barbuda", "AG"),
    "308": ("Bahamas", "BS"), "309": ("Bahamas", "BS"), "310": ("Bermuda", "BM"),
    "311": ("Bahamas", "BS"), "312": ("Belize", "BZ"), "314": ("Barbados", "BB"),
    "316": ("Canada", "CA"), "319": ("Cayman Islands", "KY"),
    "338": ("United States", "US"), "341": ("Saint Kitts and Nevis", "KN"),
    "345": ("Mexico", "MX"), "351": ("Panama", "PA"), "352": ("Panama", "PA"),
    "353": ("Panama", "PA"), "354": ("Panama", "PA"), "355": ("Panama", "PA"),
    "356": ("Panama", "PA"), "357": ("Panama", "PA"), "366": ("United States", "US"),
    "367": ("United States", "US"), "368": ("United States", "US"),
    "369": ("United States", "US"), "370": ("Panama", "PA"), "371": ("Panama", "PA"),
    "372": ("Panama", "PA"), "373": ("Panama", "PA"), "374": ("Panama", "PA"),
    "375": ("Saint Vincent and the Grenadines", "VC"), "376": ("Saint Vincent and the Grenadines", "VC"),
    "377": ("Saint Vincent and the Grenadines", "VC"), "378": ("British Virgin Islands", "VG"),
    "403": ("Saudi Arabia", "SA"), "412": ("China", "CN"), "413": ("China", "CN"),
    "414": ("China", "CN"), "416": ("Taiwan", "TW"), "419": ("India", "IN"),
    "422": ("Iran", "IR"), "428": ("Israel", "IL"), "431": ("Japan", "JP"),
    "432": ("Japan", "JP"), "440": ("South Korea", "KR"), "441": ("South Korea", "KR"),
    "447": ("Kuwait", "KW"), "466": ("Qatar", "QA"), "470": ("United Arab Emirates", "AE"),
    "477": ("Hong Kong", "HK"), "503": ("Australia", "AU"), "512": ("New Zealand", "NZ"),
    "525": ("Indonesia", "ID"), "533": ("Malaysia", "MY"), "538": ("Marshall Islands", "MH"),
    "548": ("Philippines", "PH"), "563": ("Singapore", "SG"), "564": ("Singapore", "SG"),
    "565": ("Singapore", "SG"), "566": ("Singapore", "SG"), "567": ("Thailand", "TH"),
    "574": ("Vietnam", "VN"), "601": ("South Africa", "ZA"), "622": ("Egypt", "EG"),
    "636": ("Liberia", "LR"), "637": ("Liberia", "LR"), "657": ("Nigeria", "NG"),
    "701": ("Argentina", "AR"), "710": ("Brazil", "BR"), "725": ("Chile", "CL"),
    "730": ("Colombia", "CO"),
}

_COUNTRY_CALLING_FALLBACK: dict[str, str] = {
    "1": "US/CA", "7": "RU/KZ", "20": "EG", "27": "ZA", "30": "GR", "31": "NL",
    "32": "BE", "33": "FR", "34": "ES", "39": "IT", "41": "CH", "44": "GB",
    "49": "DE", "52": "MX", "55": "BR", "61": "AU", "62": "ID", "65": "SG",
    "81": "JP", "82": "KR", "86": "CN", "91": "IN", "92": "PK", "971": "AE",
    "966": "SA", "852": "HK", "886": "TW",
}


def _clean_domain(domain_or_url: str) -> str:
    raw = (domain_or_url or "").strip().lower()
    if "://" in raw:
        raw = urlparse(raw).netloc or raw
    return raw.split("/", 1)[0].split(":", 1)[0].strip()


def _dork_result(module: str, category: str, identifier: str, query: str) -> dict[str, Any]:
    q = (identifier or "").strip()
    if not q:
        return make_result(module, category, identifier, error="Empty query")
    hits, errs = _dork_ddg_bing(query, limit=8)
    dork_url = f"https://duckduckgo.com/?q={quote(query)}"
    if hits:
        return make_result(
            module,
            category,
            q,
            found=True,
            url=hits[0].get("url") or dork_url,
            data={"query": query, "hit_count": len(hits), "hits": hits},
        )
    return make_result(
        module,
        category,
        q,
        found=False,
        url=dork_url,
        data={"query": query, "hit_count": 0, "hits": []},
        error="; ".join(errs) if errs else None,
    )


def _extract_meta_tags(html_text: str) -> dict[str, str]:
    tags: dict[str, str] = {}
    for match in re.finditer(
        r'<meta\s+[^>]*?(?:property|name)=["\']([^"\']+)["\'][^>]*?content=["\']([^"\']*)["\']',
        html_text,
        re.IGNORECASE | re.DOTALL,
    ):
        tags[match.group(1).strip().lower()] = html.unescape(match.group(2).strip())
    for match in re.finditer(
        r'<meta\s+[^>]*?content=["\']([^"\']*)["\'][^>]*?(?:property|name)=["\']([^"\']+)["\']',
        html_text,
        re.IGNORECASE | re.DOTALL,
    ):
        key = match.group(2).strip().lower()
        tags.setdefault(key, html.unescape(match.group(1).strip()))
    return tags


# =============================================================================
# 681–699: Corporate / KYB, Sanctions & Knowledge Graphs
# =============================================================================

def check_gleif_lei_company(company_or_lei: str) -> dict[str, Any]:
    """681. Query GLEIF LEI API by legal name or 20-character LEI."""
    mod, cat = "gleif_lei_company", "Corporate/KYB"
    q = (company_or_lei or "").strip()
    if not q:
        return make_result(mod, cat, company_or_lei, error="Empty company or LEI")

    if re.fullmatch(r"[A-Za-z0-9]{20}", q):
        url = f"https://api.gleif.org/api/v1/lei-records/{q.upper()}"
    else:
        url = f"https://api.gleif.org/api/v1/lei-records?filter[entity.legalName]={quote(q)}&page[size]=5"

    data, err = safe_json(url)
    if err or not isinstance(data, dict):
        return make_result(mod, cat, q, url=url, error=err or "Invalid GLEIF response")

    raw_records = data.get("data")
    records = [raw_records] if isinstance(raw_records, dict) else (raw_records if isinstance(raw_records, list) else [])
    if not records:
        return make_result(mod, cat, q, found=False, url=url)

    parsed: list[dict[str, Any]] = []
    for rec in records[:5]:
        attrs = rec.get("attributes") or {}
        ent = attrs.get("entity") or {}
        reg = attrs.get("registration") or {}
        parsed.append({
            "lei": attrs.get("lei") or rec.get("id"),
            "legal_name": (ent.get("legalName") or {}).get("name"),
            "status": ent.get("status"),
            "jurisdiction": ent.get("jurisdiction"),
            "category": ent.get("category"),
            "legal_address": ent.get("legalAddress"),
            "headquarters_address": ent.get("headquartersAddress"),
            "registration_status": reg.get("status"),
            "initial_registration": reg.get("initialRegistrationDate"),
            "next_renewal": reg.get("nextRenewalDate"),
        })

    first_lei = parsed[0].get("lei")
    rec_url = f"https://search.gleif.org/#/record/{first_lei}" if first_lei else url
    return make_result(mod, cat, q, found=True, url=rec_url, data={"count": len(parsed), "records": parsed})


def check_sec_edgar_dork(company: str) -> dict[str, Any]:
    """682. Dork SEC EDGAR CIK and public filings (10-K, 10-Q, 8-K)."""
    q = (company or "").strip()
    return _dork_result("sec_edgar_dork", "Corporate/KYB", q, f'site:sec.gov "{q}" (CIK OR "10-K" OR "10-Q" OR "8-K" OR edgar)')


def check_opencorporates_dork(company: str) -> dict[str, Any]:
    """683. Dork OpenCorporates public company registry records."""
    q = (company or "").strip()
    return _dork_result("opencorporates_dork", "Corporate/KYB", q, f'site:opencorporates.com "{q}"')


def check_uk_companies_house_dork(company: str) -> dict[str, Any]:
    """684. Dork UK Companies House public company filings."""
    q = (company or "").strip()
    return _dork_result(
        "uk_companies_house_dork",
        "Corporate/KYB",
        q,
        f'site:find-and-update.company-information.service.gov.uk "{q}"',
    )


def check_crunchbase_company_dork(company: str) -> dict[str, Any]:
    """685. Dork Crunchbase public organization profile."""
    q = (company or "").strip()
    return _dork_result("crunchbase_company_dork", "Corporate/KYB", q, f'site:crunchbase.com/organization "{q}"')


def check_india_mca_din_dork(target: str) -> dict[str, Any]:
    """686. Dork India MCA / ZaubaCorp / Tofler corporate and DIN director records."""
    q = (target or "").strip()
    return _dork_result(
        "india_mca_din_dork",
        "Corporate/KYB",
        q,
        f'(site:zaubacorp.com OR site:tofler.in OR site:mca.gov.in) "{q}"',
    )


def check_india_gstin_decoder(gstin: str) -> dict[str, Any]:
    """687. Offline 15-char Indian GSTIN checksum, state code & embedded PAN decoder."""
    mod, cat = "india_gstin_decoder", "Corporate/KYB"
    code = (gstin or "").strip().upper()
    if not re.fullmatch(r"[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]", code):
        return make_result(mod, cat, code or gstin, found=False, error="Invalid 15-char GSTIN format")

    state_code = code[:2]
    state_name = _GSTIN_STATES.get(state_code)
    if not state_name:
        return make_result(mod, cat, code, found=False, error=f"Unknown GSTIN state code: {state_code}")

    pan = code[2:12]
    pan_type = _PAN_ENTITY_TYPES.get(pan[3], "Unknown")

    charset = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    total = 0
    for idx, ch in enumerate(code[:14]):
        val = charset.index(ch)
        factor = 1 if idx % 2 == 0 else 2
        prod = val * factor
        total += (prod // 36) + (prod % 36)
    expected_check = charset[(36 - (total % 36)) % 36]

    return make_result(
        mod,
        cat,
        code,
        found=True,
        data={
            "gstin": code,
            "state_code": state_code,
            "state_name": state_name,
            "embedded_pan": pan,
            "pan_entity_type": pan_type,
            "entity_number": code[12],
            "check_digit": code[14],
            "expected_check_digit": expected_check,
            "checksum_valid": code[14] == expected_check,
        },
    )


def check_india_pan_decoder(pan: str) -> dict[str, Any]:
    """688. Offline 10-char Indian PAN format & 4th-char entity type decoder."""
    mod, cat = "india_pan_decoder", "Corporate/KYB"
    code = (pan or "").strip().upper()
    if not re.fullmatch(r"[A-Z]{5}[0-9]{4}[A-Z]", code):
        return make_result(mod, cat, code or pan, found=False, error="Invalid 10-char PAN format")

    entity_char = code[3]
    entity_type = _PAN_ENTITY_TYPES.get(entity_char)
    if not entity_type:
        return make_result(mod, cat, code, found=False, error=f"Unknown PAN 4th-char entity code: {entity_char}")

    return make_result(
        mod,
        cat,
        code,
        found=True,
        data={
            "pan": code,
            "entity_code": entity_char,
            "entity_type": entity_type,
            "name_initial": code[4],
            "sequence_digits": code[5:9],
            "check_char": code[9],
        },
    )


def check_india_ifsc_razorpay(ifsc: str) -> dict[str, Any]:
    """689. Lookup Indian bank branch details via Razorpay IFSC API."""
    mod, cat = "india_ifsc_razorpay", "Corporate/KYB"
    code = (ifsc or "").strip().upper()
    if not re.fullmatch(r"[A-Z]{4}0[A-Z0-9]{6}", code):
        return make_result(mod, cat, code or ifsc, found=False, error="Invalid 11-char IFSC format")

    url = f"https://ifsc.razorpay.com/{code}"
    data, err = safe_json(url)
    if err or not isinstance(data, dict) or not data.get("BANK"):
        return make_result(mod, cat, code, found=False, url=url, error=err or "IFSC not found")

    return make_result(
        mod,
        cat,
        code,
        found=True,
        url=url,
        data={
            "ifsc": data.get("IFSC") or code,
            "bank": data.get("BANK"),
            "bank_code": data.get("BANKCODE"),
            "branch": data.get("BRANCH"),
            "address": data.get("ADDRESS"),
            "city": data.get("CITY"),
            "district": data.get("DISTRICT"),
            "state": data.get("STATE"),
            "micr": data.get("MICR"),
            "neft": data.get("NEFT"),
            "rtgs": data.get("RTGS"),
            "imps": data.get("IMPS"),
            "upi": data.get("UPI"),
        },
    )


def check_india_rto_decoder(rto: str) -> dict[str, Any]:
    """690. Offline Indian RTO state/district prefix decoder (e.g., TN01, MH12, DL01)."""
    mod, cat = "india_rto_decoder", "GEOINT/Transport"
    raw = re.sub(r"[\s-]+", "", (rto or "").strip().upper())
    match = re.match(r"^([A-Z]{2})(\d{1,2})", raw)
    if not match:
        return make_result(mod, cat, rto, found=False, error="Invalid Indian RTO/plate prefix")

    state_code = match.group(1)
    rto_num = match.group(2).zfill(2)
    rto_prefix = f"{state_code}{rto_num}"
    state_name = _RTO_STATES.get(state_code)
    if not state_name:
        return make_result(mod, cat, raw, found=False, error=f"Unknown Indian RTO state code: {state_code}")

    district = _RTO_DISTRICTS.get(rto_prefix)
    return make_result(
        mod,
        cat,
        rto_prefix,
        found=True,
        data={
            "input": raw,
            "rto_code": rto_prefix,
            "state_code": state_code,
            "state_name": state_name,
            "district_office": district or "State RTO zone (district code not in compact table)",
        },
    )


def check_india_pincode_api(pincode: str) -> dict[str, Any]:
    """691. Lookup 6-digit Indian PIN code via India Post API."""
    mod, cat = "india_pincode_api", "GEOINT/Location"
    pin = re.sub(r"\s+", "", (pincode or "").strip())
    if not re.fullmatch(r"[1-9][0-9]{5}", pin):
        return make_result(mod, cat, pin or pincode, found=False, error="Invalid 6-digit Indian PIN code")

    url = f"https://api.postalpincode.in/pincode/{pin}"
    data, err = safe_json(url)
    if err or not isinstance(data, list) or not data:
        return make_result(mod, cat, pin, found=False, url=url, error=err or "Invalid PostalPincode response")

    entry = data[0] if isinstance(data[0], dict) else {}
    offices = entry.get("PostOffice") or []
    if entry.get("Status") != "Success" or not offices:
        return make_result(mod, cat, pin, found=False, url=url, error=entry.get("Message") or "PIN not found")

    first = offices[0]
    return make_result(
        mod,
        cat,
        pin,
        found=True,
        url=url,
        data={
            "pincode": pin,
            "count": len(offices),
            "district": first.get("District"),
            "state": first.get("State"),
            "region": first.get("Region"),
            "circle": first.get("Circle"),
            "post_offices": [
                {
                    "name": o.get("Name"),
                    "branch_type": o.get("BranchType"),
                    "delivery_status": o.get("DeliveryStatus"),
                }
                for o in offices[:10]
            ],
        },
    )


def check_zippopotam_postal_api(postal_or_country_zip: str) -> dict[str, Any]:
    """692. Lookup global postal codes via Zippopotam.us (supports 'cc/postal' or US ZIP)."""
    mod, cat = "zippopotam_postal_api", "GEOINT/Location"
    raw = (postal_or_country_zip or "").strip()
    if not raw:
        return make_result(mod, cat, postal_or_country_zip, found=False, error="Empty postal code")

    if "/" in raw:
        country, postal = [p.strip() for p in raw.split("/", 1)]
        country = country.lower()
    elif re.fullmatch(r"\d{5}(?:-\d{4})?", raw):
        country, postal = "us", raw.split("-", 1)[0]
    elif re.fullmatch(r"[1-9][0-9]{5}", raw):
        country, postal = "in", raw
    else:
        return make_result(mod, cat, raw, found=False, error="Provide '<country_code>/<postal>' (e.g. us/90210)")

    url = f"https://api.zippopotam.us/{quote(country)}/{quote(postal)}"
    data, err = safe_json(url)
    if err or not isinstance(data, dict) or not data.get("places"):
        return make_result(mod, cat, raw, found=False, url=url, error=err or "Postal code not found")

    places = data.get("places") or []
    return make_result(
        mod,
        cat,
        f"{country}/{postal}",
        found=True,
        url=url,
        data={
            "country": data.get("country"),
            "country_abbreviation": data.get("country abbreviation"),
            "post_code": data.get("post code"),
            "places": places[:10],
        },
    )


def check_opensanctions_entity_dork(entity: str) -> dict[str, Any]:
    """693. Dork OpenSanctions PEP/sanctions entity database."""
    q = (entity or "").strip()
    return _dork_result("opensanctions_entity_dork", "Sanctions", q, f'site:opensanctions.org "{q}"')


def check_ofac_sdn_dork(entity: str) -> dict[str, Any]:
    """694. Dork US Treasury OFAC SDN sanctions list."""
    q = (entity or "").strip()
    return _dork_result(
        "ofac_sdn_dork",
        "Sanctions",
        q,
        f'(site:sanctionssearch.ofac.treas.gov OR site:treasury.gov) "{q}" (SDN OR sanctions)',
    )


def check_icij_offshore_dork(entity: str) -> dict[str, Any]:
    """695. Dork ICIJ Offshore Leaks database."""
    q = (entity or "").strip()
    return _dork_result("icij_offshore_dork", "Sanctions/Leaks", q, f'site:offshoreleaks.icij.org "{q}"')


def check_littlesis_entity_api(name: str) -> dict[str, Any]:
    """696. Search LittleSis power/influence entity graph API."""
    mod, cat = "littlesis_entity_api", "Corporate/Influence"
    q = (name or "").strip()
    if not q:
        return make_result(mod, cat, name, error="Empty query")

    url = f"https://littlesis.org/api/entities/search?q={quote(q)}"
    data, err = safe_json(url)
    if err or not isinstance(data, dict):
        return make_result(mod, cat, q, url=url, error=err or "Invalid LittleSis response")

    entities = data.get("data") or []
    if not isinstance(entities, list) or not entities:
        return make_result(mod, cat, q, found=False, url=url)

    parsed = []
    for item in entities[:5]:
        attrs = item.get("attributes") or {}
        links = item.get("links") or {}
        parsed.append({
            "id": item.get("id"),
            "name": attrs.get("name"),
            "blurb": attrs.get("blurb"),
            "types": attrs.get("types"),
            "url": links.get("self"),
        })
    return make_result(
        mod,
        cat,
        q,
        found=True,
        url=parsed[0].get("url") or url,
        data={"count": len(parsed), "entities": parsed},
    )


def check_wikidata_entity_api(query: str) -> dict[str, Any]:
    """697. Search Wikidata knowledge graph entities."""
    mod, cat = "wikidata_entity_api", "Knowledge Graph"
    q = (query or "").strip()
    if not q:
        return make_result(mod, cat, query, error="Empty query")

    url = f"https://www.wikidata.org/w/api.php?action=wbsearchentities&search={quote(q)}&language=en&format=json&limit=5"
    data, err = safe_json(url)
    if err or not isinstance(data, dict):
        return make_result(mod, cat, q, url=url, error=err or "Invalid Wikidata response")

    hits = data.get("search") or []
    if not isinstance(hits, list) or not hits:
        return make_result(mod, cat, q, found=False, url=url)

    parsed = [
        {
            "id": h.get("id"),
            "label": h.get("label"),
            "description": h.get("description"),
            "url": h.get("concepturi") or (f"https://www.wikidata.org/wiki/{h.get('id')}" if h.get("id") else None),
        }
        for h in hits[:5]
    ]
    return make_result(mod, cat, q, found=True, url=parsed[0].get("url") or url, data={"count": len(parsed), "entities": parsed})


def check_wikipedia_opensearch(query: str) -> dict[str, Any]:
    """698. Search Wikipedia OpenSearch API for encyclopedic entity matches."""
    mod, cat = "wikipedia_opensearch", "Knowledge Graph"
    q = (query or "").strip()
    if not q:
        return make_result(mod, cat, query, error="Empty query")

    url = f"https://en.wikipedia.org/w/api.php?action=opensearch&search={quote(q)}&limit=5&format=json"
    data, err = safe_json(url)
    if err or not isinstance(data, list) or len(data) < 4:
        return make_result(mod, cat, q, url=url, error=err or "Invalid Wikipedia OpenSearch response")

    titles = data[1] if isinstance(data[1], list) else []
    descs = data[2] if isinstance(data[2], list) else []
    urls = data[3] if isinstance(data[3], list) else []
    if not titles:
        return make_result(mod, cat, q, found=False, url=url)

    articles = [
        {
            "title": titles[i],
            "description": descs[i] if i < len(descs) else "",
            "url": urls[i] if i < len(urls) else None,
        }
        for i in range(min(len(titles), 5))
    ]
    return make_result(mod, cat, q, found=True, url=articles[0].get("url") or url, data={"count": len(articles), "articles": articles})


def check_wayback_cdx_snapshots(url_or_domain: str) -> dict[str, Any]:
    """699. Query Wayback Machine CDX API for archived snapshots."""
    mod, cat = "wayback_cdx_snapshots", "Archive/History"
    target = (url_or_domain or "").strip()
    if not target:
        return make_result(mod, cat, url_or_domain, error="Empty URL or domain")

    cdx_url = (
        f"https://web.archive.org/cdx/search/cdx?url={quote(target)}"
        "&output=json&limit=5&fl=timestamp,original,statuscode,mimetype"
    )
    data, err = safe_json(cdx_url)
    if err or not isinstance(data, list) or len(data) <= 1:
        return make_result(mod, cat, target, found=False, url=cdx_url, error=err)

    headers = data[0]
    snapshots = [dict(zip(headers, row)) for row in data[1:] if isinstance(row, list)]
    if not snapshots:
        return make_result(mod, cat, target, found=False, url=cdx_url)

    latest_ts = snapshots[0].get("timestamp", "")
    archive_url = f"https://web.archive.org/web/{latest_ts}/{snapshots[0].get('original', target)}"
    return make_result(
        mod,
        cat,
        target,
        found=True,
        url=archive_url,
        data={"count": len(snapshots), "snapshots": snapshots},
    )


# =============================================================================
# 700–710: Crypto / Web3
# =============================================================================

def check_ens_domains_subgraph(name_or_addr: str) -> dict[str, Any]:
    """700. Resolve ENS .eth domain or Ethereum address via ENSIdeas resolver."""
    mod, cat = "ens_domains_subgraph", "Crypto/Web3"
    q = (name_or_addr or "").strip()
    if not q or (not q.lower().endswith(".eth") and not re.fullmatch(r"0x[a-fA-F0-9]{40}", q)):
        return make_result(mod, cat, q or name_or_addr, found=False, error="Requires .eth name or 0x address")

    url = f"https://api.ensideas.com/ens/resolve/{quote(q)}"
    data, err = safe_json(url)
    if err or not isinstance(data, dict) or (not data.get("address") and not data.get("name")):
        return make_result(mod, cat, q, found=False, url=url, error=err)

    return make_result(
        mod,
        cat,
        q,
        found=True,
        url=f"https://app.ens.domains/{quote(data.get('name') or q)}",
        data={
            "name": data.get("name"),
            "display_name": data.get("displayName"),
            "address": data.get("address"),
            "avatar": data.get("avatar"),
        },
    )


def check_unstoppable_domains_api(domain: str) -> dict[str, Any]:
    """701. Resolve Unstoppable Domains (.crypto, .nft, .x, .wallet, .zil, etc.)."""
    mod, cat = "unstoppable_domains_api", "Crypto/Web3"
    dom = _clean_domain(domain)
    ud_tlds = (".crypto", ".nft", ".x", ".wallet", ".blockchain", ".bitcoin", ".dao", ".888", ".zil", ".polygon")
    if not dom or not dom.endswith(ud_tlds):
        return make_result(mod, cat, dom or domain, found=False, error="Not an Unstoppable Domains TLD")

    url = f"https://api.unstoppabledomains.com/resolve/domains/{quote(dom)}"
    data, err = safe_json(url)
    if err or not isinstance(data, dict):
        return make_result(mod, cat, dom, found=False, url=url, error=err)

    meta = data.get("meta") or {}
    records = data.get("records") or {}
    if not meta.get("owner") and not records:
        return make_result(mod, cat, dom, found=False, url=url)

    return make_result(
        mod,
        cat,
        dom,
        found=True,
        url=f"https://unstoppabledomains.com/d/{quote(dom)}",
        data={"owner": meta.get("owner"), "blockchain": meta.get("blockchain"), "records": records},
    )


def check_solana_sns_bonfida(name: str) -> dict[str, Any]:
    """702. Resolve Solana Name Service (.sol) domain via Bonfida SNS proxy."""
    mod, cat = "solana_sns_bonfida", "Crypto/Web3"
    raw = (name or "").strip().lower()
    if not raw.endswith(".sol"):
        return make_result(mod, cat, raw or name, found=False, error="Requires .sol domain")

    clean = raw[:-4]
    if not clean:
        return make_result(mod, cat, raw, found=False, error="Empty .sol domain")

    url = f"https://sns-sdk-proxy.bonfida.workers.dev/resolve/{quote(clean)}"
    data, err = safe_json(url)
    if err or not isinstance(data, dict) or data.get("s") != "ok" or not data.get("result"):
        return make_result(mod, cat, raw, found=False, url=url, error=err)

    return make_result(
        mod,
        cat,
        raw,
        found=True,
        url=f"https://www.sns.id/domain?domain={quote(clean)}",
        data={"domain": raw, "owner": data.get("result")},
    )


def check_ton_dns_resolver(name: str) -> dict[str, Any]:
    """703. Resolve TON DNS (.ton) domain via tonapi.io."""
    mod, cat = "ton_dns_resolver", "Crypto/Web3"
    dom = _clean_domain(name)
    if not dom.endswith(".ton"):
        return make_result(mod, cat, dom or name, found=False, error="Requires .ton domain")

    url = f"https://tonapi.io/v2/dns/{quote(dom)}/resolve"
    data, err = safe_json(url)
    if err or not isinstance(data, dict) or data.get("error"):
        return make_result(mod, cat, dom, found=False, url=url, error=err or data.get("error") if isinstance(data, dict) else None)

    if not any(data.get(k) for k in ("wallet", "sites", "next_resolver", "storage")):
        return make_result(mod, cat, dom, found=False, url=url)

    return make_result(mod, cat, dom, found=True, url=url, data=data)


def _check_blockscout_address(base_url: str, explorer_url: str, mod: str, chain: str, addr: str) -> dict[str, Any]:
    clean = (addr or "").strip()
    if not re.fullmatch(r"0x[a-fA-F0-9]{40}", clean):
        return make_result(mod, "Crypto/Web3", clean or addr, found=False, error=f"Invalid {chain} EVM address")

    url = f"{base_url}/api/v2/addresses/{clean}"
    data, err = safe_json(url)
    if err or not isinstance(data, dict) or not data.get("hash") or data.get("message") == "Not found":
        return make_result(mod, "Crypto/Web3", clean, found=False, url=url, error=err)

    return make_result(
        mod,
        "Crypto/Web3",
        clean,
        found=True,
        url=f"{explorer_url}/address/{clean}",
        data={
            "chain": chain,
            "address": data.get("hash"),
            "coin_balance_wei": data.get("coin_balance"),
            "is_contract": data.get("is_contract"),
            "is_verified": data.get("is_verified"),
            "name": data.get("name"),
            "ens_domain_name": data.get("ens_domain_name"),
            "has_tokens": data.get("has_tokens"),
            "exchange_rate": data.get("exchange_rate"),
        },
    )


def check_eth_blockscout_address(addr: str) -> dict[str, Any]:
    """704. Inspect Ethereum address/contract via Blockscout v2 API."""
    return _check_blockscout_address(
        "https://eth.blockscout.com", "https://eth.blockscout.com", "eth_blockscout_address", "Ethereum", addr
    )


def check_base_blockscout_address(addr: str) -> dict[str, Any]:
    """705. Inspect Base L2 address/contract via Blockscout v2 API."""
    return _check_blockscout_address(
        "https://base.blockscout.com", "https://base.blockscout.com", "base_blockscout_address", "Base", addr
    )


def check_btc_mempool_address(addr: str) -> dict[str, Any]:
    """706. Inspect Bitcoin address balance and tx counts via Mempool.space API."""
    mod, cat = "btc_mempool_address", "Crypto/Web3"
    clean = (addr or "").strip()
    if not re.fullmatch(r"(?:1|3|bc1)[a-zA-HJ-NP-Z0-9]{25,62}", clean):
        return make_result(mod, cat, clean or addr, found=False, error="Invalid Bitcoin address")

    url = f"https://mempool.space/api/address/{clean}"
    data, err = safe_json(url)
    if err or not isinstance(data, dict) or not data.get("address"):
        return make_result(mod, cat, clean, found=False, url=url, error=err)

    chain_stats = data.get("chain_stats") or {}
    mempool_stats = data.get("mempool_stats") or {}
    funded = int(chain_stats.get("funded_txo_sum") or 0)
    spent = int(chain_stats.get("spent_txo_sum") or 0)
    return make_result(
        mod,
        cat,
        clean,
        found=True,
        url=f"https://mempool.space/address/{clean}",
        data={
            "address": data.get("address"),
            "balance_sat": funded - spent,
            "funded_txo_sum": funded,
            "spent_txo_sum": spent,
            "tx_count": chain_stats.get("tx_count", 0),
            "mempool_tx_count": mempool_stats.get("tx_count", 0),
        },
    )


def check_tronscan_address_api(addr: str) -> dict[str, Any]:
    """707. Inspect Tron (TRC-20/TRX) address via TronScan API."""
    mod, cat = "tronscan_address_api", "Crypto/Web3"
    clean = (addr or "").strip()
    if not re.fullmatch(r"T[1-9A-HJ-NP-Za-km-z]{33}", clean):
        return make_result(mod, cat, clean or addr, found=False, error="Invalid Tron address")

    url = f"https://apilist.tronscanapi.com/api/accountv2?address={clean}"
    data, err = safe_json(url)
    if err or not isinstance(data, dict) or not data.get("address"):
        return make_result(mod, cat, clean, found=False, url=url, error=err)

    return make_result(
        mod,
        cat,
        clean,
        found=True,
        url=f"https://tronscan.org/#/address/{clean}",
        data={
            "address": data.get("address"),
            "balance_sun": data.get("balance"),
            "total_transactions": data.get("totalTransactionCount"),
            "transactions_in": data.get("transactions_in"),
            "transactions_out": data.get("transactions_out"),
            "date_created": data.get("date_created"),
            "account_type": data.get("accountType"),
        },
    )


def check_xrpl_account_info(addr: str) -> dict[str, Any]:
    """708. Inspect XRP Ledger account via s1.ripple.com JSON-RPC account_info."""
    mod, cat = "xrpl_account_info", "Crypto/Web3"
    clean = (addr or "").strip()
    if not re.fullmatch(r"r[1-9A-HJ-NP-Za-km-z]{24,34}", clean):
        return make_result(mod, cat, clean or addr, found=False, error="Invalid XRPL address")

    rpc_url = "https://s1.ripple.com:51234/"
    payload = {"method": "account_info", "params": [{"account": clean, "ledger_index": "validated"}]}
    resp, err = safe_post(rpc_url, json=payload)
    if err or resp is None:
        return make_result(mod, cat, clean, found=False, url=rpc_url, error=err or "XRPL request failed")

    try:
        body = resp.json()
    except Exception as exc:
        return make_result(mod, cat, clean, found=False, url=rpc_url, error=f"JSON decode error: {exc}")

    result = body.get("result") or {}
    acct = result.get("account_data")
    if result.get("status") != "success" or not isinstance(acct, dict):
        return make_result(mod, cat, clean, found=False, url=rpc_url, error=result.get("error_message") or "Account not found")

    return make_result(
        mod,
        cat,
        clean,
        found=True,
        url=f"https://livenet.xrpl.org/accounts/{clean}",
        data={
            "account": acct.get("Account"),
            "balance_drops": acct.get("Balance"),
            "sequence": acct.get("Sequence"),
            "owner_count": acct.get("OwnerCount"),
            "ledger_index": result.get("ledger_index"),
        },
    )


def check_aptos_account_api(addr: str) -> dict[str, Any]:
    """709. Inspect Aptos mainnet account via Aptos Fullnode REST API."""
    mod, cat = "aptos_account_api", "Crypto/Web3"
    clean = (addr or "").strip()
    if not re.fullmatch(r"0x[a-fA-F0-9]{1,64}", clean):
        return make_result(mod, cat, clean or addr, found=False, error="Invalid Aptos address")

    url = f"https://fullnode.mainnet.aptoslabs.com/v1/accounts/{clean}"
    data, err = safe_json(url)
    if err or not isinstance(data, dict) or data.get("error_code") or not data.get("authentication_key"):
        return make_result(mod, cat, clean, found=False, url=url, error=err or (data.get("message") if isinstance(data, dict) else None))

    return make_result(
        mod,
        cat,
        clean,
        found=True,
        url=f"https://explorer.aptoslabs.com/account/{clean}?network=mainnet",
        data={
            "address": clean,
            "sequence_number": data.get("sequence_number"),
            "authentication_key": data.get("authentication_key"),
        },
    )


def check_chainabuse_scam_dork(addr_or_term: str) -> dict[str, Any]:
    """710. Dork Chainabuse community crypto scam & abuse reports."""
    q = (addr_or_term or "").strip()
    return _dork_result("chainabuse_scam_dork", "Crypto/Web3", q, f'site:chainabuse.com "{q}"')


# =============================================================================
# 711–714: Telecom / Identity & Messaging
# =============================================================================

def check_phone_e164_parser(phone: str) -> dict[str, Any]:
    """711. Offline E.164 phone parser for country, region, carrier, and line type."""
    mod, cat = "phone_e164_parser", "Telecom/Identity"
    raw = (phone or "").strip()
    if not raw:
        return make_result(mod, cat, phone, found=False, error="Empty phone number")

    if HAS_PHONENUMBERS:
        try:
            parsed = phonenumbers.parse(raw, None if raw.startswith("+") else "US")
            if not phonenumbers.is_possible_number(parsed):
                return make_result(mod, cat, raw, found=False, error="Impossible phone number")

            e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
            ntype = phonenumbers.number_type(parsed)
            type_names = {
                0: "FIXED_LINE", 1: "MOBILE", 2: "FIXED_LINE_OR_MOBILE",
                3: "TOLL_FREE", 4: "PREMIUM_RATE", 5: "SHARED_COST",
                6: "VOIP", 7: "PERSONAL_NUMBER", 8: "PAGER", 9: "UAN", 10: "VOICEMAIL",
            }
            return make_result(
                mod,
                cat,
                e164,
                found=True,
                data={
                    "e164": e164,
                    "country_code": parsed.country_code,
                    "national_number": str(parsed.national_number),
                    "region_code": phonenumbers.region_code_for_number(parsed),
                    "location": pn_geocoder.description_for_number(parsed, "en"),
                    "carrier": pn_carrier.name_for_number(parsed, "en"),
                    "timezones": list(pn_timezone.time_zones_for_number(parsed)),
                    "line_type": type_names.get(int(ntype), "UNKNOWN"),
                    "is_valid": phonenumbers.is_valid_number(parsed),
                },
            )
        except Exception as exc:
            return make_result(mod, cat, raw, found=False, error=str(exc))

    digits = re.sub(r"\D", "", raw)
    if not 7 <= len(digits) <= 15:
        return make_result(mod, cat, raw, found=False, error="Invalid E.164 digit length")

    matched_cc = next((cc for cc in sorted(_COUNTRY_CALLING_FALLBACK, key=len, reverse=True) if digits.startswith(cc)), None)
    if not matched_cc:
        return make_result(mod, cat, raw, found=False, error="Unrecognized country calling code")

    return make_result(
        mod,
        cat,
        f"+{digits}",
        found=True,
        data={
            "e164": f"+{digits}",
            "country_code": int(matched_cc),
            "region_code": _COUNTRY_CALLING_FALLBACK[matched_cc],
            "parser_mode": "fallback_regex",
        },
    )


def check_india_telecom_circle(phone: str) -> dict[str, Any]:
    """712. Offline Indian 4-digit mobile prefix -> operator & telecom circle mapper."""
    mod, cat = "india_telecom_circle", "Telecom/Identity"
    digits = re.sub(r"\D", "", (phone or "").strip())
    if digits.startswith("91") and len(digits) == 12:
        digits = digits[2:]
    elif digits.startswith("0") and len(digits) == 11:
        digits = digits[1:]

    if not re.fullmatch(r"[6-9]\d{9}", digits):
        return make_result(mod, cat, phone, found=False, error="Not a 10-digit Indian mobile number")

    prefix4 = digits[:4]
    exact = _INDIA_TELECOM_PREFIXES.get(prefix4)
    if exact:
        operator, circle = exact
        match_type = "exact_4_digit_series"
    else:
        operator = "Indian Mobile Carrier (MNP/unmapped series)"
        circle = f"Series {digits[0]}xxx"
        match_type = "series_validation_only"

    return make_result(
        mod,
        cat,
        f"+91{digits}",
        found=True,
        data={
            "national_number": digits,
            "prefix_4": prefix4,
            "original_operator": operator,
            "telecom_circle": circle,
            "match_type": match_type,
            "note": "Reflects original DoT allocation; Mobile Number Portability (MNP) may change active carrier.",
        },
    )


def check_telegram_tme_preview(username: str) -> dict[str, Any]:
    """713. Fetch public Telegram t.me/<username> OpenGraph preview metadata."""
    mod, cat = "telegram_tme_preview", "Messaging/Identity"
    user = (username or "").strip().lstrip("@")
    if not re.fullmatch(r"[A-Za-z0-9_]{5,32}", user):
        return make_result(mod, cat, user or username, found=False, error="Invalid Telegram username")

    url = f"https://t.me/{user}"
    resp, err = safe_get(url)
    if err or resp is None or resp.status_code != 200:
        return make_result(mod, cat, user, found=False, url=url, error=err or f"HTTP {getattr(resp, 'status_code', '?')}")

    body = resp.text or ""
    tags = _extract_meta_tags(body)
    has_page_title = 'class="tgme_page_title"' in body
    extra_match = re.search(r'<div class="tgme_page_extra">([^<]+)</div>', body)
    extra = html.unescape(extra_match.group(1).strip()) if extra_match else None
    og_title = tags.get("og:title") or ""
    if not has_page_title or og_title.startswith("Telegram: Contact @"):
        return make_result(mod, cat, user, found=False, url=url)

    return make_result(
        mod,
        cat,
        user,
        found=True,
        url=url,
        data={
            "title": og_title,
            "description": tags.get("og:description"),
            "image": tags.get("og:image"),
            "extra": extra,
        },
    )


def check_whatsapp_wame_check(phone_or_digits: str) -> dict[str, Any]:
    """714. Check WhatsApp wa.me/<digits> click-to-chat endpoint metadata."""
    mod, cat = "whatsapp_wame_check", "Messaging/Identity"
    digits = re.sub(r"\D", "", (phone_or_digits or "").strip())
    if not 7 <= len(digits) <= 15:
        return make_result(mod, cat, phone_or_digits, found=False, error="Requires 7-15 phone digits")

    url = f"https://wa.me/{digits}"
    resp, err = safe_get(url)
    if err or resp is None or resp.status_code >= 400:
        return make_result(mod, cat, digits, found=False, url=url, error=err or f"HTTP {getattr(resp, 'status_code', '?')}")

    tags = _extract_meta_tags(resp.text or "")
    og_title = tags.get("og:title") or ""
    if not og_title:
        return make_result(mod, cat, digits, found=False, url=url)

    return make_result(
        mod,
        cat,
        f"+{digits}",
        found=True,
        url=url,
        data={
            "click_to_chat_url": url,
            "og_title": og_title,
            "og_description": tags.get("og:description"),
            "og_image": tags.get("og:image"),
        },
    )


# =============================================================================
# 715–720: GEOINT / Aviation / Maritime / Vehicles
# =============================================================================

def check_opensky_icao24_state(icao24: str) -> dict[str, Any]:
    """715. Query OpenSky Network live ADS-B state vector for a 6-hex ICAO24."""
    mod, cat = "opensky_icao24_state", "GEOINT/Aviation"
    code = (icao24 or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{6}", code):
        return make_result(mod, cat, code or icao24, found=False, error="Invalid 6-hex ICAO24 address")

    url = f"https://opensky-network.org/api/states/all?icao24={code}"
    data, err = safe_json(url)
    if err or not isinstance(data, dict):
        return make_result(mod, cat, code, found=False, url=url, error=err)

    states = data.get("states") or []
    if not isinstance(states, list) or not states:
        return make_result(mod, cat, code, found=False, url=url)

    s = states[0]
    return make_result(
        mod,
        cat,
        code,
        found=True,
        url=url,
        data={
            "icao24": s[0] if len(s) > 0 else code,
            "callsign": (s[1] or "").strip() if len(s) > 1 else None,
            "origin_country": s[2] if len(s) > 2 else None,
            "last_contact": s[4] if len(s) > 4 else None,
            "longitude": s[5] if len(s) > 5 else None,
            "latitude": s[6] if len(s) > 6 else None,
            "baro_altitude_m": s[7] if len(s) > 7 else None,
            "on_ground": s[8] if len(s) > 8 else None,
            "velocity_ms": s[9] if len(s) > 9 else None,
            "true_track_deg": s[10] if len(s) > 10 else None,
            "squawk": s[14] if len(s) > 14 else None,
        },
    )


def check_adsbdb_aircraft_lookup(icao_or_callsign: str) -> dict[str, Any]:
    """716. Lookup aircraft registration/type or callsign route via ADSBdb API."""
    mod, cat = "adsbdb_aircraft_lookup", "GEOINT/Aviation"
    q = (icao_or_callsign or "").strip().upper()
    if not q:
        return make_result(mod, cat, icao_or_callsign, found=False, error="Empty ICAO24 or callsign")

    endpoint = "aircraft" if re.fullmatch(r"[0-9A-F]{6}", q) else "callsign"
    url = f"https://api.adsbdb.com/v0/{endpoint}/{quote(q)}"
    data, err = safe_json(url)
    if err or not isinstance(data, dict):
        return make_result(mod, cat, q, found=False, url=url, error=err)

    resp_obj = data.get("response")
    if not isinstance(resp_obj, dict) or not resp_obj:
        return make_result(mod, cat, q, found=False, url=url)

    return make_result(mod, cat, q, found=True, url=url, data=resp_obj)


def check_nhtsa_vin_decoder(vin: str) -> dict[str, Any]:
    """717. Decode 17-character Vehicle Identification Number via NHTSA vPIC API."""
    mod, cat = "nhtsa_vin_decoder", "GEOINT/Transport"
    code = (vin or "").strip().upper()
    if not re.fullmatch(r"[A-HJ-NPR-Z0-9]{17}", code):
        return make_result(mod, cat, code or vin, found=False, error="Invalid 17-char VIN")

    url = f"https://vpic.nhtsa.dot.gov/api/vehicles/DecodeVin/{code}?format=json"
    data, err = safe_json(url)
    if err or not isinstance(data, dict):
        return make_result(mod, cat, code, found=False, url=url, error=err)

    results = data.get("Results") or []
    decoded = {
        row["Variable"]: row["Value"]
        for row in results
        if isinstance(row, dict) and row.get("Variable") and row.get("Value") not in (None, "", "Not Applicable")
    }
    if not any(decoded.get(k) for k in ("Make", "Model", "Model Year", "Manufacturer Name")):
        return make_result(mod, cat, code, found=False, url=url, error=decoded.get("Error Text"))

    return make_result(
        mod,
        cat,
        code,
        found=True,
        url=url,
        data={
            "vin": code,
            "make": decoded.get("Make"),
            "model": decoded.get("Model"),
            "model_year": decoded.get("Model Year"),
            "manufacturer": decoded.get("Manufacturer Name"),
            "vehicle_type": decoded.get("Vehicle Type"),
            "body_class": decoded.get("Body Class"),
            "plant_country": decoded.get("Plant Country"),
            "fuel_type": decoded.get("Fuel Type - Primary"),
        },
    )


def check_maritime_mmsi_mid(mmsi: str) -> dict[str, Any]:
    """718. Offline Maritime Identification Digits (MID) flag-state decoder for 9-digit MMSI."""
    mod, cat = "maritime_mmsi_mid", "GEOINT/Maritime"
    digits = re.sub(r"\D", "", (mmsi or "").strip())
    if not re.fullmatch(r"\d{9}", digits):
        return make_result(mod, cat, mmsi, found=False, error="Invalid 9-digit MMSI")

    if digits.startswith("111"):
        station_type, mid = "SAR Aircraft", digits[3:6]
    elif digits.startswith("00"):
        station_type, mid = "Coast Station", digits[2:5]
    elif digits.startswith("0"):
        station_type, mid = "Group of Ships", digits[1:4]
    elif digits.startswith("99"):
        station_type, mid = "AIS Aid to Navigation", digits[2:5]
    elif digits.startswith("98"):
        station_type, mid = "Auxiliary Craft", digits[2:5]
    else:
        station_type, mid = "Ship Station", digits[:3]

    flag = _MMSI_MID_COUNTRIES.get(mid)
    if not flag:
        return make_result(mod, cat, digits, found=False, error=f"Unknown MID prefix: {mid}")

    country, iso2 = flag
    return make_result(
        mod,
        cat,
        digits,
        found=True,
        url=f"https://www.vesselfinder.com/vessels?name={digits}",
        data={"mmsi": digits, "mid": mid, "station_type": station_type, "flag_country": country, "iso2": iso2},
    )


def check_nominatim_osm_geocode(location: str) -> dict[str, Any]:
    """719. Geocode location via OpenStreetMap Nominatim API."""
    mod, cat = "nominatim_osm_geocode", "GEOINT/Location"
    loc = (location or "").strip()
    if not loc:
        return make_result(mod, cat, location, found=False, error="Empty location")

    url = f"https://nominatim.openstreetmap.org/search?q={quote(loc)}&format=json&limit=3"
    data, err = safe_json(url)
    if err or not isinstance(data, list) or not data:
        return make_result(mod, cat, loc, found=False, url=url, error=err)

    places = [
        {
            "display_name": p.get("display_name"),
            "lat": p.get("lat"),
            "lon": p.get("lon"),
            "type": p.get("type"),
            "class": p.get("class"),
            "boundingbox": p.get("boundingbox"),
        }
        for p in data[:3]
        if isinstance(p, dict)
    ]
    if not places:
        return make_result(mod, cat, loc, found=False, url=url)

    first = places[0]
    osm_url = f"https://www.openstreetmap.org/?mlat={first.get('lat')}&mlon={first.get('lon')}#map=12/{first.get('lat')}/{first.get('lon')}"
    return make_result(mod, cat, loc, found=True, url=osm_url, data={"count": len(places), "places": places})


def check_openmeteo_location_climate(location: str) -> dict[str, Any]:
    """720. Geocode location & elevation/timezone metadata via Open-Meteo Geocoding API."""
    mod, cat = "openmeteo_location_climate", "GEOINT/Location"
    loc = (location or "").strip()
    if not loc:
        return make_result(mod, cat, location, found=False, error="Empty location")

    url = f"https://geocoding-api.open-meteo.com/v1/search?name={quote(loc)}&count=3"
    data, err = safe_json(url)
    if err or not isinstance(data, dict):
        return make_result(mod, cat, loc, found=False, url=url, error=err)

    results = data.get("results") or []
    if not isinstance(results, list) or not results:
        return make_result(mod, cat, loc, found=False, url=url)

    places = [
        {
            "name": r.get("name"),
            "country": r.get("country"),
            "country_code": r.get("country_code"),
            "admin1": r.get("admin1"),
            "latitude": r.get("latitude"),
            "longitude": r.get("longitude"),
            "elevation_m": r.get("elevation"),
            "timezone": r.get("timezone"),
            "population": r.get("population"),
        }
        for r in results[:3]
        if isinstance(r, dict)
    ]
    return make_result(mod, cat, loc, found=True, url=url, data={"count": len(places), "results": places})


# =============================================================================
# Registry & Orchestrator
# =============================================================================

BATCH_681_720_MODULES: dict[str, Callable[[str], dict[str, Any]]] = {
    "check_gleif_lei_company": check_gleif_lei_company,
    "check_sec_edgar_dork": check_sec_edgar_dork,
    "check_opencorporates_dork": check_opencorporates_dork,
    "check_uk_companies_house_dork": check_uk_companies_house_dork,
    "check_crunchbase_company_dork": check_crunchbase_company_dork,
    "check_india_mca_din_dork": check_india_mca_din_dork,
    "check_india_gstin_decoder": check_india_gstin_decoder,
    "check_india_pan_decoder": check_india_pan_decoder,
    "check_india_ifsc_razorpay": check_india_ifsc_razorpay,
    "check_india_rto_decoder": check_india_rto_decoder,
    "check_india_pincode_api": check_india_pincode_api,
    "check_zippopotam_postal_api": check_zippopotam_postal_api,
    "check_opensanctions_entity_dork": check_opensanctions_entity_dork,
    "check_ofac_sdn_dork": check_ofac_sdn_dork,
    "check_icij_offshore_dork": check_icij_offshore_dork,
    "check_littlesis_entity_api": check_littlesis_entity_api,
    "check_wikidata_entity_api": check_wikidata_entity_api,
    "check_wikipedia_opensearch": check_wikipedia_opensearch,
    "check_wayback_cdx_snapshots": check_wayback_cdx_snapshots,
    "check_ens_domains_subgraph": check_ens_domains_subgraph,
    "check_unstoppable_domains_api": check_unstoppable_domains_api,
    "check_solana_sns_bonfida": check_solana_sns_bonfida,
    "check_ton_dns_resolver": check_ton_dns_resolver,
    "check_eth_blockscout_address": check_eth_blockscout_address,
    "check_base_blockscout_address": check_base_blockscout_address,
    "check_btc_mempool_address": check_btc_mempool_address,
    "check_tronscan_address_api": check_tronscan_address_api,
    "check_xrpl_account_info": check_xrpl_account_info,
    "check_aptos_account_api": check_aptos_account_api,
    "check_chainabuse_scam_dork": check_chainabuse_scam_dork,
    "check_phone_e164_parser": check_phone_e164_parser,
    "check_india_telecom_circle": check_india_telecom_circle,
    "check_telegram_tme_preview": check_telegram_tme_preview,
    "check_whatsapp_wame_check": check_whatsapp_wame_check,
    "check_opensky_icao24_state": check_opensky_icao24_state,
    "check_adsbdb_aircraft_lookup": check_adsbdb_aircraft_lookup,
    "check_nhtsa_vin_decoder": check_nhtsa_vin_decoder,
    "check_maritime_mmsi_mid": check_maritime_mmsi_mid,
    "check_nominatim_osm_geocode": check_nominatim_osm_geocode,
    "check_openmeteo_location_climate": check_openmeteo_location_climate,
}

BATCH_FUNCTIONS = BATCH_681_720_MODULES


def run_batch_681_720(target_type: str, target_value: str) -> list[dict[str, Any]]:
    """Run applicable Modules 681-720 for target_type and target_value."""
    t_type = (target_type or "").strip().lower()
    t_val = (target_value or "").strip()
    if not t_val:
        return []

    tasks: list[tuple[Callable[[str], dict[str, Any]], str]] = []
    if t_type in ("company", "lei"):
        tasks = [
            (check_gleif_lei_company, t_val),
            (check_sec_edgar_dork, t_val),
            (check_opencorporates_dork, t_val),
            (check_uk_companies_house_dork, t_val),
            (check_crunchbase_company_dork, t_val),
            (check_india_mca_din_dork, t_val),
            (check_opensanctions_entity_dork, t_val),
            (check_ofac_sdn_dork, t_val),
            (check_icij_offshore_dork, t_val),
            (check_littlesis_entity_api, t_val),
            (check_wikidata_entity_api, t_val),
            (check_wikipedia_opensearch, t_val),
        ]
    elif t_type == "person":
        tasks = [
            (check_opensanctions_entity_dork, t_val),
            (check_ofac_sdn_dork, t_val),
            (check_icij_offshore_dork, t_val),
            (check_littlesis_entity_api, t_val),
            (check_wikidata_entity_api, t_val),
            (check_wikipedia_opensearch, t_val),
            (check_india_mca_din_dork, t_val),
        ]
    elif t_type == "keyword":
        tasks = [
            (check_wikidata_entity_api, t_val),
            (check_wikipedia_opensearch, t_val),
            (check_opensanctions_entity_dork, t_val),
            (check_icij_offshore_dork, t_val),
            (check_chainabuse_scam_dork, t_val),
        ]
    elif t_type == "gstin":
        tasks = [(check_india_gstin_decoder, t_val)]
        if len(t_val.strip()) == 15:
            tasks.append((check_india_pan_decoder, t_val.strip()[2:12]))
    elif t_type == "pan":
        tasks = [(check_india_pan_decoder, t_val)]
    elif t_type == "ifsc":
        tasks = [(check_india_ifsc_razorpay, t_val)]
    elif t_type == "rto":
        tasks = [(check_india_rto_decoder, t_val)]
    elif t_type == "postal":
        tasks = [(check_india_pincode_api, t_val), (check_zippopotam_postal_api, t_val)]
    elif t_type == "domain":
        dom = _clean_domain(t_val)
        tasks = [
            (check_wayback_cdx_snapshots, dom),
            (check_ens_domains_subgraph, dom),
            (check_unstoppable_domains_api, dom),
            (check_solana_sns_bonfida, dom),
            (check_ton_dns_resolver, dom),
        ]
    elif t_type == "url":
        tasks = [(check_wayback_cdx_snapshots, t_val)]
    elif t_type == "crypto":
        tasks = [
            (check_ens_domains_subgraph, t_val),
            (check_unstoppable_domains_api, t_val),
            (check_solana_sns_bonfida, t_val),
            (check_ton_dns_resolver, t_val),
            (check_eth_blockscout_address, t_val),
            (check_base_blockscout_address, t_val),
            (check_btc_mempool_address, t_val),
            (check_tronscan_address_api, t_val),
            (check_xrpl_account_info, t_val),
            (check_aptos_account_api, t_val),
            (check_chainabuse_scam_dork, t_val),
        ]
    elif t_type == "phone":
        tasks = [
            (check_phone_e164_parser, t_val),
            (check_india_telecom_circle, t_val),
            (check_whatsapp_wame_check, t_val),
        ]
    elif t_type == "username":
        u = t_val.lstrip("@")
        tasks = [
            (check_telegram_tme_preview, u),
            (check_ens_domains_subgraph, u),
            (check_solana_sns_bonfida, u),
        ]
    elif t_type in ("icao24", "callsign", "aircraft"):
        tasks = [(check_opensky_icao24_state, t_val), (check_adsbdb_aircraft_lookup, t_val)]
    elif t_type == "vin":
        tasks = [(check_nhtsa_vin_decoder, t_val)]
    elif t_type == "mmsi":
        tasks = [(check_maritime_mmsi_mid, t_val)]
    elif t_type == "location":
        tasks = [(check_nominatim_osm_geocode, t_val), (check_openmeteo_location_climate, t_val)]

    if not tasks:
        return []

    results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=6) as executor:
        fut_map = {executor.submit(fn, arg): fn.__name__ for fn, arg in tasks}
        for fut in as_completed(fut_map):
            fn_name = fut_map[fut]
            try:
                res = fut.result()
                if isinstance(res, dict):
                    results.append(res)
            except Exception as exc:
                results.append(make_result(fn_name, "Error", t_val, error=str(exc)))
    return results
