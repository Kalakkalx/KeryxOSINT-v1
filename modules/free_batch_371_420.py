"""Modules 371-420: Indian Corporate/KYB OSINT (371-395) & Attack Surface/Network/Cloud Recon (396-420).

All 50 modules are 100% free, zero-API-key checks returning the MODULE_CONTRACT.md schema:
  {"module": str, "category": str, "found": bool, "identifier": str,
   "url": str | None, "data": dict, "error": str | None}
"""

from __future__ import annotations

import codecs
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import html
import ipaddress
import random
import re
import socket
import ssl
import struct
import threading
import time
from typing import Any, Callable
from urllib.parse import quote, urlparse

try:
    import dns.resolver
    import dns.exception
    HAS_DNSPYTHON = True
except ImportError:  # pragma: no cover
    HAS_DNSPYTHON = False

try:
    from modules.free_batch_01 import (
        make_result,
        resolve_dns_records,
        safe_get,
        safe_json,
        safe_post,
    )
    from modules.free_batch_321_370 import _dork_ddg_bing
except ImportError:  # pragma: no cover
    from free_batch_01 import (  # type: ignore
        make_result,
        resolve_dns_records,
        safe_get,
        safe_json,
        safe_post,
    )
    from free_batch_321_370 import _dork_ddg_bing  # type: ignore


_DESKTOP_UAS: tuple[str, ...] = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0",
)

_CACHE_LOCK = threading.Lock()
_CLOUD_RANGES_CACHE: dict[str, tuple[float, Any]] = {}


def _headers(extra: dict[str, str] | None = None) -> dict[str, str]:
    hdrs = {
        "User-Agent": random.choice(_DESKTOP_UAS),
        "Accept-Language": "en-US,en;q=0.9",
    }
    if extra:
        hdrs.update(extra)
    return hdrs


def _clean_domain(domain_or_url: str) -> str:
    raw = (domain_or_url or "").strip().lower()
    if "://" in raw:
        raw = urlparse(raw).netloc or raw
    return raw.split("/", 1)[0].split(":", 1)[0].strip()


def _resolve_dns_with_doh(name: str, rtype: str) -> tuple[list[str], str | None]:
    """Resolve DNS via dnspython first, falling back to Cloudflare DoH JSON if UDP/53 times out."""
    recs, err = resolve_dns_records(name, rtype)
    if recs:
        return recs, None
    if not err:
        return [], None
    doh_resp, doh_err, _ = safe_get(
        "https://cloudflare-dns.com/dns-query",
        params={"name": name, "type": rtype},
        headers=_headers({"Accept": "application/dns-json"}),
        timeout=6,
    )
    if doh_err or doh_resp is None or doh_resp.status_code != 200:
        return [], err
    payload, j_err = safe_json(doh_resp)
    if j_err or not isinstance(payload, dict):
        return [], err
    answers = payload.get("Answer") or []
    out: list[str] = []
    for a in answers:
        if isinstance(a, dict) and a.get("data"):
            val = str(a["data"]).strip()
            if val not in out:
                out.append(val)
    return out, None


def _dork_module(mod: str, cat: str, ident: str, query: str) -> dict[str, Any]:
    if not ident:
        return make_result(mod, cat, ident, error="Empty query")
    hits, errs = _dork_ddg_bing(query, limit=10)
    if not hits:
        if errs and len(errs) == 2:
            return make_result(mod, cat, ident, error="; ".join(errs))
        return make_result(mod, cat, ident, found=False)
    return make_result(mod, cat, ident, found=True, url=hits[0]["url"], data={"query": query, "count": len(hits), "results": hits})


# =============================================================================
# PILLAR 3: INDIAN CORPORATE, REGULATORY & REGIONAL KYB OSINT (371-395)
# =============================================================================

_GST_STATES: dict[str, str] = {
    "01": "Jammu & Kashmir", "02": "Himachal Pradesh", "03": "Punjab", "04": "Chandigarh",
    "05": "Uttarakhand", "06": "Haryana", "07": "Delhi", "08": "Rajasthan",
    "09": "Uttar Pradesh", "10": "Bihar", "11": "Sikkim", "12": "Arunachal Pradesh",
    "13": "Nagaland", "14": "Manipur", "15": "Mizoram", "16": "Tripura",
    "17": "Meghalaya", "18": "Assam", "19": "West Bengal", "20": "Jharkhand",
    "21": "Odisha", "22": "Chhattisgarh", "23": "Madhya Pradesh", "24": "Gujarat",
    "25": "Daman & Diu", "26": "Dadra & Nagar Haveli and Daman & Diu", "27": "Maharashtra",
    "28": "Andhra Pradesh (Pre-Split)", "29": "Karnataka", "30": "Goa", "31": "Lakshadweep",
    "32": "Kerala", "33": "Tamil Nadu", "34": "Puducherry", "35": "Andaman & Nicobar Islands",
    "36": "Telangana", "37": "Andhra Pradesh", "38": "Ladakh",
    "97": "Other Territory", "99": "Centre Jurisdiction",
}

_PAN_TYPES: dict[str, str] = {
    "P": "Individual / Sole Proprietorship",
    "C": "Company",
    "H": "Hindu Undivided Family (HUF)",
    "F": "Partnership Firm / LLP",
    "A": "Association of Persons (AOP)",
    "T": "Trust (AOP)",
    "B": "Body of Individuals (BOI)",
    "L": "Local Authority",
    "J": "Artificial Juridical Person",
    "G": "Government Agency",
}

_GSTIN_CHARSET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"

_RTO_STATES: dict[str, str] = {
    "AN": "Andaman & Nicobar", "AP": "Andhra Pradesh", "AR": "Arunachal Pradesh", "AS": "Assam",
    "BR": "Bihar", "CG": "Chhattisgarh", "CH": "Chandigarh", "DD": "Dadra & Nagar Haveli and Daman & Diu",
    "DL": "Delhi", "DN": "Dadra & Nagar Haveli", "GA": "Goa", "GJ": "Gujarat",
    "HP": "Himachal Pradesh", "HR": "Haryana", "JH": "Jharkhand", "JK": "Jammu & Kashmir",
    "KA": "Karnataka", "KL": "Kerala", "LA": "Ladakh", "LD": "Lakshadweep",
    "MH": "Maharashtra", "ML": "Meghalaya", "MN": "Manipur", "MP": "Madhya Pradesh",
    "MZ": "Mizoram", "NL": "Nagaland", "OD": "Odisha", "OR": "Odisha",
    "PB": "Punjab", "PY": "Puducherry", "RJ": "Rajasthan", "SK": "Sikkim",
    "TN": "Tamil Nadu", "TR": "Tripura", "TS": "Telangana", "TG": "Telangana",
    "UK": "Uttarakhand", "UP": "Uttar Pradesh", "WB": "West Bengal",
}

_RTO_DISTRICTS: dict[str, str] = {
    "TN01": "Chennai Central (Ayanavaram)", "TN02": "Chennai North West (Anna Nagar)", "TN03": "Chennai North East (Tondiarpet)",
    "TN04": "Chennai East (Royapuram)", "TN05": "Chennai North (Kolathur)", "TN06": "Chennai South East (Mandaveli)",
    "TN07": "Chennai South (Thiruvanmiyur)", "TN09": "Chennai West (KK Nagar)", "TN10": "Chennai South West (Virugambakkam)",
    "TN11": "Tambaram", "TN12": "Poonamallee", "TN14": "Sholinganallur", "TN18": "Red Hills",
    "TN19": "Chengalpattu", "TN20": "Tiruvallur", "TN21": "Kanchipuram", "TN22": "Meenambakkam",
    "TN23": "Vellore", "TN24": "Krishnagiri", "TN28": "Namakkal North", "TN29": "Dharmapuri",
    "TN30": "Salem West", "TN31": "Cuddalore", "TN33": "Erode East", "TN34": "Tiruchengode",
    "TN36": "Gobichettipalayam", "TN37": "Coimbatore South", "TN38": "Coimbatore North",
    "TN39": "Tiruppur North", "TN42": "Tiruppur South", "TN45": "Tiruchirappalli West",
    "TN47": "Karur", "TN48": "Srirangam", "TN49": "Thanjavur", "TN54": "Salem East",
    "TN56": "Perundurai", "TN57": "Dindigul", "TN58": "Madurai South", "TN59": "Madurai North",
    "TN60": "Theni", "TN63": "Sivaganga", "TN64": "Madurai Central", "TN65": "Ramanathapuram",
    "TN66": "Coimbatore Central", "TN67": "Virudhunagar", "TN68": "Kumbakonam", "TN69": "Thoothukudi",
    "TN70": "Hosur", "TN72": "Tirunelveli", "TN74": "Nagercoil", "TN75": "Marthandam",
    "TN86": "Erode West", "TN99": "Coimbatore West",
    "KA01": "Bengaluru Central (Koramangala)", "KA02": "Bengaluru West (Rajajinagar)", "KA03": "Bengaluru East (Indiranagar)",
    "KA04": "Bengaluru North (Yeshwanthpur)", "KA05": "Bengaluru South (Jayanagar)", "KA09": "Mysuru West",
    "KA19": "Mangaluru", "KA51": "Bengaluru Electronic City", "KA53": "Bengaluru K.R. Puram",
    "MH01": "Mumbai South (Tardeo)", "MH02": "Mumbai West (Andheri)", "MH03": "Mumbai East (Wadala)",
    "MH04": "Thane", "MH12": "Pune", "MH14": "Pimpri-Chinchwad", "MH43": "Navi Mumbai (Vashi)", "MH47": "Mumbai North (Borivali)",
    "DL01": "Delhi North (Mall Road)", "DL02": "New Delhi (Tilak Marg)", "DL03": "Delhi South (Sheikh Sarai)",
    "DL04": "Delhi West (Janakpuri)", "DL05": "Delhi North East (Loni Road)", "DL08": "Delhi North West (Wazirpur)",
    "DL09": "Delhi South West (Dwarka)", "DL10": "Delhi West (Raja Garden)",
    "KL01": "Thiruvananthapuram", "KL07": "Ernakulam (Kochi)", "KL11": "Kozhikode",
    "TS07": "Rangareddy (Kondapur)", "TS09": "Hyderabad Central (Khairtabad)", "TS10": "Secunderabad",
    "AP16": "Vijayawada", "AP31": "Visakhapatnam", "GJ01": "Ahmedabad", "GJ05": "Surat",
    "RJ14": "Jaipur South", "UP16": "Noida (Gautam Buddha Nagar)", "UP32": "Lucknow", "HR26": "Gurugram", "WB01": "Kolkata",
}

_INDIAN_MOBILE_SERIES: dict[str, tuple[str, str]] = {
    "9840": ("Chennai", "Airtel"), "9841": ("Chennai", "Aircel/Legacy"), "9884": ("Chennai", "Vodafone Idea"),
    "9444": ("Chennai", "BSNL"), "9443": ("Tamil Nadu", "BSNL"), "9842": ("Tamil Nadu", "Aircel/Legacy"),
    "9843": ("Tamil Nadu", "Vodafone Idea"), "9894": ("Tamil Nadu", "Airtel"), "9940": ("Chennai/TN", "Airtel"),
    "9994": ("Tamil Nadu", "Airtel"), "9845": ("Karnataka", "Airtel"), "9880": ("Karnataka", "Airtel"),
    "9886": ("Karnataka", "Vodafone Idea"), "9448": ("Karnataka", "BSNL"), "9848": ("Andhra Pradesh/TS", "Airtel"),
    "9849": ("Andhra Pradesh/TS", "Airtel"), "9820": ("Mumbai", "Vodafone Idea"), "9821": ("Mumbai", "Vodafone Idea"),
    "9819": ("Mumbai", "Vodafone Idea"), "9867": ("Mumbai", "Airtel"), "9822": ("Maharashtra & Goa", "Vodafone Idea"),
    "9823": ("Maharashtra & Goa", "Vodafone Idea"), "9810": ("Delhi NCR", "Airtel"), "9811": ("Delhi NCR", "Vodafone Idea"),
    "9818": ("Delhi NCR", "Airtel"), "9871": ("Delhi NCR", "Airtel"), "9830": ("Kolkata", "Vodafone Idea"),
    "9831": ("Kolkata", "Airtel"), "9825": ("Gujarat", "Vodafone Idea"), "9898": ("Gujarat", "Airtel"),
    "9829": ("Rajasthan", "Airtel"), "9414": ("Rajasthan", "BSNL"), "9814": ("Punjab", "Vodafone Idea"),
    "9417": ("Punjab", "BSNL"), "9846": ("Kerala", "Vodafone Idea"), "9847": ("Kerala", "Vodafone Idea"),
    "9447": ("Kerala", "BSNL"), "9839": ("UP East", "Vodafone Idea"), "9837": ("UP West", "Vodafone Idea"),
}


def _verify_gstin_checksum(g: str) -> bool:
    if len(g) != 15:
        return False
    total = 0
    for idx, ch in enumerate(g[:14]):
        if ch not in _GSTIN_CHARSET:
            return False
        val = _GSTIN_CHARSET.index(ch)
        factor = 2 if idx % 2 == 1 else 1
        prod = val * factor
        total += (prod // 36) + (prod % 36)
    check_idx = (36 - (total % 36)) % 36
    return g[14] == _GSTIN_CHARSET[check_idx]


def decode_indian_gstin(gstin: str) -> dict[str, Any]:
    """371. Validate 15-char GSTIN regex & checksum; decode State, embedded PAN, entity structure, and entity no."""
    mod, cat = "decode_indian_gstin", "Indian KYB"
    g = re.sub(r"\s+", "", (gstin or "")).upper()
    if not re.fullmatch(r"[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]", g):
        return make_result(mod, cat, g or gstin, found=False, error="Invalid 15-char GSTIN format")

    checksum_ok = _verify_gstin_checksum(g)
    if not checksum_ok:
        return make_result(mod, cat, g, found=False, data={"checksum_valid": False}, error="GSTIN check digit mismatch")

    state_code = g[:2]
    state_name = _GST_STATES.get(state_code, "Unknown State Code")
    pan = g[2:12]
    entity_char = pan[3]
    entity_type = _PAN_TYPES.get(entity_char, "Unknown Entity Type")
    reg_num = g[12]

    return make_result(
        mod,
        cat,
        g,
        found=True,
        url=f"https://services.gst.gov.in/services/searchtp",
        data={
            "gstin": g,
            "checksum_valid": True,
            "state_code": state_code,
            "state_name": state_name,
            "embedded_pan": pan,
            "entity_type_code": entity_char,
            "entity_structure": entity_type,
            "state_registration_number": reg_num,
        },
    )


def decode_indian_pan_structure(pan: str) -> dict[str, Any]:
    """372. Validate 10-char PAN format and decode holder entity structure."""
    mod, cat = "decode_indian_pan_structure", "Indian KYB"
    p = re.sub(r"\s+", "", (pan or "")).upper()
    if not re.fullmatch(r"[A-Z]{5}[0-9]{4}[A-Z]", p):
        return make_result(mod, cat, p or pan, found=False, error="Invalid 10-char PAN format")
    holder_code = p[3]
    holder_type = _PAN_TYPES.get(holder_code, "Unknown")
    return make_result(
        mod,
        cat,
        p,
        found=True,
        data={
            "pan": p,
            "holder_type_code": holder_code,
            "holder_entity_type": holder_type,
            "surname_or_name_initial": p[4],
        },
    )


def check_ifsc_razorpay_api(ifsc: str) -> dict[str, Any]:
    """373. Query Razorpay's free zero-auth IFSC directory API."""
    mod, cat = "ifsc_razorpay_api", "Indian KYB"
    code = re.sub(r"\s+", "", (ifsc or "")).upper()
    if not re.fullmatch(r"[A-Z]{4}0[A-Z0-9]{6}", code):
        return make_result(mod, cat, code or ifsc, found=False, error="Invalid 11-char IFSC code")
    ep = f"https://ifsc.razorpay.com/{quote(code, safe='')}"
    resp, err, meta = safe_get(ep, headers=_headers({"Accept": "application/json"}), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, code, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(mod, cat, code, found=False)
    if resp.status_code != 200:
        return make_result(mod, cat, code, data=meta, error=f"HTTP {resp.status_code}")
    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not payload.get("IFSC"):
        return make_result(mod, cat, code, found=False)
    return make_result(
        mod,
        cat,
        code,
        found=True,
        url=ep,
        data={
            "ifsc": payload.get("IFSC"),
            "bank": payload.get("BANK"),
            "branch": payload.get("BRANCH"),
            "address": payload.get("ADDRESS"),
            "city": payload.get("CITY"),
            "district": payload.get("DISTRICT"),
            "state": payload.get("STATE"),
            "micr": payload.get("MICR"),
            "upi": payload.get("UPI"),
            "neft": payload.get("NEFT"),
            "rtgs": payload.get("RTGS"),
            "imps": payload.get("IMPS"),
        },
    )


def check_india_pincode_api(pincode: str) -> dict[str, Any]:
    """374. Query India Post Postal PIN Code API for post offices, taluk, district, and state."""
    mod, cat = "india_pincode_api", "Indian KYB"
    pin = re.sub(r"\s+", "", str(pincode or ""))
    if not re.fullmatch(r"[1-9]\d{5}", pin):
        return make_result(mod, cat, pin or str(pincode), found=False, error="Invalid 6-digit Indian PIN code")
    ep = f"https://api.postalpincode.in/pincode/{pin}"
    resp, err, meta = safe_get(ep, headers=_headers({"Accept": "application/json"}), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, pin, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(mod, cat, pin, data=meta, error=f"HTTP {resp.status_code}")
    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, list) or not payload:
        return make_result(mod, cat, pin, found=False)
    first = payload[0] if isinstance(payload[0], dict) else {}
    offices = first.get("PostOffice") or []
    if first.get("Status") != "Success" or not offices:
        return make_result(mod, cat, pin, found=False)
    sample = offices[0]
    return make_result(
        mod,
        cat,
        pin,
        found=True,
        url=ep,
        data={
            "pincode": pin,
            "state": sample.get("State"),
            "district": sample.get("District"),
            "division": sample.get("Division"),
            "taluk_or_block": sample.get("Block"),
            "post_office_count": len(offices),
            "post_offices": [o.get("Name") for o in offices[:10] if isinstance(o, dict)],
        },
    )


def check_mca_company_dork(company_name: str) -> dict[str, Any]:
    """375. Dork Zaubacorp/Tofler/TheCompanyCheck for Indian MCA CIN and company status."""
    return _dork_module("mca_company_dork", "Indian KYB", company_name, f'(site:zaubacorp.com OR site:tofler.in OR site:thecompanycheck.com) "{company_name}"')


def check_mca_director_din_dork(person_name: str) -> dict[str, Any]:
    """376. Dork Zaubacorp/Tofler for Indian MCA Director DIN and directorships."""
    return _dork_module("mca_director_din_dork", "Indian KYB", person_name, f'(site:zaubacorp.com/director OR site:tofler.in) "{person_name}"')


def check_indian_trademark_dork(brand_name: str) -> dict[str, Any]:
    """377. Dork QuickCompany Trademarks and IPIndia for trademark filings."""
    return _dork_module("indian_trademark_dork", "Indian KYB", brand_name, f'(site:quickcompany.in/trademarks OR site:ipindia.gov.in) "{brand_name}"')


def check_sebi_orders_mentions(entity: str) -> dict[str, Any]:
    """378. Dork sebi.gov.in for regulatory orders or filings."""
    return _dork_module("sebi_orders_mentions", "Indian Regulatory", entity, f'site:sebi.gov.in "{entity}"')


def check_rbi_defaulter_notices(entity: str) -> dict[str, Any]:
    """379. Dork rbi.org.in for RBI notices or mentions."""
    return _dork_module("rbi_defaulter_notices", "Indian Regulatory", entity, f'site:rbi.org.in "{entity}"')


def check_ibbi_insolvency_dork(company: str) -> dict[str, Any]:
    """380. Dork ibbi.gov.in for Insolvency & Bankruptcy Board proceedings."""
    return _dork_module("ibbi_insolvency_dork", "Indian Regulatory", company, f'site:ibbi.gov.in "{company}"')


def check_ecourts_litigation_dork(entity: str) -> dict[str, Any]:
    """381. Dork indiankanoon.org for Indian court judgments mentioning entity."""
    return _dork_module("ecourts_litigation_dork", "Indian Legal", entity, f'site:indiankanoon.org "{entity}"')


def check_gem_govt_tenders_dork(company: str) -> dict[str, Any]:
    """382. Dork gem.gov.in for Government e-Marketplace supplier/tender records."""
    return _dork_module("gem_govt_tenders_dork", "Indian KYB", company, f'site:gem.gov.in "{company}"')


def check_startup_india_dork(startup: str) -> dict[str, Any]:
    """383. Dork startupindia.gov.in for Startup India recognition/profiles."""
    return _dork_module("startup_india_dork", "Indian KYB", startup, f'site:startupindia.gov.in "{startup}"')


def decode_indian_vehicle_rto(reg_no: str) -> dict[str, Any]:
    """384. Decode Indian vehicle registration prefix (e.g. TN33 -> Erode East, Tamil Nadu)."""
    mod, cat = "decode_indian_vehicle_rto", "Indian Regional"
    cleaned = re.sub(r"[\s-]+", "", (reg_no or "")).upper()
    m = re.match(r"^([A-Z]{2})(\d{1,2})", cleaned)
    if not m:
        return make_result(mod, cat, cleaned or reg_no, found=False, error="Invalid Indian RTO/plate prefix")
    st_code = m.group(1)
    rto_num = m.group(2).zfill(2)
    rto_code = f"{st_code}{rto_num}"
    state = _RTO_STATES.get(st_code)
    if not state:
        return make_result(mod, cat, cleaned, found=False, error=f"Unknown RTO state code: {st_code}")
    district = _RTO_DISTRICTS.get(rto_code)
    return make_result(
        mod,
        cat,
        cleaned,
        found=True,
        data={
            "registration_input": cleaned,
            "rto_code": rto_code,
            "state_code": st_code,
            "state": state,
            "rto_district": district or f"{state} (RTO Code {rto_num})",
        },
    )


def decode_indian_mobile_series(phone: str) -> dict[str, Any]:
    """385. Map 10-digit Indian mobile prefix to original telecom circle & operator."""
    mod, cat = "decode_indian_mobile_series", "Indian Telecom"
    digits = re.sub(r"[^\d]", "", str(phone or ""))
    if digits.startswith("91") and len(digits) == 12:
        digits = digits[2:]
    elif digits.startswith("0") and len(digits) == 11:
        digits = digits[1:]
    if not re.fullmatch(r"[6-9]\d{9}", digits):
        return make_result(mod, cat, str(phone), found=False, error="Not a 10-digit Indian mobile number")

    series4 = digits[:4]
    hit = _INDIAN_MOBILE_SERIES.get(series4)
    if hit:
        circle, operator = hit
        mapped = True
    else:
        circle, operator = ("India (General / MNP Portable Series)", "Reliance Jio / Airtel / Vi / BSNL")
        mapped = False
    return make_result(
        mod,
        cat,
        f"+91{digits}",
        found=True,
        data={
            "e164": f"+91{digits}",
            "prefix_4": series4,
            "original_circle": circle,
            "original_operator": operator,
            "exact_legacy_series_match": mapped,
            "mnp_note": "Operator reflects original DoT allocation (subject to Mobile Number Portability).",
        },
    )


def check_indiamart_tradeindia_profile(company: str) -> dict[str, Any]:
    """386. Dork IndiaMART and TradeIndia supplier directories."""
    return _dork_module("indiamart_tradeindia_profile", "Indian KYB", company, f'(site:indiamart.com OR site:tradeindia.com) "{company}"')


def check_justdial_sulekha_listings(business: str) -> dict[str, Any]:
    """387. Dork Justdial and Sulekha local business listings."""
    return _dork_module("justdial_sulekha_listings", "Indian KYB", business, f'(site:justdial.com OR site:sulekha.com) "{business}"')


def check_glassdoor_ambitionbox_company(company: str) -> dict[str, Any]:
    """388. Dork AmbitionBox company reviews and salary insights."""
    return _dork_module("glassdoor_ambitionbox_company", "Indian KYB", company, f'site:ambitionbox.com "{company}"')


def check_inc42_yourstory_coverage(startup: str) -> dict[str, Any]:
    """389. Dork Inc42, YourStory, and Entrackr Indian startup press coverage."""
    return _dork_module("inc42_yourstory_coverage", "Indian Press", startup, f'(site:inc42.com OR site:yourstory.com OR site:entrackr.com) "{startup}"')


def check_aicte_ugc_college_verify(institute: str) -> dict[str, Any]:
    """390. Dork AICTE and UGC portals to verify Indian educational institutes."""
    return _dork_module("aicte_ugc_college_verify", "Indian Education", institute, f'(site:aicte-india.org OR site:ugc.gov.in) "{institute}"')


def check_indian_ngo_darpan_dork(ngo_name: str) -> dict[str, Any]:
    """391. Dork NITI Aayog NGO Darpan registry."""
    return _dork_module("indian_ngo_darpan_dork", "Indian KYB", ngo_name, f'site:ngodarpan.gov.in "{ngo_name}"')


def check_rera_project_dork(builder_name: str) -> dict[str, Any]:
    """392. Dork state RERA real-estate project registrations."""
    return _dork_module("rera_project_dork", "Indian KYB", builder_name, f'rera "{builder_name}"')


def check_fssai_license_dork(brand_or_num: str) -> dict[str, Any]:
    """393. Dork FSSAI food license references."""
    return _dork_module("fssai_license_dork", "Indian KYB", brand_or_num, f'fssai "{brand_or_num}"')


def check_in_domain_nixi_whois(domain: str) -> dict[str, Any]:
    """394. Query RDAP for .in / .co.in / .org.in NIXI domains."""
    mod, cat = "in_domain_nixi_whois", "Indian Domain"
    dom = _clean_domain(domain)
    if not dom or not dom.endswith(".in"):
        return make_result(mod, cat, dom, found=False)
    ep = f"https://rdap.registry.in/domain/{quote(dom, safe='')}"
    resp, err, meta = safe_get(ep, headers=_headers({"Accept": "application/rdap+json, application/json"}), timeout=8)
    if err or resp is None or resp.status_code != 200:
        ep = f"https://rdap.org/domain/{quote(dom, safe='')}"
        resp, err, meta = safe_get(ep, headers=_headers({"Accept": "application/rdap+json, application/json"}), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, dom, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(mod, cat, dom, found=False)
    if resp.status_code != 200:
        return make_result(mod, cat, dom, data=meta, error=f"HTTP {resp.status_code}")
    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(mod, cat, dom, error=j_err or "Invalid JSON")
    events = {e.get("eventAction"): e.get("eventDate") for e in payload.get("events") or [] if isinstance(e, dict)}
    ns = [n.get("ldhName") for n in payload.get("nameservers") or [] if isinstance(n, dict) and n.get("ldhName")]
    return make_result(
        mod,
        cat,
        dom,
        found=True,
        url=ep,
        data={
            "domain": payload.get("ldhName") or dom,
            "handle": payload.get("handle"),
            "status": payload.get("status") or [],
            "events": events,
            "nameservers": ns[:10],
        },
    )


def generate_indian_kyb_due_diligence_table(target: str, findings: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """395. Compile Indian GSTIN, PAN, MCA/CIN, litigation, and domain findings into a KYB summary card."""
    mod, cat = "indian_kyb_due_diligence_table", "Indian KYB Summary"
    rows: list[dict[str, Any]] = []
    for f in findings or []:
        if not isinstance(f, dict) or not f.get("found"):
            continue
        m_name = str(f.get("module") or "")
        if any(k in m_name for k in ("gstin", "pan", "ifsc", "mca", "sebi", "rbi", "ibbi", "ecourts", "gem", "startup_india", "indiamart", "justdial", "rera", "fssai", "nixi", "pincode", "rto", "security_headers", "spoofability")):
            rows.append({
                "check": m_name,
                "category": f.get("category"),
                "url": f.get("url"),
                "highlights": {k: v for k, v in (f.get("data") or {}).items() if k in ("gstin", "embedded_pan", "state_name", "entity_structure", "bank", "branch", "grade", "spoof_risk", "count", "hit_count")},
            })
    if not rows:
        return make_result(mod, cat, target, found=False)
    return make_result(mod, cat, target, found=True, data={"target": target, "signals_compiled": len(rows), "kyb_rows": rows[:25]})


# =============================================================================
# PILLAR 4: ATTACK SURFACE, NETWORK, CLOUD & DEVSECOPS RECON (396-420)
# =============================================================================

def check_crtsh_subdomains_fast(domain: str) -> dict[str, Any]:
    """396. Fetch clean deduplicated subdomains from crt.sh certificate transparency."""
    mod, cat = "crtsh_subdomains_fast", "Attack Surface"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(mod, cat, dom, error="Empty domain")
    ep = f"https://crt.sh/?q=%.{quote(dom, safe='')}&output=json"
    resp, err, meta = safe_get(ep, headers=_headers({"Accept": "application/json"}), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, dom, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(mod, cat, dom, data=meta, error=f"HTTP {resp.status_code}")
    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, list) or not payload:
        return make_result(mod, cat, dom, found=False)
    subs: list[str] = []
    seen: set[str] = set()
    for row in payload[:500]:
        if not isinstance(row, dict):
            continue
        for nv in str(row.get("name_value") or "").splitlines():
            h = nv.strip().lower().lstrip("*.")
            if h.endswith(dom) and h not in seen:
                seen.add(h)
                subs.append(h)
                if len(subs) >= 100:
                    break
        if len(subs) >= 100:
            break
    if not subs:
        return make_result(mod, cat, dom, found=False)
    return make_result(mod, cat, dom, found=True, url=f"https://crt.sh/?q=%.{quote(dom, safe='')}", data={"subdomain_count": len(subs), "subdomains": sorted(subs)})


def check_http_security_headers_grade(domain: str) -> dict[str, Any]:
    """397. Grade HTTP security headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy) A-F."""
    mod, cat = "http_security_headers_grade", "Attack Surface"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(mod, cat, dom, error="Empty domain")
    url = f"https://{dom}"
    resp, err, meta = safe_get(url, headers=_headers(), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, dom, data=meta, error=err)

    wanted = (
        "Content-Security-Policy",
        "Strict-Transport-Security",
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Referrer-Policy",
    )
    present = [h for h in wanted if resp.headers.get(h)]
    missing = [h for h in wanted if not resp.headers.get(h)]
    score = len(present)
    grade = {5: "A", 4: "B", 3: "C", 2: "D", 1: "E", 0: "F"}.get(score, "F")
    return make_result(mod, cat, dom, found=True, url=resp.url or url, data={"grade": grade, "score": f"{score}/5", "present": present, "missing": missing, "server": resp.headers.get("Server")})


def check_cors_misconfiguration(domain: str) -> dict[str, Any]:
    """398. Test for arbitrary Origin reflection in Access-Control-Allow-Origin."""
    mod, cat = "cors_misconfiguration", "Attack Surface"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(mod, cat, dom, error="Empty domain")
    evil = "https://evil.example.com"
    url = f"https://{dom}"
    resp, err, meta = safe_get(url, headers=_headers({"Origin": evil}), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, dom, data=meta, error=err)
    acao = resp.headers.get("Access-Control-Allow-Origin") or ""
    acac = resp.headers.get("Access-Control-Allow-Credentials") or ""
    vulnerable = acao.strip().lower() == evil
    if not vulnerable:
        return make_result(mod, cat, dom, found=False, data={"acao": acao or None})
    return make_result(mod, cat, dom, found=True, url=url, data={"reflected_origin": acao, "allow_credentials": acac or None, "risk": "High" if acac.lower() == "true" else "Medium"})


def check_http_methods_options(domain: str) -> dict[str, Any]:
    """399. Send HTTP OPTIONS request to identify risky enabled methods (PUT, DELETE, TRACE, CONNECT)."""
    mod, cat = "http_methods_options", "Attack Surface"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(mod, cat, dom, error="Empty domain")
    url = f"https://{dom}"
    import requests as _req
    try:
        resp = _req.request("OPTIONS", url, headers=_headers(), timeout=8)
    except Exception as exc:
        return make_result(mod, cat, dom, error=str(exc))
    allow = resp.headers.get("Allow") or resp.headers.get("Access-Control-Allow-Methods") or ""
    methods = [m.strip().upper() for m in allow.split(",") if m.strip()]
    risky = [m for m in methods if m in ("PUT", "DELETE", "TRACE", "CONNECT")]
    if not risky:
        return make_result(mod, cat, dom, found=False, data={"allow_methods": methods})
    return make_result(mod, cat, dom, found=True, url=url, data={"allow_methods": methods, "risky_methods": risky})


def check_subdomain_takeover_fingerprints(subdomain: str) -> dict[str, Any]:
    """400. Check CNAME & dangling SaaS/Cloud error fingerprints for subdomain takeover risk."""
    mod, cat = "subdomain_takeover_fingerprints", "Attack Surface"
    sub = _clean_domain(subdomain)
    if not sub:
        return make_result(mod, cat, sub, error="Empty subdomain")
    cnames, _ = _resolve_dns_with_doh(sub, "CNAME")
    cname_str = " ".join(cnames).lower()
    resp, err, _ = safe_get(f"https://{sub}", headers=_headers(), timeout=8)
    body = (resp.text or "") if resp is not None else ""
    sigs = {
        "GitHub Pages": "There isn't a GitHub Pages site here.",
        "Heroku": "No such app",
        "AWS S3": "The specified bucket does not exist",
        "Shopify": "Sorry, this shop is currently unavailable.",
        "Netlify": "Not Found - Request ID:",
        "Vercel": "The deployment could not be found on Vercel.",
    }
    matched_provider = next((prov for prov, sig in sigs.items() if sig.lower() in body.lower()), None)
    if not matched_provider and not cnames:
        return make_result(mod, cat, sub, found=False, error=err)
    if not matched_provider:
        return make_result(mod, cat, sub, found=False, data={"cnames": cnames})
    return make_result(mod, cat, sub, found=True, url=f"https://{sub}", data={"provider": matched_provider, "cnames": cnames, "http_status": resp.status_code if resp else None})


def check_mx_spf_dmarc_spoofability(domain: str) -> dict[str, Any]:
    """401. Analyze SPF and DMARC TXT records to score email spoofing exposure."""
    mod, cat = "mx_spf_dmarc_spoofability", "Email Security"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(mod, cat, dom, error="Empty domain")
    txt_recs, txt_err = _resolve_dns_with_doh(dom, "TXT")
    dmarc_recs, dmarc_err = _resolve_dns_with_doh(f"_dmarc.{dom}", "TXT")
    if txt_err and dmarc_err and not txt_recs and not dmarc_recs:
        return make_result(mod, cat, dom, error=txt_err)

    spf = next((r.strip('"') for r in txt_recs if "v=spf1" in r.lower()), None)
    dmarc = next((r.strip('"') for r in dmarc_recs if "v=dmarc1" in r.lower()), None)

    spf_policy = "missing"
    if spf:
        if "-all" in spf:
            spf_policy = "hardfail (-all)"
        elif "~all" in spf:
            spf_policy = "softfail (~all)"
        elif "?all" in spf:
            spf_policy = "neutral (?all)"
        elif "+all" in spf:
            spf_policy = "allow-all (+all)"
        else:
            spf_policy = "present"

    dmarc_policy = "missing"
    if dmarc:
        pm = re.search(r"p=(reject|quarantine|none)", dmarc, re.IGNORECASE)
        dmarc_policy = pm.group(1).lower() if pm else "present"

    spoofable = (dmarc_policy in ("missing", "none")) or (spf_policy in ("missing", "neutral (?all)", "allow-all (+all)"))
    risk = "High" if dmarc_policy in ("missing", "none") and spf_policy != "hardfail (-all)" else ("Medium" if spoofable else "Low")
    return make_result(
        mod,
        cat,
        dom,
        found=True,
        data={
            "spf_record": spf,
            "spf_policy": spf_policy,
            "dmarc_record": dmarc,
            "dmarc_policy": dmarc_policy,
            "spoofable": spoofable,
            "spoof_risk": risk,
        },
    )


def check_dkim_common_selectors(domain: str) -> dict[str, Any]:
    """402. Probe common DKIM selectors (google, selector1, selector2, k1, default)."""
    mod, cat = "dkim_common_selectors", "Email Security"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(mod, cat, dom, error="Empty domain")
    found_selectors: dict[str, str] = {}
    for sel in ("google", "selector1", "selector2", "k1", "default"):
        recs, _ = _resolve_dns_with_doh(f"{sel}._domainkey.{dom}", "TXT")
        val = next((r.strip('"') for r in recs if "dkim1" in r.lower() or "p=" in r.lower()), None)
        if val:
            found_selectors[sel] = val[:160]
    if not found_selectors:
        return make_result(mod, cat, dom, found=False)
    return make_result(mod, cat, dom, found=True, data={"dkim_selectors": found_selectors})


def check_ssl_cert_expiry_alert(domain: str) -> dict[str, Any]:
    """403. Inspect TLS certificate notAfter expiry days, issuer CN, and SANs via socket."""
    mod, cat = "ssl_cert_expiry_alert", "TLS & Certificates"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(mod, cat, dom, error="Empty domain")
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((dom, 443), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=dom) as ssock:
                cert = ssock.getpeercert() or {}
    except Exception as exc:
        return make_result(mod, cat, dom, error=str(exc))

    not_after = cert.get("notAfter")
    days_left = None
    if not_after:
        try:
            exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days_left = (exp_dt - datetime.now(timezone.utc)).days
        except ValueError:
            pass
    issuer = dict(x[0] for x in (cert.get("issuer") or ()) if x)
    sans = [val for kind, val in (cert.get("subjectAltName") or ()) if kind == "DNS"]
    return make_result(
        mod,
        cat,
        dom,
        found=True,
        url=f"https://{dom}",
        data={
            "issuer_cn": issuer.get("commonName") or issuer.get("organizationName"),
            "not_after": not_after,
            "days_remaining": days_left,
            "expiring_soon": bool(days_left is not None and days_left <= 30),
            "sans": sans[:25],
        },
    )


def check_reverse_analytics_dork(ga_or_adsense_id_or_domain: str) -> dict[str, Any]:
    """404. Extract or accept G-/UA-/ca-pub- analytics ID and dork sibling domains."""
    mod, cat = "reverse_analytics_dork", "Attack Surface"
    raw = (ga_or_adsense_id_or_domain or "").strip()
    if not raw:
        return make_result(mod, cat, raw, error="Empty input")
    aid = raw
    if not re.fullmatch(r"(?:G-[A-Z0-9]+|UA-\d+-\d+|ca-pub-\d+)", raw, re.IGNORECASE):
        dom = _clean_domain(raw)
        resp, err, _ = safe_get(f"https://{dom}", headers=_headers(), timeout=8)
        if err or resp is None or resp.status_code != 200:
            return make_result(mod, cat, dom, error=err)
        m = re.search(r"\b(G-[A-Z0-9]{6,14}|UA-\d{4,12}-\d{1,4}|ca-pub-\d{10,20})\b", resp.text or "")
        if not m:
            return make_result(mod, cat, dom, found=False)
        aid = m.group(1)

    hits, _ = _dork_ddg_bing(f'"{aid}"', limit=10)
    return make_result(mod, cat, raw, found=True, url=hits[0]["url"] if hits else None, data={"analytics_id": aid, "sibling_hits": hits})


def _mmh3_32(data: bytes, seed: int = 0) -> int:
    """Pure-Python 32-bit signed MurmurHash3 (Shodan favicon compatible)."""
    c1, c2 = 0xCC9E2D51, 0x1B873593
    h1 = seed & 0xFFFFFFFF
    n_blocks = len(data) // 4
    for i in range(n_blocks):
        k1 = struct.unpack_from("<I", data, i * 4)[0]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = ((h1 * 5) + 0xE6546B64) & 0xFFFFFFFF
    tail = data[n_blocks * 4:]
    k1 = 0
    if len(tail) == 3:
        k1 ^= tail[2] << 16
    if len(tail) >= 2:
        k1 ^= tail[1] << 8
    if len(tail) >= 1:
        k1 ^= tail[0]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
    h1 ^= len(data)
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16
    return h1 - 0x100000000 if (h1 & 0x80000000) else h1


def check_favicon_shodan_mmh3_hash(domain: str) -> dict[str, Any]:
    """405. Fetch /favicon.ico and compute Shodan-compatible MurmurHash3 integer."""
    mod, cat = "favicon_shodan_mmh3_hash", "Attack Surface"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(mod, cat, dom, error="Empty domain")
    fav_url = f"https://{dom}/favicon.ico"
    resp, err, meta = safe_get(fav_url, headers=_headers(), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, dom, data=meta, error=err)
    if resp.status_code != 200 or not resp.content:
        return make_result(mod, cat, dom, found=False)
    b64_wrapped = codecs.encode(resp.content, "base64")
    mmh3_val = _mmh3_32(b64_wrapped)
    return make_result(
        mod,
        cat,
        dom,
        found=True,
        url=f"https://www.shodan.io/search?query=http.favicon.hash%3A{mmh3_val}",
        data={"favicon_url": fav_url, "mmh3_hash": mmh3_val, "shodan_query": f"http.favicon.hash:{mmh3_val}"},
    )


def _load_cloudflare_nets() -> list[ipaddress.IPv4Network]:
    now = time.time()
    with _CACHE_LOCK:
        cached = _CLOUD_RANGES_CACHE.get("cf_nets")
        if cached and (now - cached[0]) < 86400:
            return cached[1]
    nets: list[ipaddress.IPv4Network] = []
    r, e, _ = safe_get("https://www.cloudflare.com/ips-v4", headers=_headers(), timeout=8)
    if not e and r is not None and r.status_code == 200:
        for line in (r.text or "").splitlines():
            s = line.strip()
            if s:
                try:
                    nets.append(ipaddress.ip_network(s, strict=False))
                except ValueError:
                    pass
    if nets:
        with _CACHE_LOCK:
            _CLOUD_RANGES_CACHE["cf_nets"] = (now, nets)
    return nets


def check_cloudflare_origin_ip_hints(domain: str) -> dict[str, Any]:
    """406. Compare domain A records against Cloudflare CIDRs and extract origin IP hints from MX/SPF."""
    mod, cat = "cloudflare_origin_ip_hints", "Cloud Recon"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(mod, cat, dom, error="Empty domain")
    a_recs, _ = _resolve_dns_with_doh(dom, "A")
    cf_nets = _load_cloudflare_nets()
    proxied = False
    for ip_s in a_recs:
        try:
            ip_obj = ipaddress.ip_address(ip_s)
            if any(ip_obj in net for net in cf_nets):
                proxied = True
                break
        except ValueError:
            pass

    txt_recs, _ = _resolve_dns_with_doh(dom, "TXT")
    mx_recs, _ = _resolve_dns_with_doh(dom, "MX")
    spf_ips = re.findall(r"ip4:([0-9./]+)", " ".join(txt_recs))
    mx_hosts = [m.split()[-1].rstrip(".") for m in mx_recs if m]
    mx_ips: list[str] = []
    for mh in mx_hosts[:3]:
        ips, _ = _resolve_dns_with_doh(mh, "A")
        for ip_s in ips:
            try:
                ip_obj = ipaddress.ip_address(ip_s)
                if not any(ip_obj in net for net in cf_nets) and ip_s not in mx_ips:
                    mx_ips.append(ip_s)
            except ValueError:
                pass
    if not a_recs and not spf_ips and not mx_ips:
        return make_result(mod, cat, dom, found=False)
    return make_result(mod, cat, dom, found=bool(proxied and (spf_ips or mx_ips)), data={"a_records": a_recs, "cloudflare_proxied": proxied, "spf_ip4_hints": spf_ips, "non_cf_mx_ips": mx_ips})


def check_bgpview_asn_peers(asn: str) -> dict[str, Any]:
    """407. Query BGPView ASN peers."""
    mod, cat = "bgpview_asn_peers", "Network Intel"
    clean_asn = re.sub(r"^AS", "", (asn or "").strip(), flags=re.IGNORECASE)
    if not clean_asn.isdigit():
        return make_result(mod, cat, asn, error="Invalid ASN")
    ep = f"https://api.bgpview.io/asn/{clean_asn}/peers"
    resp, err, meta = safe_get(ep, headers=_headers({"Accept": "application/json"}), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, f"AS{clean_asn}", data=meta, error=err)
    if resp.status_code != 200:
        return make_result(mod, cat, f"AS{clean_asn}", data=meta, error=f"HTTP {resp.status_code}")
    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or payload.get("status") != "ok":
        return make_result(mod, cat, f"AS{clean_asn}", found=False)
    v4_peers = ((payload.get("data") or {}).get("ipv4_peers")) or []
    return make_result(mod, cat, f"AS{clean_asn}", found=bool(v4_peers), url=f"https://bgpview.io/asn/{clean_asn}", data={"ipv4_peer_count": len(v4_peers), "sample_peers": v4_peers[:10]})


def check_ripe_stat_announced_prefixes(asn: str) -> dict[str, Any]:
    """408. Query RIPEstat announced prefixes for AS number."""
    mod, cat = "ripe_stat_announced_prefixes", "Network Intel"
    clean_asn = re.sub(r"^AS", "", (asn or "").strip(), flags=re.IGNORECASE)
    if not clean_asn.isdigit():
        return make_result(mod, cat, asn, error="Invalid ASN")
    ep = f"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{clean_asn}"
    resp, err, meta = safe_get(ep, headers=_headers({"Accept": "application/json"}), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, f"AS{clean_asn}", data=meta, error=err)
    if resp.status_code != 200:
        return make_result(mod, cat, f"AS{clean_asn}", data=meta, error=f"HTTP {resp.status_code}")
    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(mod, cat, f"AS{clean_asn}", error=j_err or "Invalid JSON")
    prefixes = ((payload.get("data") or {}).get("prefixes")) or []
    if not prefixes:
        return make_result(mod, cat, f"AS{clean_asn}", found=False)
    return make_result(mod, cat, f"AS{clean_asn}", found=True, url=ep, data={"prefix_count": len(prefixes), "prefixes": [p.get("prefix") for p in prefixes[:25] if isinstance(p, dict)]})


def check_arin_rdap_ip_netblock(ip: str) -> dict[str, Any]:
    """409. Query ARIN RDAP IP netblock information."""
    mod, cat = "arin_rdap_ip_netblock", "Network Intel"
    ip_clean = (ip or "").strip()
    try:
        ipaddress.ip_address(ip_clean)
    except ValueError:
        return make_result(mod, cat, ip_clean, error="Invalid IP")
    ep = f"https://rdap.arin.net/registry/ip/{ip_clean}"
    resp, err, meta = safe_get(ep, headers=_headers({"Accept": "application/rdap+json, application/json"}), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, ip_clean, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(mod, cat, ip_clean, found=False)
    if resp.status_code != 200:
        return make_result(mod, cat, ip_clean, data=meta, error=f"HTTP {resp.status_code}")
    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(mod, cat, ip_clean, error=j_err or "Invalid JSON")
    return make_result(mod, cat, ip_clean, found=True, url=ep, data={"name": payload.get("name"), "handle": payload.get("handle"), "startAddress": payload.get("startAddress"), "endAddress": payload.get("endAddress"), "cidr0_cidrs": payload.get("cidr0_cidrs"), "type": payload.get("type")})


def check_cloud_ip_provider_match(ip: str) -> dict[str, Any]:
    """410. Match IPv4 against official AWS, GCP, and Cloudflare CIDR ranges (cached 24h)."""
    mod, cat = "cloud_ip_provider_match", "Cloud Recon"
    ip_clean = (ip or "").strip()
    try:
        ip_obj = ipaddress.ip_address(ip_clean)
    except ValueError:
        return make_result(mod, cat, ip_clean, error="Invalid IP")

    # 1. Cloudflare
    for net in _load_cloudflare_nets():
        if ip_obj in net:
            return make_result(mod, cat, ip_clean, found=True, data={"provider": "Cloudflare", "cidr": str(net)})

    now = time.time()
    # 2. AWS ip-ranges.json
    with _CACHE_LOCK:
        aws_cached = _CLOUD_RANGES_CACHE.get("aws_ranges")
    if not aws_cached or (now - aws_cached[0]) >= 86400:
        r, e, _ = safe_get("https://ip-ranges.amazonaws.com/ip-ranges.json", headers=_headers(), timeout=8)
        if not e and r is not None and r.status_code == 200:
            p, je = safe_json(r)
            if not je and isinstance(p, dict):
                prefixes = []
                for item in (p.get("prefixes") or []):
                    if isinstance(item, dict) and item.get("ip_prefix"):
                        try:
                            prefixes.append((ipaddress.ip_network(item["ip_prefix"]), item.get("region"), item.get("service")))
                        except ValueError:
                            pass
                with _CACHE_LOCK:
                    _CLOUD_RANGES_CACHE["aws_ranges"] = (now, prefixes)
                aws_cached = (now, prefixes)
    if aws_cached:
        for net, region, svc in aws_cached[1]:
            if ip_obj in net:
                return make_result(mod, cat, ip_clean, found=True, data={"provider": "AWS", "cidr": str(net), "region": region, "service": svc})

    # 3. GCP goog.json
    with _CACHE_LOCK:
        gcp_cached = _CLOUD_RANGES_CACHE.get("gcp_ranges")
    if not gcp_cached or (now - gcp_cached[0]) >= 86400:
        r, e, _ = safe_get("https://www.gstatic.com/ipranges/goog.json", headers=_headers(), timeout=8)
        if not e and r is not None and r.status_code == 200:
            p, je = safe_json(r)
            if not je and isinstance(p, dict):
                nets_g = []
                for item in (p.get("prefixes") or []):
                    cidr = item.get("ipv4Prefix") if isinstance(item, dict) else None
                    if cidr:
                        try:
                            nets_g.append(ipaddress.ip_network(cidr))
                        except ValueError:
                            pass
                with _CACHE_LOCK:
                    _CLOUD_RANGES_CACHE["gcp_ranges"] = (now, nets_g)
                gcp_cached = (now, nets_g)
    if gcp_cached:
        for net in gcp_cached[1]:
            if ip_obj in net:
                return make_result(mod, cat, ip_clean, found=True, data={"provider": "Google / GCP", "cidr": str(net)})

    return make_result(mod, cat, ip_clean, found=False)


def check_wayback_robots_history(domain: str) -> dict[str, Any]:
    """411. Query Wayback CDX for historical robots.txt snapshots."""
    mod, cat = "wayback_robots_history", "Domain Recon"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(mod, cat, dom, error="Empty domain")
    ep = f"http://web.archive.org/cdx/search/cdx?url={quote(dom, safe='')}/robots.txt&output=json&limit=15"
    resp, err, meta = safe_get(ep, headers=_headers(), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, dom, data=meta, error=err)
    rows, j_err = safe_json(resp)
    if j_err or not isinstance(rows, list) or len(rows) <= 1:
        return make_result(mod, cat, dom, found=False)
    snaps = [{"timestamp": r[1], "status": r[4], "archive_url": f"https://web.archive.org/web/{r[1]}/{r[2]}"} for r in rows[1:] if isinstance(r, list) and len(r) >= 5]
    return make_result(mod, cat, dom, found=bool(snaps), url=snaps[-1]["archive_url"] if snaps else None, data={"snapshot_count": len(snaps), "snapshots": snaps})


def check_cms_version_fingerprint(domain: str) -> dict[str, Any]:
    """412. Fingerprint CMS / framework (WordPress, Drupal, Joomla, Ghost, Shopify, Next.js)."""
    mod, cat = "cms_version_fingerprint", "Tech Stack"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(mod, cat, dom, error="Empty domain")
    url = f"https://{dom}"
    resp, err, meta = safe_get(url, headers=_headers({"Accept": "text/html"}), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, dom, data=meta, error=err)
    body = resp.text or ""
    hdr_str = " ".join(f"{k}:{v}" for k, v in resp.headers.items())
    detected: list[str] = []
    if "/wp-content/" in body or "/wp-includes/" in body or "WordPress" in body:
        detected.append("WordPress")
    if "Drupal" in body or "X-Generator: Drupal" in hdr_str:
        detected.append("Drupal")
    if "Joomla!" in body:
        detected.append("Joomla")
    if "Ghost" in body and "ghost" in hdr_str.lower():
        detected.append("Ghost")
    if "cdn.shopify.com" in body or "X-ShopId" in resp.headers:
        detected.append("Shopify")
    if "/_next/static/" in body or "__NEXT_DATA__" in body or "Next.js" in hdr_str:
        detected.append("Next.js")
    gen_m = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']', body, re.IGNORECASE)
    gen = html.unescape(gen_m.group(1)).strip() if gen_m else None
    if not detected and not gen:
        return make_result(mod, cat, dom, found=False)
    return make_result(mod, cat, dom, found=True, url=url, data={"cms_or_framework": detected, "meta_generator": gen, "x_powered_by": resp.headers.get("X-Powered-By")})


def check_wordpress_users_rest_api(domain: str) -> dict[str, Any]:
    """413. Probe /wp-json/wp/v2/users for exposed WordPress author slugs and names."""
    mod, cat = "wordpress_users_rest_api", "Attack Surface"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(mod, cat, dom, error="Empty domain")
    ep = f"https://{dom}/wp-json/wp/v2/users"
    resp, err, meta = safe_get(ep, headers=_headers({"Accept": "application/json"}), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, dom, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(mod, cat, dom, found=False)
    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, list) or not payload:
        return make_result(mod, cat, dom, found=False)
    users = [{"id": u.get("id"), "slug": u.get("slug"), "name": u.get("name")} for u in payload[:15] if isinstance(u, dict) and u.get("slug")]
    if not users:
        return make_result(mod, cat, dom, found=False)
    return make_result(mod, cat, dom, found=True, url=ep, data={"user_count": len(users), "users": users})


def check_wordpress_xmlrpc_enabled(domain: str) -> dict[str, Any]:
    """414. Check /xmlrpc.php availability."""
    mod, cat = "wordpress_xmlrpc_enabled", "Attack Surface"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(mod, cat, dom, error="Empty domain")
    ep = f"https://{dom}/xmlrpc.php"
    resp, err, meta = safe_get(ep, headers=_headers(), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, dom, data=meta, error=err)
    txt = (resp.text or "")
    if resp.status_code in (200, 405) and "XML-RPC server accepts POST requests only" in txt:
        return make_result(mod, cat, dom, found=True, url=ep, data={"http_status": resp.status_code, "xmlrpc_enabled": True})
    return make_result(mod, cat, dom, found=False)


def check_laravel_debug_ignition(domain: str) -> dict[str, Any]:
    """415. Check /_ignition/health-check for exposed Laravel Ignition."""
    mod, cat = "laravel_debug_ignition", "Attack Surface"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(mod, cat, dom, error="Empty domain")
    ep = f"https://{dom}/_ignition/health-check"
    resp, err, meta = safe_get(ep, headers=_headers({"Accept": "application/json"}), timeout=6)
    if err or resp is None or resp.status_code != 200:
        return make_result(mod, cat, dom, found=False)
    payload, j_err = safe_json(resp)
    if not j_err and isinstance(payload, dict) and "can_execute_commands" in payload:
        return make_result(mod, cat, dom, found=True, url=ep, data=payload)
    return make_result(mod, cat, dom, found=False)


def check_django_debug_toolbar(domain: str) -> dict[str, Any]:
    """416. Probe non-existent route on domain for Django DEBUG=True traceback/URLconf leak."""
    mod, cat = "django_debug_toolbar", "Attack Surface"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(mod, cat, dom, error="Empty domain")
    ep = f"https://{dom}/__KeryxOSINT_nonexistent_404_check__"
    resp, err, meta = safe_get(ep, headers=_headers(), timeout=6)
    if err or resp is None:
        return make_result(mod, cat, dom, data=meta, error=err)
    body = resp.text or ""
    if resp.status_code == 404 and ("Using the URLconf defined in" in body or "You're seeing this error because you have <code>DEBUG = True</code>" in body):
        return make_result(mod, cat, dom, found=True, url=ep, data={"django_debug_enabled": True})
    return make_result(mod, cat, dom, found=False)


def _check_internetdb_ports(ip: str, target_ports: set[int]) -> tuple[dict[str, Any] | None, str | None]:
    r, e, _ = safe_get(f"https://internetdb.shodan.io/{quote(ip, safe='')}", headers=_headers({"Accept": "application/json"}), timeout=8)
    if e or r is None:
        return None, e or "Request failed"
    if r.status_code == 404:
        return {"ports": []}, None
    if r.status_code != 200:
        return None, f"HTTP {r.status_code}"
    p, je = safe_json(r)
    if je or not isinstance(p, dict):
        return None, je or "Invalid JSON"
    matched = [pt for pt in (p.get("ports") or []) if pt in target_ports]
    return {"matched_ports": matched, "all_ports": p.get("ports") or [], "vulns": p.get("vulns") or []}, None


def check_kubernetes_unauth_ports(ip: str) -> dict[str, Any]:
    """417. Check Shodan InternetDB for exposed Kubernetes/etcd ports (6443, 10250, 2379)."""
    mod, cat = "kubernetes_unauth_ports", "Cloud Recon"
    ip_clean = (ip or "").strip()
    try:
        ipaddress.ip_address(ip_clean)
    except ValueError:
        return make_result(mod, cat, ip_clean, error="Invalid IP")
    info, err = _check_internetdb_ports(ip_clean, {6443, 10250, 2379})
    if err:
        return make_result(mod, cat, ip_clean, error=err)
    matched = (info or {}).get("matched_ports") or []
    return make_result(mod, cat, ip_clean, found=bool(matched), url=f"https://www.shodan.io/host/{ip_clean}" if matched else None, data=info or {})


def check_docker_registry_v2_open(domain_or_ip: str) -> dict[str, Any]:
    """418. Probe /v2/_catalog for open Docker Registry v2."""
    mod, cat = "docker_registry_v2_open", "Cloud Recon"
    host = _clean_domain(domain_or_ip)
    if not host:
        return make_result(mod, cat, host, error="Empty host")
    ep = f"https://{host}/v2/_catalog"
    resp, err, _ = safe_get(ep, headers=_headers({"Accept": "application/json"}), timeout=6)
    if err or resp is None or resp.status_code != 200:
        return make_result(mod, cat, host, found=False)
    payload, j_err = safe_json(resp)
    if not j_err and isinstance(payload, dict) and isinstance(payload.get("repositories"), list):
        repos = payload["repositories"]
        return make_result(mod, cat, host, found=True, url=ep, data={"repo_count": len(repos), "repositories": repos[:25]})
    return make_result(mod, cat, host, found=False)


def check_elasticsearch_kibana_open(ip: str) -> dict[str, Any]:
    """419. Check Shodan InternetDB for exposed Elasticsearch/Kibana ports (9200, 5601)."""
    mod, cat = "elasticsearch_kibana_open", "Cloud Recon"
    ip_clean = (ip or "").strip()
    try:
        ipaddress.ip_address(ip_clean)
    except ValueError:
        return make_result(mod, cat, ip_clean, error="Invalid IP")
    info, err = _check_internetdb_ports(ip_clean, {9200, 5601})
    if err:
        return make_result(mod, cat, ip_clean, error=err)
    matched = (info or {}).get("matched_ports") or []
    return make_result(mod, cat, ip_clean, found=bool(matched), url=f"https://www.shodan.io/host/{ip_clean}" if matched else None, data=info or {})


def check_ipv6_aaaa_dualstack_exposure(domain: str) -> dict[str, Any]:
    """420. Resolve AAAA IPv6 records via dnspython."""
    mod, cat = "ipv6_aaaa_dualstack_exposure", "Network Intel"
    dom = _clean_domain(domain)
    if not dom:
        return make_result(mod, cat, dom, error="Empty domain")
    aaaa, err = _resolve_dns_with_doh(dom, "AAAA")
    if err and not aaaa:
        return make_result(mod, cat, dom, error=err)
    if not aaaa:
        return make_result(mod, cat, dom, found=False)
    return make_result(mod, cat, dom, found=True, data={"aaaa_records": aaaa})


# =============================================================================
# Orchestrator
# =============================================================================

def run_batch_371_420(target_type: str, target_value: str) -> list[dict[str, Any]]:
    """Run all applicable Modules 371-420 for target_type and target_value."""
    t_type = (target_type or "").strip().lower()
    t_val = (target_value or "").strip()
    if not t_val:
        return []

    tasks: list[tuple[Callable[[str], dict[str, Any]], str]] = []
    if t_type == "gstin":
        g_res = decode_indian_gstin(t_val)
        results = [g_res]
        emb_pan = (g_res.get("data") or {}).get("embedded_pan")
        if emb_pan:
            results.append(decode_indian_pan_structure(emb_pan))
        kyb = generate_indian_kyb_due_diligence_table(t_val, results)
        if kyb.get("found"):
            results.append(kyb)
        return results
    elif t_type == "pan":
        return [decode_indian_pan_structure(t_val)]
    elif t_type == "ifsc":
        return [check_ifsc_razorpay_api(t_val)]
    elif t_type in ("postal", "pincode"):
        return [check_india_pincode_api(t_val)]
    elif t_type in ("rto", "vehicle"):
        return [decode_indian_vehicle_rto(t_val)]
    elif t_type == "phone":
        return [decode_indian_mobile_series(t_val)]
    elif t_type in ("company", "keyword"):
        tasks = [
            (check_mca_company_dork, t_val), (check_indian_trademark_dork, t_val),
            (check_sebi_orders_mentions, t_val), (check_rbi_defaulter_notices, t_val),
            (check_ibbi_insolvency_dork, t_val), (check_ecourts_litigation_dork, t_val),
            (check_gem_govt_tenders_dork, t_val), (check_startup_india_dork, t_val),
            (check_indiamart_tradeindia_profile, t_val), (check_justdial_sulekha_listings, t_val),
            (check_glassdoor_ambitionbox_company, t_val), (check_inc42_yourstory_coverage, t_val),
            (check_aicte_ugc_college_verify, t_val), (check_indian_ngo_darpan_dork, t_val),
            (check_rera_project_dork, t_val), (check_fssai_license_dork, t_val),
        ]
    elif t_type == "person":
        tasks = [
            (check_mca_director_din_dork, t_val), (check_sebi_orders_mentions, t_val),
            (check_ecourts_litigation_dork, t_val), (check_rbi_defaulter_notices, t_val),
        ]
    elif t_type == "domain":
        dom = _clean_domain(t_val)
        tasks = [
            (check_crtsh_subdomains_fast, dom), (check_http_security_headers_grade, dom),
            (check_cors_misconfiguration, dom), (check_http_methods_options, dom),
            (check_subdomain_takeover_fingerprints, dom), (check_mx_spf_dmarc_spoofability, dom),
            (check_dkim_common_selectors, dom), (check_ssl_cert_expiry_alert, dom),
            (check_reverse_analytics_dork, dom), (check_favicon_shodan_mmh3_hash, dom),
            (check_cloudflare_origin_ip_hints, dom), (check_wayback_robots_history, dom),
            (check_cms_version_fingerprint, dom), (check_wordpress_users_rest_api, dom),
            (check_wordpress_xmlrpc_enabled, dom), (check_laravel_debug_ignition, dom),
            (check_django_debug_toolbar, dom), (check_docker_registry_v2_open, dom),
            (check_ipv6_aaaa_dualstack_exposure, dom),
        ]
        if dom.endswith(".in"):
            tasks.insert(0, (check_in_domain_nixi_whois, dom))
    elif t_type == "asn":
        tasks = [(check_bgpview_asn_peers, t_val), (check_ripe_stat_announced_prefixes, t_val)]
    elif t_type == "ip":
        tasks = [
            (check_arin_rdap_ip_netblock, t_val), (check_cloud_ip_provider_match, t_val),
            (check_kubernetes_unauth_ports, t_val), (check_docker_registry_v2_open, t_val),
            (check_elasticsearch_kibana_open, t_val),
        ]

    if not tasks:
        return []

    results = []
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

    if t_type in ("company", "domain"):
        kyb = generate_indian_kyb_due_diligence_table(t_val, results)
        if kyb.get("found"):
            results.append(kyb)
    return results
