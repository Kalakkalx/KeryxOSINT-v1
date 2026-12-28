"""Collector #17: Phone Number Carrier, Circle & Telecom Metadata Enrichment.

Expands E.164 and Indian/international number parsing to classify telecom operator,
state/circle region, line type (mobile vs. VoIP/fixed), and formatting variants for dorking.
"""

import logging
import phonenumbers
from phonenumbers import geocoder, carrier, number_type

logger = logging.getLogger("KeryxOSINT_phone_carrier")

TYPE_MAP = {
    phonenumbers.PhoneNumberType.MOBILE: "Mobile",
    phonenumbers.PhoneNumberType.FIXED_LINE: "Fixed Line (Landline)",
    phonenumbers.PhoneNumberType.FIXED_LINE_OR_MOBILE: "Fixed Line or Mobile",
    phonenumbers.PhoneNumberType.TOLL_FREE: "Toll Free",
    phonenumbers.PhoneNumberType.VOIP: "VoIP (Virtual Number)",
    phonenumbers.PhoneNumberType.PERSONAL_NUMBER: "Personal Number",
    phonenumbers.PhoneNumberType.PAGER: "Pager",
    phonenumbers.PhoneNumberType.UAN: "Universal Access Number (UAN)",
    phonenumbers.PhoneNumberType.VOICEMAIL: "Voicemail",
    phonenumbers.PhoneNumberType.UNKNOWN: "Unknown"
}


def parse_phone(raw_phone: str) -> dict:
    findings = {
        "raw_input": raw_phone,
        "valid": False,
        "e164": "",
        "national": "",
        "international": "",
        "country_code": "",
        "country_name": "",
        "region_circle": "",
        "carrier": "",
        "line_type": "Unknown",
        "dork_formats": []
    }

    try:
        # Default to India if no leading +
        default_region = "IN" if not raw_phone.startswith("+") else None
        parsed = phonenumbers.parse(raw_phone, default_region)
        if phonenumbers.is_valid_number(parsed):
            findings["valid"] = True
            findings["e164"] = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
            findings["national"] = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.NATIONAL)
            findings["international"] = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
            findings["country_code"] = str(parsed.country_code)

            findings["region_circle"] = geocoder.description_for_number(parsed, "en") or ""
            findings["carrier"] = carrier.name_for_number(parsed, "en") or ""

            nt = number_type(parsed)
            findings["line_type"] = TYPE_MAP.get(nt, "Unknown")

            # Formats for search engine dorking
            digits_only = "".join(filter(str.isdigit, findings["e164"]))
            findings["dork_formats"] = [
                findings["e164"],
                findings["national"],
                findings["international"],
                digits_only
            ]
    except Exception as e:
        logger.debug(f"Phone parsing error for {raw_phone}: {e}")

    return findings


async def run(phone_number: str) -> dict:
    clean = phone_number.strip()
    if not clean:
        return {"status": "skipped", "findings": {}}

    res = parse_phone(clean)
    return {
        "status": "success" if res["valid"] else "invalid_number",
        "findings": res
    }
