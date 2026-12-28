import os
import re
import logging
import httpx
import phonenumbers
from phonenumbers import geocoder, carrier, timezone, PhoneNumberType, NumberParseException

logger = logging.getLogger("KeryxOSINT_telecom")

LINE_TYPE_MAP = {
    PhoneNumberType.FIXED_LINE: "Landline (Fixed line)",
    PhoneNumberType.MOBILE: "Mobile (Cellular)",
    PhoneNumberType.FIXED_LINE_OR_MOBILE: "Fixed Line or Mobile",
    PhoneNumberType.TOLL_FREE: "Toll-Free Number",
    PhoneNumberType.PREMIUM_RATE: "Premium Rate Number",
    PhoneNumberType.SHARED_COST: "Shared Cost",
    PhoneNumberType.VOIP: "VoIP (Virtual / Cloud Number)",
    PhoneNumberType.PERSONAL_NUMBER: "Personal Number",
    PhoneNumberType.PAGER: "Pager",
    PhoneNumberType.UAN: "Universal Access Number (UAN)",
    PhoneNumberType.VOICEMAIL: "Voicemail Access",
    PhoneNumberType.UNKNOWN: "Unknown / Unclassified"
}


def parse_and_classify_phone(raw_phone: str) -> dict:
    """Performs deep offline telecom parsing, line-type classification (VoIP vs Mobile vs Landline),

    geocoding, and fraud/burner risk heuristics.
    """
    clean_input = raw_phone.strip()
    if not clean_input.startswith("+"):
        digits = re.sub(r"[^\d]", "", clean_input)
        if len(digits) == 10 and digits[0] in ("6", "7", "8", "9"):
            clean_input = "+91" + digits
        else:
            clean_input = "+" + digits

    try:
        parsed = phonenumbers.parse(clean_input, None)
    except NumberParseException as e:
        raise ValueError(f"Invalid phone number format. Provide international format (e.g., +14155552671). Details: {e}")

    is_valid = phonenumbers.is_valid_number(parsed)
    is_possible = phonenumbers.is_possible_number(parsed)
    e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
    intl = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
    national = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.NATIONAL)
    country_code = str(parsed.country_code)
    national_number = str(parsed.national_number)

    # Line Type Intelligence
    num_type_enum = phonenumbers.number_type(parsed)
    line_type_str = LINE_TYPE_MAP.get(num_type_enum, "Unknown")
    is_voip = num_type_enum == PhoneNumberType.VOIP
    is_mobile = num_type_enum in (PhoneNumberType.MOBILE, PhoneNumberType.FIXED_LINE_OR_MOBILE)
    is_landline = num_type_enum == PhoneNumberType.FIXED_LINE

    # Regional & carrier metadata
    region_desc = geocoder.description_for_number(parsed, "en") or "Unknown"
    carrier_name = carrier.name_for_number(parsed, "en") or "Unknown / Unassigned"
    tz_list = list(timezone.time_zones_for_number(parsed)) or ["Unknown"]

    # Fraud / Risk Assessment heuristic:
    # VoIP numbers are high risk for anonymous burners, OTP bypass, and spoofing.
    if is_voip:
        risk_level = "HIGH RISK (VoIP / Virtual Number)"
        risk_score = 75
        risk_notes = "Virtual/VoIP number often utilized for temporary burners, PBX forwarding, or OTP services."
    elif not is_valid:
        risk_level = "ELEVATED (Unallocated / Invalid Number)"
        risk_score = 60
        risk_notes = "Number pattern is not valid within the national numbering plan."
    else:
        risk_level = "LOW RISK (Standard Cellular/Landline)"
        risk_score = 15
        risk_notes = f"Verified {line_type_str} allocated to {carrier_name} in {region_desc}."

    return {
        "e164": e164,
        "international": intl,
        "national": national,
        "country_code": f"+{country_code}",
        "raw_country_code": country_code,
        "national_number": national_number,
        "is_valid": is_valid,
        "is_possible": is_possible,
        "line_type": line_type_str,
        "is_voip": is_voip,
        "is_mobile": is_mobile,
        "is_landline": is_landline,
        "region": region_desc,
        "allocated_carrier": carrier_name,
        "timezones": tz_list,
        "risk_level": risk_level,
        "risk_score": risk_score,
        "risk_notes": risk_notes
    }


async def perform_live_hlr_lookup(parsed_meta: dict) -> dict:
    """Performs live HLR (Home Location Register) and Carrier Dips.

    Supports Numverify, AbstractAPI, or Twilio Lookup APIs if keys are set in .env.
    Falls back gracefully to intelligent telecom allocation data with clear status reporting.
    """
    e164 = parsed_meta["e164"]
    clean_digits = re.sub(r"[^\d]", "", e164)
    numverify_key = os.getenv("NUMVERIFY_API_KEY", "").strip()
    abstract_key = os.getenv("ABSTRACTAPI_PHONE_KEY", "").strip()
    twilio_sid = os.getenv("TWILIO_ACCOUNT_SID", "").strip()
    twilio_auth = os.getenv("TWILIO_AUTH_TOKEN", "").strip()

    hlr_result = {
        "provider": "Offline Telecom Routing & ITU Allocation Database",
        "live_lookup_executed": False,
        "line_type": parsed_meta["line_type"],
        "carrier_name": parsed_meta["allocated_carrier"],
        "current_network": parsed_meta["allocated_carrier"],
        "original_network": parsed_meta["allocated_carrier"],
        "country_code": parsed_meta["country_code"],
        "location": parsed_meta["region"],
        "roaming_status": "Unknown (Requires live HLR Gateway key)",
        "ported_status": "Unknown (Requires live HLR Gateway key)",
        "mcc_mnc": "N/A",
        "status_message": "Offline classification active. Set NUMVERIFY_API_KEY or ABSTRACTAPI_PHONE_KEY in .env for live carrier dips."
    }

    async with httpx.AsyncClient(timeout=8.0) as client:
        # Option 1: Numverify API
        if numverify_key:
            try:
                url = f"http://apilayer.net/api/validate?access_key={numverify_key}&number={clean_digits}"
                res = await client.get(url)
                if res.status_code == 200:
                    data = res.json()
                    if data.get("valid") is not None:
                        hlr_result["provider"] = "Numverify Live HLR & Carrier API"
                        hlr_result["live_lookup_executed"] = True
                        hlr_result["carrier_name"] = data.get("carrier") or parsed_meta["allocated_carrier"]
                        hlr_result["current_network"] = data.get("carrier") or parsed_meta["allocated_carrier"]
                        hlr_result["line_type"] = (data.get("line_type") or parsed_meta["line_type"]).capitalize()
                        hlr_result["location"] = data.get("location") or parsed_meta["region"]
                        hlr_result["status_message"] = "Live HLR carrier query returned authoritative result."
                        return hlr_result
            except Exception as e:
                logger.warning(f"Numverify query failed: {e}")

        # Option 2: AbstractAPI Phone Validation
        if abstract_key:
            try:
                url = f"https://phonevalidation.abstractapi.com/v1/?api_key={abstract_key}&phone={clean_digits}"
                res = await client.get(url)
                if res.status_code == 200:
                    data = res.json()
                    hlr_result["provider"] = "AbstractAPI Live Telecom Intelligence"
                    hlr_result["live_lookup_executed"] = True
                    hlr_result["carrier_name"] = data.get("carrier") or parsed_meta["allocated_carrier"]
                    hlr_result["line_type"] = (data.get("type") or parsed_meta["line_type"]).capitalize()
                    hlr_result["status_message"] = "Live carrier dip completed via AbstractAPI."
                    return hlr_result
            except Exception as e:
                logger.warning(f"AbstractAPI query failed: {e}")

        # Option 3: Twilio Lookup v2
        if twilio_sid and twilio_auth:
            try:
                url = f"https://lookups.twilio.com/v2/PhoneNumbers/{e164}?Fields=line_type_intelligence"
                res = await client.get(url, auth=(twilio_sid, twilio_auth))
                if res.status_code == 200:
                    data = res.json()
                    lt_info = data.get("line_type_intelligence") or {}
                    hlr_result["provider"] = "Twilio Lookup v2 Live Carrier Engine"
                    hlr_result["live_lookup_executed"] = True
                    hlr_result["carrier_name"] = lt_info.get("carrier_name") or parsed_meta["allocated_carrier"]
                    hlr_result["line_type"] = (lt_info.get("type") or parsed_meta["line_type"]).capitalize()
                    hlr_result["mcc_mnc"] = f"{lt_info.get('mobile_country_code') or ''}-{lt_info.get('mobile_network_code') or ''}"
                    hlr_result["status_message"] = "Live carrier and mobile network code queried via Twilio."
                    return hlr_result
            except Exception as e:
                logger.warning(f"Twilio lookup failed: {e}")

    return hlr_result


async def check_messaging_presence(parsed_meta: dict) -> list[dict]:
    """Detects active presence or direct URI messaging vectors for E.164 cellular identifier.

    Classifies web link checks strictly as evidence_type: 'uri_vector_available' (confidence: None)
    rather than claiming verified account registrations (ERR-02).
    """
    e164 = parsed_meta["e164"]
    clean_digits = re.sub(r"[^\d]", "", e164)
    services = []

    async with httpx.AsyncClient(timeout=8.0, follow_redirects=True) as client:
        # 1. WhatsApp Presence Check
        wa_direct = f"https://wa.me/{clean_digits}"
        services.append({
            "platform": "WhatsApp",
            "category": "Messaging",
            "status": "URI Vector Available",
            "direct_url": wa_direct,
            "avatar": None,
            "evidence_type": "uri_vector_available",
            "confidence": None,
            "details": f"Click-to-chat URI vector available ({wa_direct}). Account registration unconfirmed."
        })

        # 2. Telegram Presence Check
        tg_url = f"https://t.me/+{clean_digits}"
        services.append({
            "platform": "Telegram",
            "category": "Messaging",
            "status": "URI Vector Available",
            "direct_url": tg_url,
            "avatar": None,
            "evidence_type": "uri_vector_available",
            "confidence": None,
            "details": f"Telegram contact resolution portal for {e164}."
        })

        # 3. Skype Presence Check
        skype_avatar_url = f"https://avatar.skype.com/v1/users/{e164}/profile/avatar"
        skype_status = {
            "platform": "Skype",
            "category": "VoIP / Chat",
            "status": "URI Vector Available",
            "direct_url": f"skype:{e164}?chat",
            "avatar": None,
            "evidence_type": "uri_vector_available",
            "confidence": None,
            "details": f"Skype URI handler generated for {e164}."
        }
        try:
            res = await client.get(skype_avatar_url)
            if res.status_code == 200 and len(res.content) > 300:
                skype_status["status"] = "Active Account (Avatar Found)"
                skype_status["avatar"] = skype_avatar_url
                skype_status["evidence_type"] = "public_profile"
                skype_status["confidence"] = 80
                skype_status["details"] = "Public Skype profile avatar discovered."
        except Exception as e:
            logger.debug(f"Skype check error: {e}")
        services.append(skype_status)

        # 4. Signal Messenger
        services.append({
            "platform": "Signal",
            "category": "Encrypted Messaging",
            "status": "URI Vector Available",
            "direct_url": f"sgnl://add?number={e164}",
            "avatar": None,
            "evidence_type": "uri_vector_available",
            "confidence": None,
            "details": f"Signal E.164 contact address URI generated ({e164})."
        })

    return services
