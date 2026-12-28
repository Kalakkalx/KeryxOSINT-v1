"""Conservative checks for incoming observations and legacy dossier cards."""

import math

from core.evidence import normalize_collector_state


def eligible_spec(spec: dict) -> bool:
    return spec.get("kind", spec.get("mode")) not in {"dork", "links", "head"}


def response_status(card: dict) -> int | None:
    data = card.get("ids_data") or card.get("data") or {}
    codes = []
    for source in (card, data):
        if not isinstance(source, dict):
            continue
        for key in ("http_status", "status_code"):
            value = source.get(key)
            if value is None:
                continue
            digits = str(value).strip()
            if len(digits) != 3 or not digits.isascii() or not digits.isdecimal():
                return 0
            code = int(digits)
            if code in (204, 205) or not 200 <= code < 300:
                return code
            codes.append(code)
    return codes[0] if codes else None


def _failed_control(record: dict) -> bool:
    control = record.get("negative_control")
    if isinstance(control, dict):
        return control.get("found") is True or control.get("matched") is True
    return control in ("matched", "failed") or record.get("control_matched") is True


def failed_control(card: dict) -> bool:
    data = card.get("data") or card.get("ids_data")
    return _failed_control(card) or (isinstance(data, dict) and _failed_control(data))


def usable_card(card: dict) -> bool:
    if not isinstance(card, dict) or card.get("found", True) is not True:
        return False
    if any(card.get(k) for k in ("is_dismissed", "dismissed", "error", "rate_limited", "blocked")):
        return False
    if failed_control(card):
        return False
    if card.get("source_status") in ("error", "unavailable", "rate_limited", "blocked", "inconclusive"):
        return False
    evidence_type = card.get("evidence_type")
    if evidence_type is not None and not isinstance(evidence_type, str):
        return False
    if evidence_type in {"no_match", "source_error", "uri_vector_available", "search_lead", "inconclusive"}:
        return False
    data = card.get("ids_data") or card.get("data") or {}
    if not isinstance(data, dict) or any(data.get(k) for k in ("error", "rate_limited", "blocked")):
        return False
    if data.get("exists") is False or data.get("found") is False:
        return False
    if str(data.get("status", "")).strip().casefold() in {"fail", "failed", "error", "not found", "blocked"}:
        return False
    status = response_status(card)
    if status in (204, 205) or (status is not None and not 200 <= status < 300):
        return False
    module = str(card.get("module") or card.get("platform") or "").casefold()
    if "dork" in module or data.get("dork") or data.get("dorks"):
        return False
    if data.get("query") and any(k in data for k in ("hits", "results", "search_results")):
        return False
    return True


_METADATA = {
    "url", "source", "source_url", "identifier", "query", "target", "platform",
    "http_status", "status_code", "negative_control", "control_matched", "status", "rate_limited", "blocked", "count", "error", "note",
    "found", "success", "available", "reachable", "checked", "links", "urls", "search_results",
    "search_url", "search_links", "pivot_usernames", "permutations", "generated_urls",
}


def _has_value(value, depth=0) -> bool:
    if depth > 8:
        return False
    if isinstance(value, dict):
        return any(_has_value(v, depth + 1) for k, v in value.items() if k not in _METADATA)
    if isinstance(value, (tuple, list)):
        return any(_has_value(v, depth + 1) for v in value)
    if isinstance(value, str):
        return value.strip().casefold() not in {"", "unknown", "n/a", "null", "none", "not found"}
    if isinstance(value, float):
        return math.isfinite(value) and value != 0
    return isinstance(value, int) and value != 0


def has_observation(card: dict) -> bool:
    if not usable_card(card) or card.get("found") is not True:
        return False
    data = card.get("data")
    if not isinstance(data, dict):
        return False
    return has_payload(data)


def has_payload(data: dict) -> bool:
    return any(_has_value(v) for k, v in data.items() if k not in _METADATA)


def batch_outcome(card: dict) -> str:
    """Preserve uncertainty when a positive result lacks supporting data."""
    if not isinstance(card, dict):
        return "error"
    data = card.get("data") if isinstance(card.get("data"), dict) else {}
    status = response_status(card)
    if failed_control(card):
        return "inconclusive"
    if status == 0:
        return "error"
    if card.get("rate_limited") or data.get("rate_limited") or status == 429:
        return "rate_limited"
    if card.get("blocked") or data.get("blocked") or status in (401, 403):
        return "blocked"
    previous = card.get("source_status")
    if previous in ("inconclusive", "unavailable", "blocked", "rate_limited", "error"):
        return previous
    error = card.get("error") or data.get("error")
    state = normalize_collector_state(False, error, status)
    if state != "empty":
        return state
    if has_observation(card):
        return "success"
    if card.get("found") is not False or card.get("evidence_type") == "inconclusive":
        return "inconclusive"
    if data.get("note"):
        return "inconclusive"
    return "empty"
