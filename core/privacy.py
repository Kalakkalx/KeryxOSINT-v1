"""Section 014 & 019: Privacy Minimization & Secret Redaction.

Provides utilities to redact credentials, API keys, session cookies,
authorization headers, recovery hints, and optional PII (emails/phones)
from raw text, nested dictionaries, and exported OSINT dossiers.
"""

from __future__ import annotations

import re
from typing import Any

REDACTED_PLACEHOLDER = "[REDACTED]"

DEFAULT_SENSITIVE_KEYS: tuple[str, ...] = (
    "token",
    "api_key",
    "secret",
    "password",
    "cookie",
    "authorization",
    "session",
    "recovery_hint",
)

# 1. URL embedded credentials: https://user:pass@host -> https://[REDACTED]:[REDACTED]@host
_URL_CREDENTIALS_RE = re.compile(
    r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@"
)

# 2. Authorization / Bearer headers and inline Bearer tokens
_AUTH_HEADER_RE = re.compile(
    r"(?i)(\bAuthorization\s*:\s*(?:Bearer|Basic|Token|Digest|ApiKey)\s+)([^\r\n]+)"
)
_BEARER_TOKEN_RE = re.compile(
    r"(?i)(\bBearer\s+)([A-Za-z0-9\-._~+/]+=*)"
)

# 3. Cookie / Set-Cookie headers and common session/CSRF cookie key-value pairs
_COOKIE_HEADER_RE = re.compile(
    r"(?i)(\b(?:Set-)?Cookie\s*:\s*)([^\r\n]+)"
)
_SESSION_COOKIE_KV_RE = re.compile(
    r"(?i)(\b(?:sessionid|session_id|csrftoken|csrf_token|xsrf-token|_csrf|phpsessid|jsessionid|connect\.sid)\s*=\s*)([^;\s&\r\n]+)"
)

# 4. Common API key / token patterns
_API_KEY_PATTERNS: tuple[re.Pattern[str], ...] = (
    # OpenAI / Stripe style secret keys (sk-..., sk_live_..., sk-proj-...)
    re.compile(r"\bsk[-_](?:proj[-_]|live[-_]|test[-_])?[A-Za-z0-9_-]{16,}\b"),
    # GitHub personal access / OAuth / fine-grained tokens
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    # Google API keys
    re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
    # Slack tokens (xoxb-, xoxp-, xoxa-, xoxr-, xoxs-)
    re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
    # AWS Access Key IDs
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
)

# 5. Flagged masked/partial recovery hints in text
_RECOVERY_HINT_RE = re.compile(
    r"(?i)(\brecovery[_\s-]?(?:hint|email|phone|contact)\s*[:=]\s*)([^\r\n,;]+)"
)

# 6. Email & phone patterns for optional export PII masking
_EMAIL_RE = re.compile(
    r"\b([A-Za-z0-9._%+\-]+)@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})\b"
)
_PHONE_RE = re.compile(
    r"(?<![\w.])(\+?\d[\d\s().\-]{6,18}\d)(?![\w.])"
)
_ISO_DATE_RE = re.compile(r"^\d{4}[-/]\d{1,2}[-/]\d{1,2}$")
_IP_V4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

_PHONE_FIELD_HINTS = ("phone", "mobile", "tel", "msisdn", "whatsapp")


def redact_sensitive_text(text: str | None) -> str:
    """Redact secrets, tokens, cookies, URL credentials, and flagged recovery hints from text."""
    if text is None:
        return ""
    if not isinstance(text, str):
        text = str(text)
    if not text:
        return ""

    result = text
    result = _URL_CREDENTIALS_RE.sub(
        rf"\1{REDACTED_PLACEHOLDER}:{REDACTED_PLACEHOLDER}@", result
    )
    result = _AUTH_HEADER_RE.sub(rf"\1{REDACTED_PLACEHOLDER}", result)
    result = _BEARER_TOKEN_RE.sub(rf"\1{REDACTED_PLACEHOLDER}", result)
    result = _COOKIE_HEADER_RE.sub(rf"\1{REDACTED_PLACEHOLDER}", result)
    result = _SESSION_COOKIE_KV_RE.sub(rf"\1{REDACTED_PLACEHOLDER}", result)
    for pattern in _API_KEY_PATTERNS:
        result = pattern.sub(REDACTED_PLACEHOLDER, result)
    result = _RECOVERY_HINT_RE.sub(rf"\1{REDACTED_PLACEHOLDER}", result)
    return result


def _is_sensitive_key(key: Any, sensitive_keys: tuple[str, ...]) -> bool:
    key_lower = str(key).lower()
    return any(sk.lower() in key_lower for sk in sensitive_keys)


def redact_dict(
    data: Any,
    sensitive_keys: tuple[str, ...] = DEFAULT_SENSITIVE_KEYS,
) -> Any:
    """Recursively redact sensitive keys and secret text without mutating the input."""
    if isinstance(data, dict):
        redacted: dict[Any, Any] = {}
        for k, v in data.items():
            if _is_sensitive_key(k, sensitive_keys):
                redacted[k] = None if v is None else REDACTED_PLACEHOLDER
            else:
                redacted[k] = redact_dict(v, sensitive_keys)
        return redacted
    if isinstance(data, list):
        return [redact_dict(item, sensitive_keys) for item in data]
    if isinstance(data, tuple):
        return tuple(redact_dict(item, sensitive_keys) for item in data)
    if isinstance(data, set):
        return {redact_dict(item, sensitive_keys) for item in data}
    if isinstance(data, str):
        return redact_sensitive_text(data)
    return data


def _mask_email(email: str) -> str:
    """Mask an email address as `a***@domain.com`."""
    match = _EMAIL_RE.fullmatch(email.strip())
    if not match:
        return _EMAIL_RE.sub(lambda m: f"{m.group(1)[0]}***@{m.group(2)}", email)
    local, domain = match.group(1), match.group(2)
    return f"{local[0]}***@{domain}"


def _mask_phone(phone: str) -> str:
    """Mask a phone number as `+***1234` (or `***1234` without leading `+`)."""
    stripped = phone.strip()
    has_plus = stripped.startswith("+")
    digits = re.sub(r"\D", "", stripped)
    if len(digits) < 4:
        return "+***" if has_plus else "***"
    prefix = "+***" if has_plus else "***"
    return f"{prefix}{digits[-4:]}"


def _mask_phone_match(match: re.Match[str]) -> str:
    candidate = match.group(1).strip()
    if _ISO_DATE_RE.fullmatch(candidate) or _IP_V4_RE.fullmatch(candidate):
        return match.group(0)
    digits = re.sub(r"\D", "", candidate)
    if not (7 <= len(digits) <= 15):
        return match.group(0)
    return _mask_phone(candidate)


def _mask_pii_recursive(
    data: Any,
    *,
    redact_emails: bool,
    redact_phones: bool,
    current_key: str = "",
) -> Any:
    if isinstance(data, dict):
        return {
            k: _mask_pii_recursive(
                v,
                redact_emails=redact_emails,
                redact_phones=redact_phones,
                current_key=str(k).lower(),
            )
            for k, v in data.items()
        }
    if isinstance(data, list):
        return [
            _mask_pii_recursive(
                item,
                redact_emails=redact_emails,
                redact_phones=redact_phones,
                current_key=current_key,
            )
            for item in data
        ]
    if isinstance(data, tuple):
        return tuple(
            _mask_pii_recursive(
                item,
                redact_emails=redact_emails,
                redact_phones=redact_phones,
                current_key=current_key,
            )
            for item in data
        )
    if isinstance(data, str):
        value = data
        if redact_emails:
            value = _EMAIL_RE.sub(lambda m: f"{m.group(1)[0]}***@{m.group(2)}", value)
        if redact_phones:
            if any(hint in current_key for hint in _PHONE_FIELD_HINTS):
                digits = re.sub(r"\D", "", value)
                if len(digits) >= 4:
                    value = _mask_phone(value)
                else:
                    value = _PHONE_RE.sub(_mask_phone_match, value)
            else:
                value = _PHONE_RE.sub(_mask_phone_match, value)
        return value
    return data


def redact_dossier_for_export(
    dossier: dict,
    redact_emails: bool = False,
    redact_phones: bool = False,
) -> dict:
    """Redact secrets from a dossier and optionally mask emails and phone numbers for export."""
    if not isinstance(dossier, dict):
        raise TypeError("dossier must be a dict")

    sanitized = redact_dict(dossier)
    if redact_emails or redact_phones:
        sanitized = _mask_pii_recursive(
            sanitized,
            redact_emails=redact_emails,
            redact_phones=redact_phones,
        )
    return sanitized
