"""Sections 020, 021 & 022: Input Validation, URL Safety & SSRF Defense.

Provides strict input validation and normalization for OSINT target types,
private/reserved IP detection (IPv4 & IPv6), outbound URL SSRF validation
with optional DNS resolution checks, and redirect chain safety enforcement.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from typing import Any
from urllib.parse import urlsplit, urlunsplit

MAX_INPUT_LENGTH = 512

# ASCII control characters: 0x00-0x1F and 0x7F
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")

_EMAIL_LOCAL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+$")
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_CVE_RE = re.compile(r"^CVE-(?:1999|20\d{2}|21\d{2})-\d{4,}$")
_HASH_HEX_RE = re.compile(r"^[0-9a-f]+$")
_HASH_LENGTHS = frozenset({32, 40, 56, 64, 96, 128})
_PHONE_SEP_RE = re.compile(r"[\s\-().]+")
_PERSON_ALLOWED_PUNCT = frozenset({" ", "-", "'", ".", ","})

_BLOCKED_HOSTNAMES = frozenset({
    "localhost",
    "169.254.169.254",
    "metadata.google.internal",
})
_BLOCKED_SUFFIXES = (".localhost", ".local", ".internal")


def _has_control_chars(value: str) -> bool:
    """Return True if value contains any ASCII control characters."""
    return bool(_CONTROL_CHAR_RE.search(value))


def _is_valid_domain_name(domain: str) -> tuple[bool, str]:
    """Validate an ASCII or IDNA-encodable domain name."""
    if not domain:
        return False, "Domain is empty"
    try:
        ascii_domain = domain.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return False, "Invalid internationalized domain name"

    if len(ascii_domain) > 253:
        return False, "Domain exceeds 253 characters"

    labels = ascii_domain.split(".")
    if len(labels) < 2:
        return False, "Domain must contain at least two labels"

    for label in labels:
        if not _DOMAIN_LABEL_RE.match(label):
            return False, f"Invalid domain label: {label!r}"

    tld = labels[-1]
    if len(tld) < 2 or tld.isdigit():
        return False, f"Invalid top-level domain: {tld!r}"

    return True, ascii_domain


def is_private_or_reserved_ip(ip_str: str) -> bool:
    """Return True if ip_str is a private, loopback, link-local, multicast,
    unspecified, or reserved IPv4/IPv6 address.

    Returns False if ip_str is not a valid IP address.
    """
    if not isinstance(ip_str, str):
        return False
    candidate = ip_str.strip()
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    if "%" in candidate:
        candidate = candidate.split("%", 1)[0]
    if not candidate:
        return False

    try:
        ip_obj = ipaddress.ip_address(candidate)
    except ValueError:
        return False

    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        mapped = ip_obj.ipv4_mapped
        if (
            mapped.is_private
            or mapped.is_loopback
            or mapped.is_link_local
            or mapped.is_multicast
            or mapped.is_unspecified
            or mapped.is_reserved
        ):
            return True

    return bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
        or ip_obj.is_reserved
    )


def validate_outbound_url(url: str, resolve_dns: bool = False) -> tuple[bool, str]:
    """Validate that an outbound URL is safe against SSRF and scheme abuse.

    Allows only http/https schemes; blocks localhost, *.local, *.internal,
    169.254.169.254, metadata.google.internal, embedded credentials, and
    private/reserved IP literals. When resolve_dns=True, resolves DNS via
    socket.getaddrinfo and rejects if any resolved IP is private/reserved.
    """
    if not isinstance(url, str) or not url.strip():
        return False, "URL is empty"
    if _has_control_chars(url):
        return False, "URL contains control characters"

    candidate = url.strip()
    if any(ch.isspace() for ch in candidate):
        return False, "URL contains whitespace"

    try:
        parsed = urlsplit(candidate)
    except ValueError as exc:
        return False, f"Invalid URL syntax: {exc}"

    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        return False, f"Disallowed URL scheme: {scheme or '<empty>'}"

    if not parsed.netloc:
        return False, "URL missing network location"

    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return False, "URL must not contain embedded credentials"

    try:
        port = parsed.port
    except ValueError:
        return False, "Invalid URL port"

    hostname = parsed.hostname
    if not hostname:
        return False, "URL missing hostname"

    host = hostname.lower().rstrip(".")
    if host in _BLOCKED_HOSTNAMES or any(host.endswith(suffix) for suffix in _BLOCKED_SUFFIXES):
        return False, f"Blocked internal or metadata hostname: {host}"

    # Check IP literal
    try:
        ipaddress.ip_address(host)
        is_ip_literal = True
    except ValueError:
        is_ip_literal = False

    if is_ip_literal:
        if is_private_or_reserved_ip(host):
            return False, f"URL host is a private or reserved IP: {host}"

    if resolve_dns and not is_ip_literal:
        target_port = port if port is not None else (443 if scheme == "https" else 80)
        try:
            addr_infos = socket.getaddrinfo(host, target_port, type=socket.SOCK_STREAM)
        except OSError as exc:
            return False, f"DNS resolution failed for {host}: {exc}"

        if not addr_infos:
            return False, f"DNS resolution returned no addresses for {host}"

        for info in addr_infos:
            sockaddr = info[4]
            if not sockaddr:
                continue
            resolved_ip = str(sockaddr[0])
            if is_private_or_reserved_ip(resolved_ip):
                return False, f"DNS resolved to private or reserved IP: {resolved_ip}"

    return True, "OK"


def check_redirect_safety(urls: list[str], max_hops: int = 3) -> tuple[bool, str]:
    """Validate a redirect URL chain against hop limits and SSRF rules.

    Enforces len(urls) <= max_hops + 1 and validate_outbound_url on every hop.
    """
    if max_hops < 0:
        return False, "max_hops must be non-negative"
    if not isinstance(urls, list) or not urls:
        return False, "Redirect chain is empty"
    if len(urls) > max_hops + 1:
        return False, f"Redirect chain length ({len(urls)}) exceeds max_hops + 1 ({max_hops + 1})"

    for idx, hop_url in enumerate(urls):
        ok, reason = validate_outbound_url(hop_url, resolve_dns=False)
        if not ok:
            return False, f"Unsafe redirect hop {idx}: {reason}"

    return True, "OK"


def _result(
    original_value: Any,
    normalized_value: str,
    target_type: str,
    valid: bool,
    reason: str | None = None,
) -> dict[str, Any]:
    return {
        "original_value": original_value,
        "normalized_value": normalized_value,
        "target_type": target_type,
        "valid": valid,
        "reason": reason,
    }


def validate_and_normalize_target(target_type: str, raw_value: str) -> dict[str, Any]:
    """Validate and normalize an OSINT target input.

    Supports: email, domain, url, ip, username, surname/person, phone, cve, hash.
    Rejects empty, control-character, and oversized (>512 chars) inputs.
    """
    norm_type = target_type.strip().lower() if isinstance(target_type, str) else ""

    if not isinstance(raw_value, str):
        return _result(raw_value, "", norm_type, False, "Input value must be a string")

    if len(raw_value) > MAX_INPUT_LENGTH:
        return _result(
            raw_value,
            "",
            norm_type,
            False,
            f"Input exceeds maximum length of {MAX_INPUT_LENGTH} characters",
        )

    if _has_control_chars(raw_value):
        return _result(raw_value, "", norm_type, False, "Input contains control characters")

    stripped = raw_value.strip()
    if not stripped:
        return _result(raw_value, "", norm_type, False, "Input value is empty")

    if not norm_type:
        return _result(raw_value, stripped, norm_type, False, "Target type is empty")

    if norm_type == "email":
        norm = stripped.lower()
        if len(norm) > 254 or any(ch.isspace() for ch in norm):
            return _result(raw_value, norm, norm_type, False, "Invalid email format")
        if norm.count("@") != 1:
            return _result(raw_value, norm, norm_type, False, "Email must contain exactly one '@'")
        local, domain = norm.split("@", 1)
        if (
            not local
            or len(local) > 64
            or local.startswith(".")
            or local.endswith(".")
            or ".." in local
            or not _EMAIL_LOCAL_RE.match(local)
        ):
            return _result(raw_value, norm, norm_type, False, "Invalid email local part")
        ok_dom, dom_or_err = _is_valid_domain_name(domain)
        if not ok_dom:
            return _result(raw_value, norm, norm_type, False, f"Invalid email domain: {dom_or_err}")
        return _result(raw_value, f"{local}@{dom_or_err}", norm_type, True, None)

    if norm_type == "domain":
        candidate = stripped.lower().rstrip(".")
        ok_dom, dom_or_err = _is_valid_domain_name(candidate)
        if not ok_dom:
            return _result(raw_value, candidate, norm_type, False, dom_or_err)
        return _result(raw_value, dom_or_err, norm_type, True, None)

    if norm_type == "url":
        if any(ch.isspace() for ch in stripped):
            return _result(raw_value, stripped, norm_type, False, "URL contains whitespace")
        try:
            parsed = urlsplit(stripped)
        except ValueError as exc:
            return _result(raw_value, stripped, norm_type, False, f"Invalid URL syntax: {exc}")
        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"}:
            return _result(raw_value, stripped, norm_type, False, "URL scheme must be http or https")
        if not parsed.netloc or not parsed.hostname:
            return _result(raw_value, stripped, norm_type, False, "URL missing valid hostname")
        try:
            _ = parsed.port
        except ValueError:
            return _result(raw_value, stripped, norm_type, False, "Invalid URL port")
        norm_url = urlunsplit((scheme, parsed.netloc.lower(), parsed.path, parsed.query, parsed.fragment))
        return _result(raw_value, norm_url, norm_type, True, None)

    if norm_type == "ip":
        candidate = stripped[1:-1] if stripped.startswith("[") and stripped.endswith("]") else stripped
        try:
            ip_obj = ipaddress.ip_address(candidate)
        except ValueError:
            return _result(raw_value, stripped, norm_type, False, "Invalid IPv4 or IPv6 address")
        return _result(raw_value, str(ip_obj), norm_type, True, None)

    if norm_type == "username":
        norm = stripped.lstrip("@")
        if not _USERNAME_RE.match(norm):
            return _result(
                raw_value,
                norm,
                norm_type,
                False,
                "Username must be 1-64 characters of letters, digits, '.', '_', or '-'",
            )
        return _result(raw_value, norm, norm_type, True, None)

    if norm_type in {"surname", "person"}:
        norm = " ".join(stripped.split())
        if len(norm) < 2:
            return _result(raw_value, norm, norm_type, False, "Name must be at least 2 characters")
        if not any(ch.isalpha() for ch in norm):
            return _result(raw_value, norm, norm_type, False, "Name must contain alphabetic characters")
        if not all(ch.isalpha() or ch in _PERSON_ALLOWED_PUNCT for ch in norm):
            return _result(raw_value, norm, norm_type, False, "Name contains disallowed characters")
        return _result(raw_value, norm, norm_type, True, None)

    if norm_type == "phone":
        compact = _PHONE_SEP_RE.sub("", stripped)
        has_plus = compact.startswith("+")
        digits = compact[1:] if has_plus else compact
        if not digits.isdigit():
            return _result(raw_value, compact, norm_type, False, "Phone number must contain only digits")
        if not (7 <= len(digits) <= 15):
            return _result(raw_value, compact, norm_type, False, "Phone number must have 7 to 15 digits")
        norm = f"+{digits}" if has_plus else digits
        return _result(raw_value, norm, norm_type, True, None)

    if norm_type == "cve":
        norm = stripped.upper()
        if not _CVE_RE.match(norm):
            return _result(raw_value, norm, norm_type, False, "Invalid CVE identifier (expected CVE-YYYY-NNNN+)")
        return _result(raw_value, norm, norm_type, True, None)

    if norm_type == "hash":
        norm = stripped.lower()
        if not _HASH_HEX_RE.match(norm) or len(norm) not in _HASH_LENGTHS:
            return _result(
                raw_value,
                norm,
                norm_type,
                False,
                "Invalid hash (expected hex digest of length 32, 40, 56, 64, 96, or 128)",
            )
        return _result(raw_value, norm, norm_type, True, None)

    return _result(raw_value, stripped, norm_type, False, f"Unsupported target_type: {norm_type}")


__all__ = [
    "MAX_INPUT_LENGTH",
    "check_redirect_safety",
    "is_private_or_reserved_ip",
    "validate_and_normalize_target",
    "validate_outbound_url",
]
