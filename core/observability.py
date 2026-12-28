"""Section 039 & 040: Error Taxonomy & Observability for KeryxOSINT.

Provides:
- Canonical ``ERROR_CATEGORIES`` taxonomy.
- ``classify_error`` for mapping exceptions, HTTP status codes, and messages.
- ``sanitize_error_message`` for redacting secrets/credentials and truncating.
- Thread-safe ``MetricsRegistry`` and module-level ``metrics_registry`` singleton.
"""

from __future__ import annotations

import json
import re
import socket
import ssl
import threading
import xml.etree.ElementTree as ET
from typing import Any

ERROR_CATEGORIES: tuple[str, ...] = (
    "timeout",
    "dns",
    "tls",
    "http",
    "parsing",
    "rate_limit",
    "policy",
    "dependency",
    "unknown",
)

_MAX_ERROR_MSG_LEN = 180

# Precompiled secret-redaction patterns
_URL_CREDS_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s@]+@)")
_AUTH_SCHEME_RE = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{6,}")
_COOKIE_RE = re.compile(r"(?i)\b(set-cookie|cookie)\s*([:=])\s*[^;\r\n]+")
_SECRET_KV_RE = re.compile(
    r"(?i)\b("
    r"api[_-]?key|apikey|access[_-]?token|auth[_-]?token|refresh[_-]?token|"
    r"secret[_-]?key|client[_-]?secret|password|passwd|pwd|token|"
    r"x-api-key|authorization"
    r")\s*([:=])\s*([^\s&;,'\"\r\n]+)"
)
_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&](?:api[_-]?key|apikey|key|token|secret|access_token|auth|password|sig|signature)=)([^&\s]+)"
)
_WHITESPACE_RE = re.compile(r"\s+")


def sanitize_error_message(msg: str | None) -> str:
    """Strip credentials, tokens, cookies, and API keys from an error message and truncate to 180 chars."""
    if not msg:
        return ""

    cleaned = str(msg)
    cleaned = _URL_CREDS_RE.sub(r"\1[REDACTED]@", cleaned)
    cleaned = _AUTH_SCHEME_RE.sub(r"\1 [REDACTED]", cleaned)
    cleaned = _COOKIE_RE.sub(r"\1\2[REDACTED]", cleaned)
    cleaned = _QUERY_SECRET_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = _SECRET_KV_RE.sub(r"\1\2[REDACTED]", cleaned)
    cleaned = _WHITESPACE_RE.sub(" ", cleaned).strip()

    if len(cleaned) > _MAX_ERROR_MSG_LEN:
        return cleaned[: _MAX_ERROR_MSG_LEN - 3] + "..."
    return cleaned


def _classify_message(msg_lower: str) -> str | None:
    """Classify a lowercased error message into an error category, or None if no match."""
    if not msg_lower:
        return None

    rate_limit_markers = (
        "rate limit",
        "rate_limit",
        "ratelimit",
        "too many requests",
        "quota exceeded",
        "throttl",
        "429",
    )
    if any(m in msg_lower for m in rate_limit_markers):
        return "rate_limit"

    timeout_markers = (
        "timed out",
        "timeout",
        "time out",
        "deadline exceeded",
        "read timed out",
        "connect timeout",
    )
    if any(m in msg_lower for m in timeout_markers):
        return "timeout"

    tls_markers = (
        "ssl",
        "tls",
        "certificate",
        "cert verify",
        "handshake",
        "x509",
    )
    if any(m in msg_lower for m in tls_markers):
        return "tls"

    dns_markers = (
        "dns",
        "name or service not known",
        "nodename nor servname",
        "getaddrinfo",
        "nxdomain",
        "no such host",
        "name resolution",
        "temporary failure in name resolution",
    )
    if any(m in msg_lower for m in dns_markers):
        return "dns"

    policy_markers = (
        "forbidden",
        "unauthorized",
        "access denied",
        "blocked",
        "cloudflare",
        "captcha",
        "turnstile",
        "waf",
        "policy",
        "robots.txt",
        "451",
        "403",
        "401",
    )
    if any(m in msg_lower for m in policy_markers):
        return "policy"

    parsing_markers = (
        "json",
        "xml",
        "parse",
        "decode",
        "unicode",
        "expecting value",
        "malformed",
        "invalid syntax",
    )
    if any(m in msg_lower for m in parsing_markers):
        return "parsing"

    dependency_markers = (
        "no module named",
        "importerror",
        "modulenotfounderror",
        "not installed",
        "missing dependency",
        "executable not found",
    )
    if any(m in msg_lower for m in dependency_markers):
        return "dependency"

    http_markers = (
        "http",
        "status code",
        "bad gateway",
        "service unavailable",
        "connection refused",
        "connection reset",
        "connection aborted",
        "remote disconnected",
        "broken pipe",
        "network is unreachable",
        "500",
        "502",
        "503",
        "404",
        "400",
    )
    if any(m in msg_lower for m in http_markers):
        return "http"

    return None


def classify_error(
    error: Exception | str | None,
    status_code: int | None = None,
) -> str:
    """Map an exception, message, and/or HTTP status code to a canonical error category."""
    msg_lower = str(error).lower() if error is not None else ""

    # 1. Explicit HTTP status codes take high priority (with rate-limit message override).
    if status_code is not None:
        if status_code == 429:
            return "rate_limit"
        if status_code in (408, 504):
            return "timeout"
        if status_code in (401, 403, 451):
            if _classify_message(msg_lower) == "rate_limit":
                return "rate_limit"
            return "policy"
        if 400 <= status_code < 600:
            msg_cat = _classify_message(msg_lower)
            if msg_cat == "rate_limit":
                return "rate_limit"
            return "http"

    # 2. Exception type inspection.
    if isinstance(error, BaseException):
        exc_name = type(error).__name__.lower()

        if isinstance(error, (TimeoutError, socket.timeout)) or "timeout" in exc_name:
            return "timeout"
        if isinstance(error, ssl.SSLError) or "ssl" in exc_name or "tls" in exc_name or "certificate" in exc_name:
            return "tls"
        if isinstance(error, (socket.gaierror, socket.herror)) or "dns" in exc_name or "nameresolution" in exc_name:
            return "dns"
        if isinstance(error, (json.JSONDecodeError, ET.ParseError, UnicodeDecodeError)):
            return "parsing"
        if "parse" in exc_name or "decode" in exc_name:
            return "parsing"
        if isinstance(error, (ImportError, ModuleNotFoundError)):
            return "dependency"
        if isinstance(error, PermissionError) or "policy" in exc_name:
            return "policy"

        # Check message content before generic HTTP/connection/value fallbacks.
        msg_cat = _classify_message(msg_lower)
        if msg_cat is not None:
            return msg_cat

        if isinstance(error, (ValueError, KeyError, TypeError)):
            return "parsing"
        if "http" in exc_name or "request" in exc_name or "connection" in exc_name:
            return "http"
        return "unknown"

    # 3. String message classification.
    msg_cat = _classify_message(msg_lower)
    if msg_cat is not None:
        return msg_cat

    return "unknown"


class MetricsRegistry:
    """Thread-safe in-memory registry for collector execution metrics."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._total_runs: int = 0
        self._success_count: int = 0
        self._empty_count: int = 0
        self._rate_limited_count: int = 0
        self._error_count: int = 0
        self._total_duration_ms: float = 0.0
        self._total_results: int = 0
        self._error_breakdown: dict[str, int] = {cat: 0 for cat in ERROR_CATEGORIES}
        self._collectors: dict[str, dict[str, Any]] = {}

    def record_collector_run(
        self,
        collector_name: str,
        duration_ms: float,
        status: str,
        result_count: int = 0,
        error_category: str | None = None,
    ) -> None:
        """Record a single collector execution in a thread-safe manner."""
        norm_status = (status or "error").strip().lower()
        safe_duration = max(0.0, float(duration_ms))
        safe_results = max(0, int(result_count))

        if norm_status in ("success", "successful", "found"):
            bucket = "success"
        elif norm_status in ("empty", "not_found"):
            bucket = "empty"
        elif norm_status in ("rate_limited", "blocked"):
            bucket = "rate_limited"
        else:
            bucket = "error"

        resolved_category: str | None = None
        if error_category is not None:
            resolved_category = error_category if error_category in ERROR_CATEGORIES else "unknown"
        elif bucket == "rate_limited":
            resolved_category = "rate_limit"
        elif bucket == "error":
            resolved_category = "unknown"

        with self._lock:
            self._total_runs += 1
            self._total_duration_ms += safe_duration
            self._total_results += safe_results

            if bucket == "success":
                self._success_count += 1
            elif bucket == "empty":
                self._empty_count += 1
            elif bucket == "rate_limited":
                self._rate_limited_count += 1
            else:
                self._error_count += 1

            if resolved_category is not None:
                self._error_breakdown[resolved_category] = (
                    self._error_breakdown.get(resolved_category, 0) + 1
                )

            col = self._collectors.get(collector_name)
            if col is None:
                col = {
                    "runs": 0,
                    "success": 0,
                    "empty": 0,
                    "rate_limited": 0,
                    "error": 0,
                    "total_duration_ms": 0.0,
                    "total_results": 0,
                }
                self._collectors[collector_name] = col

            col["runs"] += 1
            col[bucket] += 1
            col["total_duration_ms"] += safe_duration
            col["total_results"] += safe_results

    def snapshot(self) -> dict[str, Any]:
        """Return a point-in-time snapshot of all recorded collector metrics."""
        with self._lock:
            avg_duration = (
                round(self._total_duration_ms / self._total_runs, 2)
                if self._total_runs > 0
                else 0.0
            )
            collectors_summary = {}
            for name, col in self._collectors.items():
                runs = col["runs"]
                collectors_summary[name] = {
                    "runs": runs,
                    "success": col["success"],
                    "empty": col["empty"],
                    "rate_limited": col["rate_limited"],
                    "error": col["error"],
                    "avg_duration_ms": round(col["total_duration_ms"] / runs, 2) if runs > 0 else 0.0,
                    "total_results": col["total_results"],
                }

            return {
                "total_runs": self._total_runs,
                "success_count": self._success_count,
                "empty_count": self._empty_count,
                "rate_limited_count": self._rate_limited_count,
                "error_count": self._error_count,
                "avg_duration_ms": avg_duration,
                "total_results": self._total_results,
                "error_breakdown": dict(self._error_breakdown),
                "collectors": collectors_summary,
            }

    def reset(self) -> None:
        """Clear all recorded metrics (useful for testing)."""
        with self._lock:
            self._total_runs = 0
            self._success_count = 0
            self._empty_count = 0
            self._rate_limited_count = 0
            self._error_count = 0
            self._total_duration_ms = 0.0
            self._total_results = 0
            self._error_breakdown = {cat: 0 for cat in ERROR_CATEGORIES}
            self._collectors.clear()


metrics_registry = MetricsRegistry()
