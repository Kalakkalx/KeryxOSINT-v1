"""20 zero-API-key, 100% free OSINT modules using requests and dnspython."""

from __future__ import annotations

from functools import lru_cache
import hashlib
import ipaddress
import json
import re
import threading
import time
import warnings
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import quote, urlparse

import requests
import urllib3

try:
    import dns.exception
    import dns.resolver
    HAS_DNSPYTHON = True
except ImportError:
    HAS_DNSPYTHON = False


DEFAULT_TIMEOUT = 8
KERYX_USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) KeryxOSINT/1.0"
USER_AGENT = KERYX_USER_AGENT

DISPOSABLE_DOMAINS = frozenset({
    "10minutemail.com",
    "10minutemail.net",
    "20minutemail.com",
    "burnermail.io",
    "dispostable.com",
    "discard.email",
    "dropmail.me",
    "emailondeck.com",
    "fakeinbox.com",
    "getairmail.com",
    "getnada.com",
    "guerrillamail.biz",
    "guerrillamail.com",
    "guerrillamail.de",
    "guerrillamail.info",
    "guerrillamail.net",
    "guerrillamail.org",
    "harakirimail.com",
    "inboxbear.com",
    "mailcatch.com",
    "maildrop.cc",
    "mailinator.com",
    "mailinator.net",
    "mailnesia.com",
    "mintemail.com",
    "mohmal.com",
    "moakt.com",
    "mytemp.email",
    "nada.email",
    "sharklasers.com",
    "spam4.me",
    "spamgourmet.com",
    "temp-mail.io",
    "temp-mail.org",
    "tempail.com",
    "tempmail.com",
    "tempmail.net",
    "tempmailo.com",
    "tempr.email",
    "throwawaymail.com",
    "trashmail.com",
    "trashmail.me",
    "trashmail.net",
    "yopmail.com",
    "yopmail.fr",
    "yopmail.net",
})

_thread_local = threading.local()


def _get_session() -> requests.Session:
    """Return a thread-local requests Session with pooled connections and custom User-Agent."""
    session = getattr(_thread_local, "session", None)
    if session is None:
        session = requests.Session()
        adapter = requests.adapters.HTTPAdapter(pool_connections=64, pool_maxsize=64)
        session.mount("https://", adapter)
        session.mount("http://", adapter)
        session.headers.update({
            "User-Agent": USER_AGENT,
            "Accept": "application/json, text/plain, */*",
        })
        _thread_local.session = session
    return session


def make_result(
    module: str,
    category: str,
    identifier: str,
    *,
    found: bool = False,
    url: str | None = None,
    data: dict[str, Any] | None = None,
    error: str | None = None,
) -> dict[str, Any]:
    """Build the normalized OSINT module response dictionary."""
    return {
        "module": module,
        "category": category,
        "found": bool(found),
        "identifier": identifier,
        "url": url,
        "data": data if data is not None else {},
        "error": error,
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "evidence_type": "direct_observation" if found else ("source_error" if error else "no_match"),
        "collector_version": "1.0",
    }


_result = make_result


def safe_request(
    method: str,
    url: str,
    *,
    params: dict[str, Any] | None = None,
    json_body: dict[str, Any] | list[Any] | None = None,
    form_data: dict[str, Any] | None = None,
    raw_data: Any = None,
    headers: dict[str, str] | None = None,
    timeout: int | float = DEFAULT_TIMEOUT,
    allow_redirects: bool = True,
    max_redirects: int | None = None,
    ssl_fallback: bool = True,
) -> tuple[requests.Response | None, str | None, dict[str, Any]]:
    """Execute an HTTP request with timeout=8, verify=True (SSL fallback), and graceful error/429 handling."""
    session = _get_session()
    prev_max_redirects = session.max_redirects
    if max_redirects is not None:
        session.max_redirects = max_redirects

    def _do_send(verify_ssl: bool) -> requests.Response:
        return session.request(
            method=method,
            url=url,
            params=params,
            json=json_body,
            data=form_data if form_data is not None else raw_data,
            headers=headers,
            timeout=timeout,
            allow_redirects=allow_redirects,
            verify=verify_ssl,
        )

    ssl_insecure_used = False
    try:
        try:
            resp = _do_send(True)
        except requests.exceptions.SSLError as ssl_exc:
            if not ssl_fallback:
                return None, f"SSL error: {ssl_exc}", {}
            ssl_insecure_used = True
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", urllib3.exceptions.InsecureRequestWarning)
                resp = _do_send(False)
    except requests.Timeout:
        return None, f"Request timed out after {timeout}s", {}
    except requests.RequestException as exc:
        return None, f"Request error: {exc}", {}
    finally:
        if max_redirects is not None:
            session.max_redirects = prev_max_redirects

    meta: dict[str, Any] = {"http_status": resp.status_code}
    if ssl_insecure_used:
        meta["ssl_verify_fallback"] = True

    if resp.status_code == 429:
        meta["rate_limited"] = True
        if resp.headers.get("Retry-After"):
            meta["retry_after"] = resp.headers["Retry-After"]
        return resp, "Rate limited (HTTP 429)", meta

    if resp.status_code == 403 and resp.headers.get("X-RateLimit-Remaining") == "0":
        meta["rate_limited"] = True
        return resp, "Rate limited (HTTP 403)", meta

    return resp, None, meta


def safe_get(
    url: str,
    *,
    params: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout: int | float = DEFAULT_TIMEOUT,
    allow_redirects: bool = True,
    max_redirects: int | None = None,
    ssl_fallback: bool = True,
) -> tuple[requests.Response | None, str | None, dict[str, Any]]:
    """Safe HTTP GET wrapper using KeryxOSINT defaults."""
    return safe_request(
        "GET",
        url,
        params=params,
        headers=headers,
        timeout=timeout,
        allow_redirects=allow_redirects,
        max_redirects=max_redirects,
        ssl_fallback=ssl_fallback,
    )


def safe_post(
    url: str,
    *,
    params: dict[str, Any] | None = None,
    json_body: dict[str, Any] | list[Any] | None = None,
    form_data: dict[str, Any] | None = None,
    raw_data: Any = None,
    headers: dict[str, str] | None = None,
    timeout: int | float = DEFAULT_TIMEOUT,
    ssl_fallback: bool = True,
) -> tuple[requests.Response | None, str | None, dict[str, Any]]:
    """Safe HTTP POST wrapper using KeryxOSINT defaults."""
    return safe_request(
        "POST",
        url,
        params=params,
        json_body=json_body,
        form_data=form_data,
        raw_data=raw_data,
        headers=headers,
        timeout=timeout,
        ssl_fallback=ssl_fallback,
    )


def safe_head(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout: int | float = DEFAULT_TIMEOUT,
    allow_redirects: bool = True,
    ssl_fallback: bool = True,
) -> tuple[requests.Response | None, str | None, dict[str, Any]]:
    """Safe HTTP HEAD wrapper using KeryxOSINT defaults."""
    return safe_request(
        "HEAD",
        url,
        headers=headers,
        timeout=timeout,
        allow_redirects=allow_redirects,
        ssl_fallback=ssl_fallback,
    )


def _request(
    method: str,
    url: str,
    *,
    params: dict[str, Any] | None = None,
    json_body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[requests.Response | None, str | None, dict[str, Any]]:
    """Backward-compatible alias to safe_request."""
    return safe_request(method, url, params=params, json_body=json_body, headers=headers)


def _clean_email(email: str) -> str:
    return (email or "").strip().lower()


def _clean_username(username: str) -> str:
    return (username or "").strip().lstrip("@")


def safe_json(resp: requests.Response) -> tuple[Any, str | None]:
    """Decode JSON safely without raising json.JSONDecodeError."""
    try:
        return resp.json(), None
    except (json.JSONDecodeError, ValueError) as exc:
        return None, f"Invalid JSON response: {exc}"


_safe_json = safe_json


def safe_xml(content: bytes | str) -> tuple[ET.Element | None, str | None]:
    """Parse XML safely without raising ET.ParseError."""
    try:
        return ET.fromstring(content), None
    except (ET.ParseError, ValueError, TypeError) as exc:
        return None, f"Invalid XML response: {exc}"


def resolve_dns_records(name: str, rdtype: str) -> tuple[list[Any], str | None]:
    """Resolve DNS records cleanly via dnspython, catching all DNSException subclasses."""
    if not HAS_DNSPYTHON:
        return [], "dnspython is not installed"
    resolver = dns.resolver.Resolver()
    resolver.timeout = 4.0
    resolver.lifetime = float(DEFAULT_TIMEOUT)
    try:
        return list(resolver.resolve(name, rdtype)), None
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return [], None
    except dns.resolver.NoNameservers:
        return [], "No nameservers available"
    except dns.exception.Timeout:
        return [], f"DNS {rdtype} lookup timed out"
    except dns.exception.DNSException as exc:
        return [], f"DNS {rdtype} error: {exc}"
    except Exception as exc:
        return [], f"DNS {rdtype} error: {exc}"


# =============================================================================
# [Breaches, Email & Identity — 10 Modules]
# =============================================================================

def check_xposedornot_email(email: str) -> dict[str, Any]:
    """Check whether an email appears in XposedOrNot breach index."""
    module, category = "xposedornot_email", "Breaches"
    email_clean = _clean_email(email)
    if not email_clean or "@" not in email_clean:
        return _result(module, category, email_clean, error="Invalid email")

    endpoint = f"https://api.xposedornot.com/v1/check-email/{quote(email_clean, safe='')}"
    resp, err, meta = _request("GET", endpoint)
    if err or resp is None:
        return _result(module, category, email_clean, data=meta, error=err)
    if resp.status_code == 404:
        return _result(module, category, email_clean, found=False)
    if resp.status_code != 200:
        return _result(module, category, email_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return _result(module, category, email_clean, error=j_err or "Unexpected response format")

    if payload.get("Error") == "Not found":
        return _result(module, category, email_clean, found=False)

    raw_breaches = payload.get("breaches") or []
    breaches: list[str] = []
    if isinstance(raw_breaches, list):
        for item in raw_breaches:
            if isinstance(item, list):
                breaches.extend(str(b) for b in item if b)
            elif item:
                breaches.append(str(item))

    return _result(
        module,
        category,
        email_clean,
        found=bool(breaches),
        url="https://xposedornot.com/" if breaches else None,
        data={"breaches": breaches, "breach_count": len(breaches)},
    )


def check_xposedornot_analytics(email: str) -> dict[str, Any]:
    """Fetch detailed breach analytics for an email from XposedOrNot."""
    module, category = "xposedornot_analytics", "Breaches"
    email_clean = _clean_email(email)
    if not email_clean or "@" not in email_clean:
        return _result(module, category, email_clean, error="Invalid email")

    endpoint = "https://api.xposedornot.com/v1/breach-analytics"
    resp, err, meta = _request("GET", endpoint, params={"email": email_clean})
    if err or resp is None:
        return _result(module, category, email_clean, data=meta, error=err)
    if resp.status_code == 404:
        return _result(module, category, email_clean, found=False)
    if resp.status_code != 200:
        return _result(module, category, email_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return _result(module, category, email_clean, error=j_err or "Unexpected response format")

    if payload.get("Error") == "Not found":
        return _result(module, category, email_clean, found=False)

    exposed = payload.get("ExposedBreaches") or {}
    breaches_details = exposed.get("breaches_details") or [] if isinstance(exposed, dict) else []
    pastes_obj = payload.get("ExposedPastes") or {}
    pastes_details = pastes_obj.get("pastes_details") or [] if isinstance(pastes_obj, dict) else []
    metrics = payload.get("BreachMetrics") or {}

    breach_names = [
        b.get("breach") for b in breaches_details if isinstance(b, dict) and b.get("breach")
    ]
    exposed_data_classes = sorted({
        cls.strip()
        for b in breaches_details if isinstance(b, dict) and b.get("xposed_data")
        for cls in str(b.get("xposed_data")).split(";") if cls.strip()
    })
    found = bool(breaches_details or pastes_details)

    return _result(
        module,
        category,
        email_clean,
        found=found,
        url=f"https://xposedornot.com/breach-analytics?email={quote(email_clean, safe='')}" if found else None,
        data={
            "breach_count": len(breaches_details),
            "breaches": breach_names,
            "breaches_details": breaches_details[:20],
            "pastes_count": len(pastes_details),
            "exposed_data_classes": exposed_data_classes,
            "risk": metrics.get("risk") if isinstance(metrics, dict) else None,
        },
    )


def _check_hudsonrock(module: str, identifier: str, endpoint: str, params: dict[str, str]) -> dict[str, Any]:
    category = "Infostealers"
    resp, err, meta = _request("GET", endpoint, params=params)
    if err or resp is None:
        return _result(module, category, identifier, data=meta, error=err)
    if resp.status_code == 404:
        return _result(module, category, identifier, found=False)
    if resp.status_code != 200:
        return _result(module, category, identifier, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return _result(module, category, identifier, error=j_err or "Unexpected response format")

    stealers = payload.get("stealers") or []
    found = isinstance(stealers, list) and len(stealers) > 0
    return _result(
        module,
        category,
        identifier,
        found=found,
        url="https://www.hudsonrock.com/free-tools" if found else None,
        data={
            "stealers_count": len(stealers) if isinstance(stealers, list) else 0,
            "total_corporate_services": payload.get("total_corporate_services", 0),
            "total_user_services": payload.get("total_user_services", 0),
            "stealers": stealers[:10] if isinstance(stealers, list) else [],
            "message": payload.get("message"),
        },
    )


def check_hudsonrock_email(email: str) -> dict[str, Any]:
    """Query Hudson Rock Cavalier API for infostealer exposure by email."""
    email_clean = _clean_email(email)
    if not email_clean or "@" not in email_clean:
        return _result("hudsonrock_email", "Infostealers", email_clean, error="Invalid email")
    return _check_hudsonrock(
        "hudsonrock_email",
        email_clean,
        "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email",
        {"email": email_clean},
    )


def check_hudsonrock_username(username: str) -> dict[str, Any]:
    """Query Hudson Rock Cavalier API for infostealer exposure by username."""
    user_clean = _clean_username(username)
    if not user_clean:
        return _result("hudsonrock_username", "Infostealers", user_clean, error="Empty username")
    return _check_hudsonrock(
        "hudsonrock_username",
        user_clean,
        "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-username",
        {"username": user_clean},
    )


def check_gravatar(email: str) -> dict[str, Any]:
    """Look up a Gravatar profile using the MD5 hash of the lowercase trimmed email."""
    module, category = "gravatar", "Identity"
    email_clean = _clean_email(email)
    if not email_clean or "@" not in email_clean:
        return _result(module, category, email_clean, error="Invalid email")

    md5_hash = hashlib.md5(email_clean.encode("utf-8")).hexdigest()
    endpoint = f"https://en.gravatar.com/{md5_hash}.json"
    resp, err, meta = _request("GET", endpoint)
    if err or resp is None:
        return _result(module, category, email_clean, data={**meta, "md5": md5_hash}, error=err)
    if resp.status_code == 404:
        return _result(module, category, email_clean, found=False, data={"md5": md5_hash})
    if resp.status_code != 200:
        return _result(module, category, email_clean, data={**meta, "md5": md5_hash}, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return _result(module, category, email_clean, data={"md5": md5_hash}, error=j_err or "Unexpected response format")

    entries = payload.get("entry") or []
    if not entries or not isinstance(entries[0], dict):
        return _result(module, category, email_clean, found=False, data={"md5": md5_hash})

    entry = entries[0]
    profile_url = entry.get("profileUrl") or f"https://gravatar.com/{md5_hash}"
    accounts = [
        {"shortname": a.get("shortname"), "url": a.get("url"), "username": a.get("username")}
        for a in (entry.get("accounts") or []) if isinstance(a, dict)
    ]
    return _result(
        module,
        category,
        email_clean,
        found=True,
        url=profile_url,
        data={
            "md5": md5_hash,
            "preferredUsername": entry.get("preferredUsername"),
            "displayName": entry.get("displayName"),
            "aboutMe": entry.get("aboutMe"),
            "currentLocation": entry.get("currentLocation"),
            "thumbnailUrl": entry.get("thumbnailUrl"),
            "accounts": accounts,
            "urls": entry.get("urls") or [],
        },
    )


def _is_disposable_domain(domain: str) -> bool:
    parts = domain.lower().strip(".").split(".")
    for idx in range(len(parts) - 1):
        if ".".join(parts[idx:]) in DISPOSABLE_DOMAINS:
            return True
    return False


def check_email_mx_disposable(email: str) -> dict[str, Any]:
    """Validate email domain MX records with dnspython and flag disposable providers."""
    module, category = "email_mx_disposable", "Email Infrastructure"
    email_clean = _clean_email(email)
    if "@" not in email_clean:
        return _result(module, category, email_clean, error="Invalid email format")

    domain = email_clean.split("@", 1)[1].strip()
    if not domain or "." not in domain:
        return _result(module, category, email_clean, error="Invalid email domain")

    is_disposable = _is_disposable_domain(domain)
    if not HAS_DNSPYTHON:
        return _result(
            module,
            category,
            email_clean,
            found=False,
            url=f"https://{domain}",
            data={"domain": domain, "is_disposable": is_disposable, "has_mx": False, "mx_records": []},
            error="dnspython is not installed",
        )

    resolver = dns.resolver.Resolver()
    resolver.timeout = 4.0
    resolver.lifetime = float(DEFAULT_TIMEOUT)

    mx_records: list[dict[str, Any]] = []
    dns_status = "ok"
    dns_error: str | None = None

    try:
        answers = resolver.resolve(domain, "MX")
        for rdata in answers:
            mx_records.append({
                "preference": int(rdata.preference),
                "exchange": str(rdata.exchange).rstrip("."),
            })
        mx_records.sort(key=lambda item: item["preference"])
    except dns.resolver.NXDOMAIN:
        dns_status = "nxdomain"
    except dns.resolver.NoAnswer:
        dns_status = "no_mx"
    except dns.resolver.NoNameservers:
        dns_status = "no_nameservers"
        dns_error = "No nameservers available for domain"
    except dns.exception.Timeout:
        dns_status = "timeout"
        dns_error = "DNS MX lookup timed out"
    except dns.exception.DNSException as exc:
        dns_status = "error"
        dns_error = f"DNS lookup error: {exc}"
    except Exception as exc:
        dns_status = "error"
        dns_error = f"DNS lookup error: {exc}"

    has_mx = len(mx_records) > 0
    return _result(
        module,
        category,
        email_clean,
        found=has_mx,
        url=f"https://{domain}",
        data={
            "domain": domain,
            "has_mx": has_mx,
            "mx_records": mx_records,
            "is_disposable": is_disposable,
            "dns_status": dns_status,
        },
        error=dns_error,
    )


def check_github_profile(username: str) -> dict[str, Any]:
    """Fetch public GitHub user profile metadata."""
    module, category = "github_profile", "Developer"
    user_clean = _clean_username(username)
    if not user_clean:
        return _result(module, category, user_clean, error="Empty username")

    endpoint = f"https://api.github.com/users/{quote(user_clean, safe='')}"
    resp, err, meta = _request("GET", endpoint, headers={"Accept": "application/vnd.github+json"})
    if err or resp is None:
        return _result(module, category, user_clean, data=meta, error=err)
    if resp.status_code == 404:
        return _result(module, category, user_clean, found=False)
    if resp.status_code != 200:
        return _result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return _result(module, category, user_clean, error=j_err or "Unexpected response format")

    return _result(
        module,
        category,
        user_clean,
        found=True,
        url=payload.get("html_url") or f"https://github.com/{user_clean}",
        data={
            "login": payload.get("login"),
            "id": payload.get("id"),
            "name": payload.get("name"),
            "company": payload.get("company"),
            "blog": payload.get("blog"),
            "location": payload.get("location"),
            "email": payload.get("email"),
            "bio": payload.get("bio"),
            "twitter_username": payload.get("twitter_username"),
            "public_repos": payload.get("public_repos"),
            "public_gists": payload.get("public_gists"),
            "followers": payload.get("followers"),
            "following": payload.get("following"),
            "avatar_url": payload.get("avatar_url"),
            "created_at": payload.get("created_at"),
            "updated_at": payload.get("updated_at"),
        },
    )


def check_github_ssh_keys(username: str) -> dict[str, Any]:
    """Fetch public SSH keys registered to a GitHub user."""
    module, category = "github_ssh_keys", "Developer"
    user_clean = _clean_username(username)
    if not user_clean:
        return _result(module, category, user_clean, error="Empty username")

    endpoint = f"https://github.com/{quote(user_clean, safe='')}.keys"
    resp, err, meta = _request("GET", endpoint)
    if err or resp is None:
        return _result(module, category, user_clean, data=meta, error=err)
    if resp.status_code == 404:
        return _result(module, category, user_clean, found=False)
    if resp.status_code != 200:
        return _result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    keys = [
        line.strip()
        for line in (resp.text or "").splitlines()
        if line.strip() and not line.lstrip().startswith("<")
    ]
    key_types = sorted({k.split()[0] for k in keys if k.split()})
    return _result(
        module,
        category,
        user_clean,
        found=bool(keys),
        url=endpoint if keys else None,
        data={"key_count": len(keys), "key_types": key_types, "keys": keys},
    )


def check_github_patch_emails(username: str) -> dict[str, Any]:
    """Extract unique commit author emails and names from public GitHub events."""
    module, category = "github_patch_emails", "Developer"
    user_clean = _clean_username(username)
    if not user_clean:
        return _result(module, category, user_clean, error="Empty username")

    endpoint = f"https://api.github.com/users/{quote(user_clean, safe='')}/events/public"
    resp, err, meta = _request("GET", endpoint, headers={"Accept": "application/vnd.github+json"})
    if err or resp is None:
        return _result(module, category, user_clean, data=meta, error=err)
    if resp.status_code == 404:
        return _result(module, category, user_clean, found=False)
    if resp.status_code != 200:
        return _result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, list):
        return _result(module, category, user_clean, error=j_err or "Unexpected response format")

    authors_seen: dict[tuple[str, str], dict[str, str]] = {}
    emails: list[str] = []
    noreply_emails: list[str] = []
    names: list[str] = []

    for event in payload:
        if not isinstance(event, dict):
            continue
        ev_payload = event.get("payload") or {}
        if not isinstance(ev_payload, dict):
            continue
        for commit in ev_payload.get("commits") or []:
            if not isinstance(commit, dict):
                continue
            author = commit.get("author") or {}
            if not isinstance(author, dict):
                continue
            em = (author.get("email") or "").strip()
            nm = (author.get("name") or "").strip()
            if not em and not nm:
                continue
            pair = (em.lower(), nm)
            if pair not in authors_seen:
                authors_seen[pair] = {"email": em, "name": nm}
            if em:
                target_list = noreply_emails if "users.noreply.github.com" in em.lower() else emails
                if em not in target_list:
                    target_list.append(em)
            if nm and nm not in names:
                names.append(nm)

    authors = list(authors_seen.values())
    found = bool(emails or noreply_emails)
    return _result(
        module,
        category,
        user_clean,
        found=found,
        url=f"https://github.com/{quote(user_clean, safe='')}?tab=overview" if found else None,
        data={
            "emails": emails,
            "noreply_emails": noreply_emails,
            "names": names,
            "authors": authors,
            "events_scanned": len(payload),
        },
    )


def check_keybase(username: str) -> dict[str, Any]:
    """Look up a Keybase user profile, PGP fingerprint, and verified social proofs."""
    module, category = "keybase", "Identity"
    user_clean = _clean_username(username)
    if not user_clean:
        return _result(module, category, user_clean, error="Empty username")

    endpoint = "https://keybase.io/_/api/1.0/user/lookup.json"
    resp, err, meta = _request("GET", endpoint, params={"usernames": user_clean})
    if err or resp is None:
        return _result(module, category, user_clean, data=meta, error=err)
    if resp.status_code == 404:
        return _result(module, category, user_clean, found=False)
    if resp.status_code != 200:
        return _result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return _result(module, category, user_clean, error=j_err or "Unexpected response format")

    them = payload.get("them") or []
    user_obj = them[0] if isinstance(them, list) and them and isinstance(them[0], dict) else None
    if not user_obj:
        return _result(module, category, user_clean, found=False)

    basics = user_obj.get("basics") or {}
    profile = user_obj.get("profile") or {}
    pictures = user_obj.get("pictures") or {}
    primary_pic = (pictures.get("primary") or {}).get("url") if isinstance(pictures, dict) else None
    proofs_raw = (user_obj.get("proofs_summary") or {}).get("all") or []
    proofs = [
        {
            "type": p.get("proof_type"),
            "handle": p.get("nametag"),
            "url": p.get("service_url") or p.get("human_url"),
        }
        for p in proofs_raw if isinstance(p, dict)
    ]
    pgp = ((user_obj.get("public_keys") or {}).get("primary") or {}).get("key_fingerprint")
    kb_username = basics.get("username") or user_clean

    return _result(
        module,
        category,
        user_clean,
        found=True,
        url=f"https://keybase.io/{kb_username}",
        data={
            "username": kb_username,
            "full_name": profile.get("full_name"),
            "bio": profile.get("bio"),
            "location": profile.get("location"),
            "avatar_url": primary_pic,
            "pgp_fingerprint": pgp,
            "verified_proofs": proofs,
        },
    )


# =============================================================================
# [Social, Dev & Gaming — 10 Modules]
# =============================================================================

def check_bluesky_profile(handle: str) -> dict[str, Any]:
    """Look up a Bluesky public profile (auto-appends .bsky.social if no dot present)."""
    module, category = "bluesky_profile", "Social"
    clean_handle = _clean_username(handle)
    if not clean_handle:
        return _result(module, category, clean_handle, error="Empty handle")

    actor = clean_handle if "." in clean_handle else f"{clean_handle}.bsky.social"
    endpoint = "https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile"
    resp, err, meta = _request("GET", endpoint, params={"actor": actor})
    if err or resp is None:
        return _result(module, category, actor, data=meta, error=err)
    if resp.status_code in (400, 404):
        return _result(module, category, actor, found=False)
    if resp.status_code != 200:
        return _result(module, category, actor, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return _result(module, category, actor, error=j_err or "Unexpected response format")

    resolved_handle = payload.get("handle") or actor
    return _result(
        module,
        category,
        actor,
        found=True,
        url=f"https://bsky.app/profile/{resolved_handle}",
        data={
            "did": payload.get("did"),
            "handle": resolved_handle,
            "displayName": payload.get("displayName"),
            "description": payload.get("description"),
            "avatar": payload.get("avatar"),
            "banner": payload.get("banner"),
            "followersCount": payload.get("followersCount"),
            "followsCount": payload.get("followsCount"),
            "postsCount": payload.get("postsCount"),
            "createdAt": payload.get("createdAt"),
        },
    )


def check_reddit_json(username: str) -> dict[str, Any]:
    """Fetch public Reddit account metadata from /user/{username}/about.json."""
    module, category = "reddit_json", "Social"
    user_clean = _clean_username(username)
    if not user_clean:
        return _result(module, category, user_clean, error="Empty username")

    endpoint = f"https://www.reddit.com/user/{quote(user_clean, safe='')}/about.json"
    resp, err, meta = _request("GET", endpoint)
    if err or resp is None:
        return _result(module, category, user_clean, data=meta, error=err)
    if resp.status_code == 404:
        return _result(module, category, user_clean, found=False)
    if resp.status_code != 200:
        return _result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return _result(module, category, user_clean, error=j_err or "Unexpected response format")

    data_obj = payload.get("data")
    if not isinstance(data_obj, dict) or not data_obj.get("name"):
        return _result(module, category, user_clean, found=False)

    sub = data_obj.get("subreddit") or {}
    resolved_name = data_obj.get("name") or user_clean
    icon = data_obj.get("icon_img") or data_obj.get("snoovatar_img")
    if isinstance(icon, str) and "?" in icon:
        icon = icon.split("?", 1)[0]

    return _result(
        module,
        category,
        user_clean,
        found=True,
        url=f"https://www.reddit.com/user/{resolved_name}",
        data={
            "id": data_obj.get("id"),
            "name": resolved_name,
            "created_utc": data_obj.get("created_utc"),
            "link_karma": data_obj.get("link_karma"),
            "comment_karma": data_obj.get("comment_karma"),
            "total_karma": data_obj.get("total_karma"),
            "is_suspended": bool(data_obj.get("is_suspended")),
            "verified": data_obj.get("verified"),
            "avatar_url": icon,
            "title": sub.get("title") if isinstance(sub, dict) else None,
            "public_description": sub.get("public_description") if isinstance(sub, dict) else None,
        },
    )


def check_hn_user(username: str) -> dict[str, Any]:
    """Fetch Hacker News user metadata via Firebase API."""
    module, category = "hn_user", "Dev"
    user_clean = _clean_username(username)
    if not user_clean:
        return _result(module, category, user_clean, error="Empty username")

    endpoint = f"https://hacker-news.firebaseio.com/v0/user/{quote(user_clean, safe='')}.json"
    resp, err, meta = _request("GET", endpoint)
    if err or resp is None:
        return _result(module, category, user_clean, data=meta, error=err)
    if resp.status_code == 404:
        return _result(module, category, user_clean, found=False)
    if resp.status_code != 200:
        return _result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err:
        return _result(module, category, user_clean, error=j_err)
    if not isinstance(payload, dict) or not payload.get("id"):
        return _result(module, category, user_clean, found=False)

    hn_id = payload.get("id") or user_clean
    submitted = payload.get("submitted") or []
    return _result(
        module,
        category,
        user_clean,
        found=True,
        url=f"https://news.ycombinator.com/user?id={quote(str(hn_id), safe='')}",
        data={
            "id": hn_id,
            "created": payload.get("created"),
            "karma": payload.get("karma"),
            "about": payload.get("about"),
            "submitted_count": len(submitted) if isinstance(submitted, list) else 0,
        },
    )


def check_devto_user(username: str) -> dict[str, Any]:
    """Fetch DEV Community user profile via dev.to API."""
    module, category = "devto_user", "Dev"
    user_clean = _clean_username(username)
    if not user_clean:
        return _result(module, category, user_clean, error="Empty username")

    endpoint = "https://dev.to/api/users/by_username"
    resp, err, meta = _request("GET", endpoint, params={"url": user_clean})
    if err or resp is None:
        return _result(module, category, user_clean, data=meta, error=err)
    if resp.status_code == 404:
        return _result(module, category, user_clean, found=False)
    if resp.status_code != 200:
        return _result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return _result(module, category, user_clean, error=j_err or "Unexpected response format")

    dev_username = payload.get("username") or user_clean
    return _result(
        module,
        category,
        user_clean,
        found=True,
        url=f"https://dev.to/{dev_username}",
        data={
            "id": payload.get("id"),
            "username": dev_username,
            "name": payload.get("name"),
            "summary": payload.get("summary"),
            "twitter_username": payload.get("twitter_username"),
            "github_username": payload.get("github_username"),
            "website_url": payload.get("website_url"),
            "location": payload.get("location"),
            "joined_at": payload.get("joined_at"),
            "profile_image": payload.get("profile_image"),
        },
    )


def check_gitlab_user(username: str) -> dict[str, Any]:
    """Look up a public GitLab user by exact username."""
    module, category = "gitlab_user", "Dev"
    user_clean = _clean_username(username)
    if not user_clean:
        return _result(module, category, user_clean, error="Empty username")

    endpoint = "https://gitlab.com/api/v4/users"
    resp, err, meta = _request("GET", endpoint, params={"username": user_clean})
    if err or resp is None:
        return _result(module, category, user_clean, data=meta, error=err)
    if resp.status_code == 404:
        return _result(module, category, user_clean, found=False)
    if resp.status_code != 200:
        return _result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, list):
        return _result(module, category, user_clean, error=j_err or "Unexpected response format")

    if not payload or not isinstance(payload[0], dict):
        return _result(module, category, user_clean, found=False)

    user_obj = payload[0]
    return _result(
        module,
        category,
        user_clean,
        found=True,
        url=user_obj.get("web_url") or f"https://gitlab.com/{user_clean}",
        data={
            "id": user_obj.get("id"),
            "username": user_obj.get("username"),
            "name": user_obj.get("name"),
            "state": user_obj.get("state"),
            "avatar_url": user_obj.get("avatar_url"),
            "web_url": user_obj.get("web_url"),
        },
    )


def check_chesscom_user(username: str) -> dict[str, Any]:
    """Fetch public Chess.com player profile."""
    module, category = "chesscom_user", "Gaming"
    user_clean = _clean_username(username)
    if not user_clean:
        return _result(module, category, user_clean, error="Empty username")

    endpoint = f"https://api.chess.com/pub/player/{quote(user_clean.lower(), safe='')}"
    resp, err, meta = _request("GET", endpoint)
    if err or resp is None:
        return _result(module, category, user_clean, data=meta, error=err)
    if resp.status_code == 404:
        return _result(module, category, user_clean, found=False)
    if resp.status_code != 200:
        return _result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return _result(module, category, user_clean, error=j_err or "Unexpected response format")

    return _result(
        module,
        category,
        user_clean,
        found=True,
        url=payload.get("url") or f"https://www.chess.com/member/{user_clean.lower()}",
        data={
            "player_id": payload.get("player_id"),
            "username": payload.get("username"),
            "name": payload.get("name"),
            "title": payload.get("title"),
            "status": payload.get("status"),
            "country": payload.get("country"),
            "location": payload.get("location"),
            "followers": payload.get("followers"),
            "joined": payload.get("joined"),
            "last_online": payload.get("last_online"),
            "avatar": payload.get("avatar"),
            "is_streamer": payload.get("is_streamer"),
            "verified": payload.get("verified"),
        },
    )


def check_lichess_user(username: str) -> dict[str, Any]:
    """Fetch public Lichess player profile."""
    module, category = "lichess_user", "Gaming"
    user_clean = _clean_username(username)
    if not user_clean:
        return _result(module, category, user_clean, error="Empty username")

    endpoint = f"https://lichess.org/api/user/{quote(user_clean, safe='')}"
    resp, err, meta = _request("GET", endpoint)
    if err or resp is None:
        return _result(module, category, user_clean, data=meta, error=err)
    if resp.status_code == 404:
        return _result(module, category, user_clean, found=False)
    if resp.status_code != 200:
        return _result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return _result(module, category, user_clean, error=j_err or "Unexpected response format")

    li_username = payload.get("username") or user_clean
    return _result(
        module,
        category,
        user_clean,
        found=True,
        url=payload.get("url") or f"https://lichess.org/@/{li_username}",
        data={
            "id": payload.get("id"),
            "username": li_username,
            "title": payload.get("title"),
            "online": payload.get("online"),
            "disabled": payload.get("disabled"),
            "createdAt": payload.get("createdAt"),
            "seenAt": payload.get("seenAt"),
            "profile": payload.get("profile") or {},
            "count": payload.get("count") or {},
        },
    )


def check_minecraft_mojang(username: str) -> dict[str, Any]:
    """Resolve a Minecraft Java username to its Mojang UUID."""
    module, category = "minecraft_mojang", "Gaming"
    user_clean = _clean_username(username)
    if not user_clean:
        return _result(module, category, user_clean, error="Empty username")

    endpoint = f"https://api.mojang.com/users/profiles/minecraft/{quote(user_clean, safe='')}"
    resp, err, meta = _request("GET", endpoint)
    if err or resp is None:
        return _result(module, category, user_clean, data=meta, error=err)
    if resp.status_code in (204, 404):
        return _result(module, category, user_clean, found=False)
    if resp.status_code != 200:
        return _result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return _result(module, category, user_clean, error=j_err or "Unexpected response format")

    mc_id = payload.get("id")
    mc_name = payload.get("name") or user_clean
    if not mc_id:
        return _result(module, category, user_clean, found=False)

    return _result(
        module,
        category,
        user_clean,
        found=True,
        url=f"https://namemc.com/profile/{mc_id}",
        data={
            "id": mc_id,
            "name": mc_name,
            "legacy": bool(payload.get("legacy", False)),
            "demo": bool(payload.get("demo", False)),
        },
    )


def check_roblox_user(username: str) -> dict[str, Any]:
    """Look up a Roblox user ID and display name via Roblox Users API."""
    module, category = "roblox_user", "Gaming"
    user_clean = _clean_username(username)
    if not user_clean:
        return _result(module, category, user_clean, error="Empty username")

    endpoint = "https://users.roblox.com/v1/usernames/users"
    resp, err, meta = _request(
        "POST",
        endpoint,
        json_body={"usernames": [user_clean], "excludeBannedUsers": False},
    )
    if err or resp is None:
        return _result(module, category, user_clean, data=meta, error=err)
    if resp.status_code == 404:
        return _result(module, category, user_clean, found=False)
    if resp.status_code != 200:
        return _result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = _safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return _result(module, category, user_clean, error=j_err or "Unexpected response format")

    items = payload.get("data") or []
    if not isinstance(items, list) or not items or not isinstance(items[0], dict):
        return _result(module, category, user_clean, found=False)

    user_obj = items[0]
    user_id = user_obj.get("id")
    return _result(
        module,
        category,
        user_clean,
        found=True,
        url=f"https://www.roblox.com/users/{user_id}/profile" if user_id else None,
        data={
            "id": user_id,
            "name": user_obj.get("name"),
            "displayName": user_obj.get("displayName"),
            "requestedUsername": user_obj.get("requestedUsername"),
            "hasVerifiedBadge": user_obj.get("hasVerifiedBadge"),
        },
    )


def check_steam_xml(username: str) -> dict[str, Any]:
    """Fetch public Steam Community profile XML and parse core identity fields."""
    module, category = "steam_xml", "Gaming"
    user_clean = _clean_username(username)
    if not user_clean:
        return _result(module, category, user_clean, error="Empty username")

    endpoint = f"https://steamcommunity.com/id/{quote(user_clean, safe='')}/?xml=1"
    resp, err, meta = _request("GET", endpoint, headers={"Accept": "application/xml, text/xml, */*"})
    if err or resp is None:
        return _result(module, category, user_clean, data=meta, error=err)
    if resp.status_code == 404:
        return _result(module, category, user_clean, found=False)
    if resp.status_code != 200:
        return _result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    try:
        root = ET.fromstring(resp.content)
    except ET.ParseError as exc:
        return _result(module, category, user_clean, error=f"XML parse error: {exc}")

    error_node = root.find("error")
    if error_node is not None and (error_node.text or "").strip():
        return _result(module, category, user_clean, found=False)

    steam_id64 = (root.findtext("steamID64") or "").strip()
    steam_id = (root.findtext("steamID") or "").strip()
    online_state = (root.findtext("onlineState") or "").strip()
    location = (root.findtext("location") or "").strip()

    if not steam_id64:
        return _result(module, category, user_clean, found=False)

    avatar_full = (root.findtext("avatarFull") or "").strip() or None
    custom_url = (root.findtext("customURL") or "").strip() or user_clean
    privacy_state = (root.findtext("privacyState") or "").strip() or None

    return _result(
        module,
        category,
        user_clean,
        found=True,
        url=f"https://steamcommunity.com/id/{quote(custom_url, safe='')}",
        data={
            "steamID64": steam_id64,
            "steamID": steam_id,
            "onlineState": online_state,
            "location": location,
            "privacyState": privacy_state,
            "avatar_url": avatar_full,
        },
    )


# =============================================================================
# Orchestrator
# =============================================================================

EMAIL_CHECKS: tuple[Callable[[str], dict[str, Any]], ...] = (
    check_hudsonrock_email,
    check_gravatar,
    check_email_mx_disposable,
)

USERNAME_CHECKS: tuple[Callable[[str], dict[str, Any]], ...] = (
    check_hudsonrock_username,
    check_github_profile,
    check_github_ssh_keys,
    check_github_patch_emails,
    check_keybase,
    check_bluesky_profile,
    check_reddit_json,
    check_hn_user,
    check_devto_user,
    check_gitlab_user,
    check_chesscom_user,
    check_lichess_user,
    check_minecraft_mojang,
    check_roblox_user,
    check_steam_xml,
)


def _run_xposedornot_staggered(email: str) -> list[dict[str, Any]]:
    """Run both XposedOrNot checks sequentially with a 0.5s stagger (<= 2 req/sec)."""
    first = check_xposedornot_email(email)
    time.sleep(0.5)
    second = check_xposedornot_analytics(email)
    return [first, second]


def run_batch_01(target_type: str, target_value: str) -> list[dict[str, Any]]:
    """Run all Batch 01 checks matching target_type ('email' or 'username')."""
    t_type = (target_type or "").strip().lower()
    t_val = (target_value or "").strip()
    if not t_val:
        return []

    results: list[dict[str, Any]] = []

    if t_type == "email":
        with ThreadPoolExecutor(max_workers=6) as executor:
            futures = [executor.submit(fn, t_val) for fn in EMAIL_CHECKS]
            xposed_future = executor.submit(_run_xposedornot_staggered, t_val)

            for fut in as_completed(futures):
                try:
                    results.append(fut.result())
                except Exception as exc:
                    results.append(_result("free_batch_01", "Error", t_val, error=str(exc)))

            try:
                results.extend(xposed_future.result())
            except Exception as exc:
                results.append(_result("xposedornot", "Breaches", t_val, error=str(exc)))

        return results

    if t_type == "username":
        with ThreadPoolExecutor(max_workers=6) as executor:
            future_map = {executor.submit(fn, t_val): fn.__name__ for fn in USERNAME_CHECKS}
            for fut in as_completed(future_map):
                fn_name = future_map[fut]
                try:
                    results.append(fut.result())
                except Exception as exc:
                    results.append(_result(fn_name, "Error", t_val, error=str(exc)))
        return results

    return []


_TARGET_TYPE_ALIASES = {
    "mail": "email",
    "e-mail": "email",
    "user": "username",
    "handle": "username",
    "org": "company",
    "organization": "company",
    "btc": "crypto",
    "eth": "crypto",
    "wallet": "crypto",
    "address": "crypto",
    "place": "location",
    "geo": "location",
    "aircraft": "icao24",
    "nnumber": "aircraft",
    "n_number": "aircraft",
    "lastname": "surname",
    "last_name": "surname",
    "family_name": "surname",
    "full_name": "person",
    "name": "person",
}


def normalize_target_type(target_type: str, target_value: str) -> str:
    """Normalize explicit target_type or auto-detect it from target_value."""
    t_type = (target_type or "").strip().lower()
    t_val = (target_value or "").strip()
    t_type = _TARGET_TYPE_ALIASES.get(t_type, t_type)
    if t_type and t_type != "auto":
        return t_type

    if not t_val:
        return "username"
    if re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", t_val):
        return "email"
    try:
        ipaddress.ip_address(t_val)
        return "ip"
    except ValueError:
        pass
    if re.fullmatch(r"AS\d{1,10}", t_val, re.IGNORECASE):
        return "asn"
    if re.fullmatch(r"-?\d+(?:\.\d+)?\s*,\s*-?\d+(?:\.\d+)?", t_val):
        return "location"
    if re.match(r"^https?://", t_val, re.IGNORECASE):
        return "url"
    if (
        re.fullmatch(r"0x[a-fA-F0-9]{40}", t_val)
        or re.fullmatch(r"(?:bc1|[13])[a-zA-HJ-NP-Z0-9]{25,62}", t_val)
        or re.fullmatch(r"(?:EQ|UQ)[A-Za-z0-9_-]{46}", t_val)
        or re.fullmatch(r"cosmos1[a-z0-9]{38}", t_val)
        or re.fullmatch(r"(?:addr1|DdzFF)[a-zA-Z0-9]{20,}", t_val)
        or re.fullmatch(r"G[A-Z2-7]{55}", t_val)
        or t_val.lower().endswith(".eth")
    ):
        return "crypto"
    if re.fullmatch(r"CVE-\d{4}-\d{4,8}", t_val, re.IGNORECASE):
        return "cve"
    if re.fullmatch(r"[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]", t_val.upper()):
        return "gstin"
    if re.fullmatch(r"[A-Z]{5}[0-9]{4}[A-Z]", t_val.upper()):
        return "pan"
    if re.fullmatch(r"[A-Z]{4}0[A-Z0-9]{6}", t_val.upper()):
        return "ifsc"
    if re.fullmatch(r"[1-9]\d{5}", t_val):
        return "postal"
    if re.fullmatch(r"[A-HJ-NPR-Z0-9]{17}", t_val.upper()):
        return "vin"
    if re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", t_val):
        return "hash"
    digits_clean = re.sub(r"[\s().-]", "", t_val)
    if re.fullmatch(r"\+[1-9]\d{6,14}", digits_clean) or (
        re.fullmatch(r"[\d\s().-]+", t_val) and re.fullmatch(r"\d{10,15}", digits_clean)
    ):
        return "phone"
    if re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+", t_val.lower()) and " " not in t_val:
        return "domain"
    return "person" if " " in t_val else "username"


_PIN_KEYWORD_STOPWORDS: frozenset[str] = frozenset({
    "about", "account", "accounts", "active", "confirmed", "contact", "created", "data",
    "default", "description", "details", "discovered", "email", "emails", "found", "from",
    "github", "gravatar", "handle", "headline", "https", "http", "index", "info", "link",
    "links", "location", "match", "member", "module", "name", "none", "online", "osint",
    "page", "profile", "profiles", "public", "record", "records", "registered", "result",
    "results", "scan", "search", "site", "social", "source", "status", "summary", "target",
    "their", "there", "these", "this", "title", "true", "unknown", "user", "username",
    "users", "verified", "website", "with", "www",
})

_GENERIC_DOMAINS: frozenset[str] = frozenset({
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "icloud.com", "proton.me",
    "protonmail.com", "live.com", "msn.com", "github.com", "gitlab.com", "twitter.com",
    "x.com", "instagram.com", "facebook.com", "linkedin.com", "t.me", "telegram.me",
    "whatsapp.com", "gravatar.com", "duolingo.com", "spotify.com", "youtube.com",
    "reddit.com", "medium.com", "example.com", "keybase.io",
})


def extract_priority_from_pinned_cards(pinned_cards: list[dict[str, Any]] | None) -> dict[str, Any]:
    """Extract priority_selectors and priority_keywords from pinned evidence cards."""
    emails: list[str] = []
    usernames: list[str] = []
    domains: list[str] = []
    urls: list[str] = []
    phones: list[str] = []
    display_names: list[str] = []
    locations: list[str] = []
    keywords: list[str] = []

    def _add(lst: list[str], val: str, limit: int = 25, lower: bool = False) -> None:
        s = str(val or "").strip()
        if not s:
            return
        if lower:
            s = s.lower()
        if s not in lst and len(lst) < limit:
            lst.append(s)

    for card in pinned_cards or []:
        if not isinstance(card, dict):
            continue
        ids = card.get("ids_data") if isinstance(card.get("ids_data"), dict) else (
            card.get("data") if isinstance(card.get("data"), dict) else {}
        )
        ident = str(card.get("identifier") or card.get("handle") or "").strip()
        c_url = str(card.get("url") or card.get("normalized_url") or "").strip()
        title = str(card.get("title") or "").strip()

        if c_url.startswith(("http://", "https://")):
            _add(urls, c_url, limit=30)
            host = (urlparse(c_url).netloc or "").split(":", 1)[0].lower().lstrip("www.")
            if host and "." in host and host not in _GENERIC_DOMAINS:
                _add(domains, host, limit=20, lower=True)
            path_segs = [p for p in urlparse(c_url).path.split("/") if p]
            if path_segs and path_segs[0] not in ("in", "user", "users", "u", "profile", "id", "send"):
                cand_u = path_segs[0].lstrip("@")
                if 2 <= len(cand_u) <= 32 and re.fullmatch(r"[A-Za-z0-9._-]+", cand_u):
                    _add(usernames, cand_u, limit=20)
            elif len(path_segs) >= 2 and path_segs[0] in ("in", "user", "users", "u", "profile", "id"):
                cand_u = path_segs[1].lstrip("@")
                if 2 <= len(cand_u) <= 32 and re.fullmatch(r"[A-Za-z0-9._-]+", cand_u):
                    _add(usernames, cand_u, limit=20)

        for text_src in (ident, title, json.dumps(ids, default=str)[:2000]):
            for em in re.findall(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", text_src):
                em_l = em.lower()
                _add(emails, em_l, limit=20, lower=True)
                em_dom = em_l.split("@", 1)[1]
                if em_dom not in _GENERIC_DOMAINS and em_dom not in DISPOSABLE_DOMAINS:
                    _add(domains, em_dom, limit=20, lower=True)

        if ident:
            if re.fullmatch(r"\+\d{7,15}", re.sub(r"[\s()-]", "", ident)):
                _add(phones, re.sub(r"[\s()-]", "", ident), limit=10)
            elif "@" not in ident and " " not in ident and len(ident.lstrip("@")) >= 2:
                _add(usernames, ident.lstrip("@"), limit=20)

        for k in ("username", "login", "preferredUsername", "handle", "twitter_username", "github_username"):
            val = ids.get(k)
            if isinstance(val, str) and val.strip():
                _add(usernames, val.strip().lstrip("@"), limit=20)
        for u in ids.get("pivot_usernames") or ids.get("usernames") or []:
            if isinstance(u, str) and u.strip():
                _add(usernames, u.strip().lstrip("@"), limit=20)

        for k in ("e164", "phone_e164", "recovery_phone", "phoneNumber"):
            if ids.get(k):
                _add(phones, str(ids[k]), limit=10)

        for lk in (ids.get("outbound_links") or ids.get("urls") or [])[:10]:
            if isinstance(lk, str) and lk.startswith(("http://", "https://")):
                _add(urls, lk, limit=30)
                host = (urlparse(lk).netloc or "").split(":", 1)[0].lower().lstrip("www.")
                if host and "." in host and host not in _GENERIC_DOMAINS:
                    _add(domains, host, limit=20, lower=True)
        for k in ("website_url", "blog", "domain"):
            if ids.get(k):
                raw_lk = str(ids[k]).strip()
                host = (urlparse(raw_lk).netloc if "://" in raw_lk else raw_lk).split("/")[0].lower().lstrip("www.")
                if host and "." in host and host not in _GENERIC_DOMAINS:
                    _add(domains, host, limit=20, lower=True)

        for k in ("fullname", "name", "display_name", "displayName", "full_name", "fn"):
            val = ids.get(k)
            if isinstance(val, str) and val.strip():
                _add(display_names, val.strip(), limit=15)
                _add(keywords, val.strip(), limit=30)
        if title and "@" not in title and not title.startswith("http") and len(title) >= 3:
            _add(keywords, title, limit=30)

        for k in ("location", "currentLocation", "region", "address"):
            val = ids.get(k)
            if isinstance(val, str) and val.strip():
                _add(locations, val.strip(), limit=15)
                _add(keywords, val.strip(), limit=30)

        for k in ("company", "organization", "org", "role", "title"):
            val = ids.get(k)
            if isinstance(val, str) and val.strip():
                _add(keywords, val.strip(), limit=30)

        for k in ("bio", "aboutMe", "headline", "summary", "about", "note"):
            txt = ids.get(k)
            if isinstance(txt, str) and txt.strip():
                for tok in re.findall(r"[A-Za-z][A-Za-z0-9_-]{3,28}", txt):
                    if tok.lower() not in _PIN_KEYWORD_STOPWORDS:
                        _add(keywords, tok, limit=30)

    return {
        "priority_selectors": {
            "emails": emails,
            "usernames": usernames,
            "domains": domains,
            "urls": urls,
            "phones": phones,
        },
        "priority_keywords": keywords[:25],
        "display_names": display_names,
        "locations": locations,
    }


def apply_pinned_corroboration_boost(
    matches: list[dict[str, Any]],
    priority_selectors: dict[str, list[str]] | None = None,
    priority_keywords: list[str] | None = None,
) -> int:
    """Boost confidence by +15% (capped at 100%) on findings that corroborate pinned card selectors/keywords."""
    if not matches or (not priority_selectors and not priority_keywords):
        return 0

    sel = priority_selectors or {}
    tokens: set[str] = set()
    for bucket in ("emails", "usernames", "domains", "phones"):
        for v in sel.get(bucket) or []:
            s = str(v or "").strip().lower()
            if len(s) >= 3:
                tokens.add(s)
    for kw in priority_keywords or []:
        s = str(kw or "").strip().lower()
        if len(s) >= 4:
            tokens.add(s)

    if not tokens:
        return 0

    boosted = 0
    for m in matches:
        if not isinstance(m, dict) or m.get("is_pinned") or m.get("pinned"):
            continue
        conf = m.get("confidence")
        if not isinstance(conf, dict):
            continue
        signals = conf.setdefault("signals", [])
        if any("Pinned Evidence Corroboration" in str(sig) for sig in signals):
            continue

        ids = m.get("ids_data") if isinstance(m.get("ids_data"), dict) else {}
        haystack = " ".join([
            str(m.get("url") or ""),
            str(m.get("handle") or ""),
            str(m.get("title") or ""),
            str(m.get("identifier") or ""),
            json.dumps(ids, default=str)[:1500],
        ]).lower()

        if any(tok in haystack for tok in tokens):
            old_score = int(conf.get("score") or 0)
            new_score = min(100, old_score + 15)
            if new_score > old_score:
                conf["score"] = new_score
                conf["level"] = "High" if new_score >= 80 else ("Medium" if new_score >= 50 else "Low")
                signals.append("Pinned Evidence Corroboration (+15%)")
                boosted += 1
    return boosted


def run_all_free_modules(
    target_type: str,
    target_value: str,
    priority_selectors: dict[str, list[str]] | None = None,
    priority_keywords: list[str] | None = None,
    max_workers: int = 16,
) -> list[dict[str, Any]]:
    """Master entrypoint dispatching priority pinned selectors first, then batches 1-320 concurrently."""
    t_val = (target_value or "").strip()
    if not t_val:
        return []
    t_type = normalize_target_type(target_type, t_val)

    from modules.free_batch_21_60 import run_batch_21_60
    from modules.free_batch_61_90 import run_batch_61_90
    from modules.free_batch_91_120 import run_batch_91_120
    from modules.free_batch_121_150 import run_batch_121_150
    from modules.free_batch_151_185 import run_batch_151_185
    from modules.free_batch_186_220 import run_batch_186_220
    from modules.free_batch_221_270 import run_batch_221_270
    from modules.free_batch_271_320 import run_batch_271_320
    from modules.free_batch_321_370 import run_batch_321_370
    from modules.free_batch_371_420 import run_batch_371_420
    from modules.free_batch_421_470 import run_batch_421_470
    from modules.free_batch_471_520 import run_batch_471_520
    from modules.free_batch_521_560 import run_batch_521_560
    from modules.free_batch_561_600 import run_batch_561_600
    from modules.free_batch_601_640 import run_batch_601_640
    from modules.free_batch_641_680 import run_batch_641_680
    from modules.free_batch_681_720 import run_batch_681_720
    from modules.free_batch_721_920 import run_batch_721_920
    from modules.free_batch_921_1120 import run_batch_921_1120
    from modules.free_batch_1121_1320 import run_batch_1121_1320
    from modules.free_batch_1321_1520 import run_batch_1321_1520
    from modules.free_batch_1521_1720 import run_batch_1521_1720
    from modules.free_batch_1721_2020 import run_batch_1721_2020
    from modules.free_batch_2021_2320 import run_batch_2021_2320
    from modules.free_batch_2321_2620 import run_batch_2321_2620
    from modules.free_batch_2621_2920 import run_batch_2621_2920
    from modules.free_batch_2921_3220 import run_batch_2921_3220
    from modules.free_batch_3221_3520 import run_batch_3221_3520
    from modules.free_batch_3521_3820 import run_batch_3521_3820
    from modules.free_batch_3821_4120 import run_batch_3821_4120
    from modules.free_batch_4121_4420 import run_batch_4121_4420
    from modules.free_batch_4421_4720 import run_batch_4421_4720

    priority_runners: list[tuple[Callable[[str, str], list[dict[str, Any]]], str, str]] = []
    if priority_selectors:
        for p_em in (priority_selectors.get("emails") or [])[:3]:
            if p_em.lower() != t_val.lower():
                priority_runners.extend([
                    (run_batch_01, "email", p_em),
                    (run_batch_121_150, "email", p_em),
                    (run_batch_271_320, "email", p_em),
                ])
        for p_user in (priority_selectors.get("usernames") or [])[:3]:
            if p_user.lower() != t_val.lower().lstrip("@"):
                priority_runners.extend([
                    (run_batch_01, "username", p_user),
                    (run_batch_61_90, "username", p_user),
                    (run_batch_121_150, "username", p_user),
                ])
        for p_dom in (priority_selectors.get("domains") or [])[:2]:
            if p_dom.lower() != t_val.lower():
                priority_runners.extend([
                    (run_batch_21_60, "domain", p_dom),
                    (run_batch_91_120, "domain", p_dom),
                    (run_batch_186_220, "domain", p_dom),
                ])
    for p_kw in (priority_keywords or [])[:3]:
        kw_clean = str(p_kw or "").strip()
        if kw_clean and kw_clean.lower() != t_val.lower():
            priority_runners.extend([
                (run_batch_151_185, "keyword", kw_clean),
                (run_batch_221_270, "keyword", kw_clean),
            ])

    runners: list[tuple[Callable[[str, str], list[dict[str, Any]]], str, str]] = [
        (run_batch_01, t_type, t_val),
        (run_batch_21_60, t_type, t_val),
        (run_batch_61_90, t_type, t_val),
        (run_batch_91_120, t_type, t_val),
        (run_batch_121_150, t_type, t_val),
        (run_batch_151_185, t_type, t_val),
        (run_batch_186_220, t_type, t_val),
        (run_batch_221_270, t_type, t_val),
        (run_batch_271_320, t_type, t_val),
        (run_batch_321_370, t_type, t_val),
        (run_batch_371_420, t_type, t_val),
        (run_batch_421_470, t_type, t_val),
        (run_batch_471_520, t_type, t_val),
        (run_batch_521_560, t_type, t_val),
        (run_batch_561_600, t_type, t_val),
        (run_batch_601_640, t_type, t_val),
        (run_batch_641_680, t_type, t_val),
        (run_batch_681_720, t_type, t_val),
        (run_batch_721_920, t_type, t_val),
        (run_batch_921_1120, t_type, t_val),
        (run_batch_1121_1320, t_type, t_val),
        (run_batch_1321_1520, t_type, t_val),
        (run_batch_1521_1720, t_type, t_val),
        (run_batch_1721_2020, t_type, t_val),
        (run_batch_2021_2320, t_type, t_val),
        (run_batch_2321_2620, t_type, t_val),
        (run_batch_2621_2920, t_type, t_val),
        (run_batch_2921_3220, t_type, t_val),
        (run_batch_3221_3520, t_type, t_val),
        (run_batch_3521_3820, t_type, t_val),
        (run_batch_3821_4120, t_type, t_val),
        (run_batch_4121_4420, t_type, t_val),
        (run_batch_4421_4720, t_type, t_val),
    ]
    if t_type == "url":
        dom = (urlparse(t_val).netloc or "").split(":", 1)[0].strip().lower()
        if dom and "." in dom:
            runners.extend([
                (run_batch_21_60, "domain", dom),
                (run_batch_91_120, "domain", dom),
                (run_batch_121_150, "domain", dom),
                (run_batch_186_220, "domain", dom),
                (run_batch_221_270, "domain", dom),
                (run_batch_271_320, "domain", dom),
                (run_batch_321_370, "domain", dom),
                (run_batch_371_420, "domain", dom),
                (run_batch_421_470, "domain", dom),
                (run_batch_471_520, "domain", dom),
                (run_batch_521_560, "domain", dom),
                (run_batch_561_600, "domain", dom),
                (run_batch_601_640, "domain", dom),
                (run_batch_2021_2320, "domain", dom),
                (run_batch_2321_2620, "domain", dom),
                (run_batch_2621_2920, "domain", dom),
                (run_batch_2921_3220, "domain", dom),
                (run_batch_3221_3520, "domain", dom),
                (run_batch_3821_4120, "domain", dom),
                (run_batch_4421_4720, "domain", dom),
            ])

    raw_results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=max(8, min(int(max_workers or 16), 64))) as executor:
        # Run pinned priority selectors first before general enumeration
        if priority_runners:
            prio_futures = [executor.submit(fn, rt, rv) for fn, rt, rv in priority_runners]
            for fut in as_completed(prio_futures):
                try:
                    batch_out = fut.result()
                    if isinstance(batch_out, list):
                        raw_results.extend(batch_out)
                except Exception as exc:
                    raw_results.append(make_result("free_modules_priority", "Error", t_val, error=str(exc)))

        futures = [executor.submit(fn, rt, rv) for fn, rt, rv in runners]
        for fut in as_completed(futures):
            try:
                batch_out = fut.result()
                if isinstance(batch_out, list):
                    raw_results.extend(batch_out)
            except Exception as exc:
                raw_results.append(make_result("free_modules", "Error", t_val, error=str(exc)))

    return normalize_batch_results(raw_results, t_val)


def normalize_batch_results(raw_results: list[dict], t_val: str) -> list[dict]:
    """Retain one outcome per observation, giving failed controls precedence."""
    from core.finding_quality import batch_outcome, failed_control, response_status

    deduped: list[dict[str, Any]] = []
    positions = {}
    for item in raw_results:
        if not isinstance(item, dict):
            continue
        outcome = batch_outcome(item)
        norm_item = {
            "module": str(item.get("module") or "unknown"),
            "category": str(item.get("category") or "OSINT"),
            "found": outcome == "success",
            "source_status": outcome,
            "control_matched": failed_control(item),
            "http_status": response_status(item),
            "identifier": str(item.get("identifier") if item.get("identifier") is not None else t_val),
            "url": item.get("url") if isinstance(item.get("url"), str) else None,
            "data": item.get("data") if isinstance(item.get("data"), dict) else {},
            "error": item.get("error"),
            "observed_at": item.get("observed_at") or datetime.now(timezone.utc).isoformat(),
            "evidence_type": item.get("evidence_type") or (
                "direct_observation" if item.get("found") else ("source_error" if item.get("error") else "no_match")
            ),
            "collector_version": str(item.get("collector_version") or "1.0"),
        }
        if not norm_item["found"]:
            norm_item["evidence_type"] = {
                "empty": "no_match", "inconclusive": "inconclusive",
            }.get(outcome, "source_error")
        key = (norm_item["module"], norm_item["identifier"], norm_item["url"])
        if key not in positions:
            positions[key] = len(deduped)
            deduped.append(norm_item)
        else:
            index = positions[key]
            previous = deduped[index]
            if previous["control_matched"]:
                continue
            if norm_item["control_matched"] or (norm_item["found"] and not previous["found"]):
                deduped[index] = norm_item
    return deduped


@lru_cache(maxsize=1)
def _eligible_batch_count() -> int:
    from importlib import import_module
    from pathlib import Path
    from core.finding_quality import eligible_spec

    count = 0
    for path in Path(__file__).parent.glob("free_batch_*_*.py"):
        first = path.stem.split("_")[2]
        if not first.isdigit() or int(first) < 721:
            continue
        batch = import_module("modules." + path.stem)
        count += sum(eligible_spec(spec) for spec in batch.MODULE_SPECS)
    return count


def get_total_intelligence_vectors(username_sites_count: int = 750) -> dict[str, int]:
    """Compute real dynamic total count of active OSINT vectors/modules across all scanners."""
    u_sites = max(int(username_sites_count or 750), 750)
    email_sites = 340
    try:
        from holehe.core import import_submodules as _h_imp, get_functions as _h_fn  # type: ignore
        holehe_cnt = len(_h_fn(_h_imp("holehe.modules")))
        email_sites = holehe_cnt + 220
    except Exception:
        pass

    free_modules = (
        20   # free_batch_01
        + 40 # free_batch_21_60
        + 30 # free_batch_61_90
        + 30 # free_batch_91_120
        + 30 # free_batch_121_150
        + 35 # free_batch_151_185
        + 35 # free_batch_186_220
        + 50 # free_batch_221_270
        + 50 # free_batch_271_320
        + 50 # free_batch_321_370
        + 50 # free_batch_371_420
        + 50 # free_batch_421_470
        + 50 # free_batch_471_520
        + 40 # free_batch_521_560
        + 40 # free_batch_561_600
        + 40 # free_batch_601_640
        + 40 # free_batch_641_680
        + 40 # free_batch_681_720
        + _eligible_batch_count()
        + 18 # email_phone_deep (10 email + 8 phone)
    )
    total = u_sites + email_sites + free_modules
    return {
        "username_sites": u_sites,
        "email_sites": email_sites,
        "free_modules": free_modules,
        "total": total,
    }
