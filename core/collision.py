"""False Positive Collision Detection & False Negative Coverage Accounting (Sections 009 & 010)."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

try:
    from core.evidence import COLLECTOR_STATES, normalize_collector_state
except ImportError:
    from evidence import COLLECTOR_STATES, normalize_collector_state


COMMON_SURNAMES: set[str] = {
    # Western / Global
    "smith", "johnson", "williams", "brown", "jones", "garcia", "miller",
    "davis", "rodriguez", "martinez", "hernandez", "lopez", "gonzalez",
    "wilson", "anderson", "thomas", "taylor", "moore", "jackson", "martin",
    "lee", "perez", "thompson", "white", "harris", "sanchez", "clark",
    "ramirez", "lewis", "robinson", "walker", "young", "allen", "king",
    "wright", "scott", "torres", "nguyen", "hill", "flores", "green",
    "adams", "nelson", "baker", "hall", "rivera", "campbell", "mitchell",
    "carter", "roberts", "turner", "phillips", "parker", "evans", "edwards",
    "collins", "stewart", "morris", "morales", "murphy", "cook", "rogers",
    # South Asian / Indian
    "sharma", "verma", "gupta", "singh", "kumar", "patel", "shah", "mehta",
    "joshi", "reddy", "nair", "rao", "iyer", "iyengar", "pillai", "menon",
    "das", "bose", "sen", "ghosh", "mukherjee", "chatterjee", "banerjee",
    "kapoor", "malhotra", "khanna", "chopra", "bhatia", "agrawal", "agarwal",
    "jain", "mishra", "tiwari", "pandey", "yadav", "chauhan", "rajput",
    "khan", "ali", "ahmed", "hussein", "hussain", "sheikh", "ansari",
    # East Asian / Lusophone / Hispanic
    "chen", "wang", "li", "zhang", "liu", "yang", "huang", "zhao", "wu",
    "zhou", "xu", "sun", "ma", "zhu", "kim", "park", "choi", "jung", "kang",
    "sato", "suzuki", "takahashi", "tanaka", "watanabe", "ito", "yamamoto",
    "nakamura", "kobayashi", "silva", "santos", "ferreira", "pereira",
    "oliveira", "costa", "rodrigues", "almeida",
}

GENERIC_EMAIL_DOMAINS: set[str] = {
    # Free webmail providers
    "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.in", "yahoo.co.uk",
    "outlook.com", "hotmail.com", "live.com", "msn.com", "icloud.com",
    "me.com", "mac.com", "aol.com", "proton.me", "protonmail.com",
    "tutanota.com", "tuta.io", "zoho.com", "yandex.com", "yandex.ru",
    "mail.ru", "gmx.com", "gmx.net", "mail.com", "fastmail.com",
    "hey.com", "rediffmail.com", "inbox.com", "pm.me",
    # Generic social / code-hosting / publishing platforms
    "github.com", "gitlab.com", "bitbucket.org", "twitter.com", "x.com",
    "instagram.com", "facebook.com", "linkedin.com", "reddit.com",
    "youtube.com", "tiktok.com", "medium.com", "substack.com",
    "wordpress.com", "blogspot.com", "tumblr.com", "discord.com",
    "telegram.org", "t.me", "gravatar.com", "keybase.io", "linktr.ee",
    "pinterest.com", "twitch.tv", "snapchat.com", "vk.com",
}


def _extract_display_name(match: dict[str, Any]) -> str | None:
    data = match.get("data") if isinstance(match.get("data"), dict) else {}
    for container in (match, data):
        for key in ("display_name", "name", "full_name"):
            val = container.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip().lower()
    return None


def _extract_domains(match: dict[str, Any]) -> set[str]:
    domains: set[str] = set()
    data = match.get("data") if isinstance(match.get("data"), dict) else {}

    for container in (match, data):
        dom = container.get("domain")
        if isinstance(dom, str) and dom.strip():
            domains.add(dom.strip().lower().lstrip("www."))

        email = container.get("email")
        if isinstance(email, str) and "@" in email:
            dom_part = email.rsplit("@", 1)[-1].strip().lower()
            if dom_part:
                domains.add(dom_part)

        for url_key in ("url", "source_url", "profile_url"):
            raw_url = container.get(url_key)
            if isinstance(raw_url, str) and raw_url.strip():
                parsed = urlparse(raw_url.strip() if "://" in raw_url else f"https://{raw_url.strip()}")
                host = (parsed.hostname or "").lower()
                if host.startswith("www."):
                    host = host[4:]
                if host:
                    domains.add(host)

    return domains


def _extract_dhash_and_handle(match: dict[str, Any]) -> tuple[str | None, str | None]:
    data = match.get("data") if isinstance(match.get("data"), dict) else {}

    dhash: str | None = None
    for container in (match, data):
        for key in ("dhash", "dHash", "avatar_dhash", "avatar_hash"):
            val = container.get(key)
            if val is not None and str(val).strip():
                dhash = str(val).strip().lower()
                break
        if dhash:
            break

    handle: str | None = None
    for container in (match, data):
        for key in ("handle", "username", "identifier", "account", "url"):
            val = container.get(key)
            if isinstance(val, str) and val.strip():
                handle = val.strip().lower()
                break
        if handle:
            break

    return dhash, handle


def detect_target_collisions(
    matches: list[dict[str, Any]],
    query: str,
    scan_type: str = "username",
) -> dict[str, Any]:
    """Detect false-positive collision risks across OSINT match results.

    Flags:
      - ``common_name_collision``: common surname / short token for person/surname
        queries, or >5 distinct display names across matches.
      - ``generic_domain_collision``: discovered domains belong to free webmail
        or generic social/hosting platforms.
      - ``shared_avatar_collision``: multiple distinct handles share an identical
        perceptual ``dHash`` (verify same person vs. stock/default avatar).
      - ``high_homonym_volume``: >25 matches returned for a generic handle.
    """
    safe_matches = [m for m in (matches or []) if isinstance(m, dict)]
    q_clean = (query or "").strip().lower()
    scan_norm = (scan_type or "username").strip().lower()
    warnings: list[dict[str, Any]] = []

    # 1. common_name_collision
    display_names = {
        dn for dn in (_extract_display_name(m) for m in safe_matches) if dn
    }
    query_tokens = [tok for tok in re.split(r"[\s._-]+", q_clean) if tok]
    is_person_query = scan_norm in ("person", "surname")
    is_common_or_short = bool(
        q_clean
        and (
            len(q_clean) <= 4
            or q_clean in COMMON_SURNAMES
            or any(tok in COMMON_SURNAMES for tok in query_tokens)
        )
    )

    if (is_person_query and is_common_or_short) or len(display_names) > 5:
        reasons: list[str] = []
        if is_person_query and is_common_or_short:
            reasons.append(f"query {query!r} is a common surname or short token")
        if len(display_names) > 5:
            reasons.append(f"{len(display_names)} distinct display names observed (>5)")
        warnings.append({
            "type": "common_name_collision",
            "severity": "high" if len(display_names) > 5 else "warning",
            "message": f"High risk of name homonym collision: {'; '.join(reasons)}.",
            "details": {
                "query": query,
                "scan_type": scan_norm,
                "distinct_display_name_count": len(display_names),
            },
        })

    # 2. generic_domain_collision
    discovered_domains: set[str] = set()
    for m in safe_matches:
        discovered_domains.update(_extract_domains(m))
    generic_hits = sorted(d for d in discovered_domains if d in GENERIC_EMAIL_DOMAINS)
    if generic_hits:
        warnings.append({
            "type": "generic_domain_collision",
            "severity": "warning",
            "message": (
                "Discovered domains include generic webmail/social platforms "
                f"({', '.join(generic_hits)}); domain alone is insufficient for attribution."
            ),
            "details": {
                "generic_domains": generic_hits,
            },
        })

    # 3. shared_avatar_collision
    dhash_to_handles: dict[str, set[str]] = {}
    for m in safe_matches:
        dhash, handle = _extract_dhash_and_handle(m)
        if dhash and handle:
            dhash_to_handles.setdefault(dhash, set()).add(handle)

    shared_avatars = {
        dh: sorted(handles)
        for dh, handles in dhash_to_handles.items()
        if len(handles) >= 2
    }
    if shared_avatars:
        warnings.append({
            "type": "shared_avatar_collision",
            "severity": "info",
            "message": (
                "Multiple distinct handles share identical avatar dHash; "
                "verify whether accounts belong to the same person or use a stock/default avatar."
            ),
            "details": {
                "shared_dhashes": shared_avatars,
            },
        })

    # 4. high_homonym_volume
    if len(safe_matches) > 25:
        warnings.append({
            "type": "high_homonym_volume",
            "severity": "high",
            "message": (
                f"High homonym volume ({len(safe_matches)} matches > 25) for query {query!r}; "
                "matches likely span multiple unrelated entities."
            ),
            "details": {
                "match_count": len(safe_matches),
                "threshold": 25,
            },
        })

    return {
        "has_collisions": len(warnings) > 0,
        "warnings": warnings,
        "collision_count": len(warnings),
    }


def summarize_coverage(collector_results: list[dict[str, Any]]) -> dict[str, Any]:
    """Tally collector outcomes and report explicit coverage & limitations.

    Uses ``core.evidence.normalize_collector_state`` so ``unavailable``,
    ``rate_limited``, and ``error`` outcomes are never miscounted as negative
    findings (``empty``).
    """
    counts: dict[str, int] = {state: 0 for state in COLLECTOR_STATES}
    problem_sources: dict[str, list[str]] = {
        "unavailable": [],
        "rate_limited": [],
        "error": [],
    }

    for res in collector_results or []:
        if not isinstance(res, dict):
            counts["error"] += 1
            problem_sources["error"].append("invalid_result")
            continue

        raw_status = res.get("status")
        if raw_status in COLLECTOR_STATES:
            state = str(raw_status)
        else:
            http_status = (
                res.get("http_status")
                if res.get("http_status") is not None
                else res.get("status_code")
            )
            state = normalize_collector_state(
                found=bool(res.get("found", False)),
                error=res.get("error"),
                http_status=http_status,
            )

        counts[state] += 1

        if state in problem_sources:
            src = str(
                res.get("module")
                or res.get("source")
                or res.get("collector")
                or res.get("name")
                or "unknown"
            )
            problem_sources[state].append(src)

    total = sum(counts.values())
    completed = counts["success"] + counts["empty"]
    incomplete = counts["unavailable"] + counts["rate_limited"] + counts["error"]
    coverage_pct = round((completed / total) * 100.0, 2) if total > 0 else 0.0

    limitations: list[str] = []
    if total == 0:
        limitations.append("No collector results were recorded (0.0% coverage).")
    else:
        if counts["rate_limited"] > 0:
            srcs = ", ".join(problem_sources["rate_limited"][:10])
            limitations.append(
                f"{counts['rate_limited']} collector(s) rate-limited ({srcs}); "
                "results are incomplete and must NOT be treated as negative findings."
            )
        if counts["unavailable"] > 0:
            srcs = ", ".join(problem_sources["unavailable"][:10])
            limitations.append(
                f"{counts['unavailable']} collector(s) unavailable/blocked/timed out ({srcs}); "
                "absence of data is NOT a negative finding."
            )
        if counts["error"] > 0:
            srcs = ", ".join(problem_sources["error"][:10])
            limitations.append(
                f"{counts['error']} collector(s) encountered errors ({srcs}); "
                "absence of data is NOT a negative finding."
            )

    return {
        "total": total,
        "completed": completed,
        "incomplete": incomplete,
        "coverage_pct": coverage_pct,
        "counts": counts,
        "success": counts["success"],
        "empty": counts["empty"],
        "unavailable": counts["unavailable"],
        "rate_limited": counts["rate_limited"],
        "error": counts["error"],
        "limitations": limitations,
    }
