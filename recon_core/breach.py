"""Breach & public developer account audit collector."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

from recon_core.base import BaseCollector, BaseReport


@dataclass
class AccountAuditReport(BaseReport):
    """Typed report produced by :class:`BreachAndAccountModule`."""

    email: str | None = None
    username: str | None = None
    hibp_status: str = "skipped"
    breaches: list[dict[str, Any]] = field(default_factory=list)
    github_profile: dict[str, Any] = field(default_factory=dict)
    rate_limit_notes: list[str] = field(default_factory=list)


class BreachAndAccountModule(BaseCollector):
    """Queries HaveIBeenPwned v3 (when ``HIBP_API_KEY`` is set) and GitHub Users API."""

    name = "breach_and_account"

    def __init__(self, proxy_pool, http_client=None, hibp_api_key: str | None = None) -> None:
        super().__init__(proxy_pool, http_client)
        self.hibp_api_key = (
            hibp_api_key if hibp_api_key is not None else os.getenv("HIBP_API_KEY", "").strip()
        )

    async def collect(
        self,
        target: str,
        *,
        username: str | None = None,
        sticky_key: str | None = None,
        **kwargs: Any,
    ) -> AccountAuditReport:
        raw = str(target or "").strip()
        email = raw if "@" in raw else None
        gh_user = username or (raw.split("@", 1)[0] if email else raw)

        breaches: list[dict[str, Any]] = []
        hibp_status = "skipped_no_email_or_key"
        rate_notes: list[str] = []
        gh_profile: dict[str, Any] = {}
        errors: list[str] = []

        # 1. HaveIBeenPwned v3 breach lookup (authorized API key required)
        if email and self.hibp_api_key:
            hibp_url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{quote(email, safe='')}"
            res, data = await self._http_get_json(
                hibp_url,
                sticky_key=sticky_key,
                headers={
                    "hibp-api-key": self.hibp_api_key,
                    "user-agent": "KeryxOSINT-ReconCore/1.0",
                },
                params={"truncateResponse": "false"},
            )
            if res.status == 200 and isinstance(data, list):
                hibp_status = "breaches_found"
                breaches = [
                    {
                        "name": b.get("Name"),
                        "domain": b.get("Domain"),
                        "breach_date": b.get("BreachDate"),
                        "pwn_count": b.get("PwnCount"),
                    }
                    for b in data
                    if isinstance(b, dict)
                ]
            elif res.status == 404:
                hibp_status = "no_breaches_recorded"
            elif res.status == 429:
                hibp_status = "rate_limited"
                retry_after = res.headers.get("Retry-After", "unknown")
                rate_notes.append(f"HIBP rate-limited (Retry-After={retry_after})")
            else:
                hibp_status = f"error_{res.status or 'network'}"
                if res.error:
                    errors.append(f"HIBP: {res.error}")

        # 2. Official GitHub Users REST API
        if gh_user:
            gh_url = f"https://api.github.com/users/{quote(gh_user, safe='')}"
            res, data = await self._http_get_json(
                gh_url,
                sticky_key=sticky_key,
                headers={
                    "Accept": "application/vnd.github+json",
                    "User-Agent": "KeryxOSINT-ReconCore/1.0",
                },
            )
            remaining = res.headers.get("X-RateLimit-Remaining")
            if remaining == "0" or res.status in (403, 429):
                rate_notes.append(
                    f"GitHub API rate limit reached (status={res.status}, reset={res.headers.get('X-RateLimit-Reset', 'unknown')})"
                )
            elif res.status == 200 and isinstance(data, dict):
                gh_profile = {
                    "login": data.get("login"),
                    "name": data.get("name"),
                    "company": data.get("company"),
                    "location": data.get("location"),
                    "public_repos": data.get("public_repos"),
                    "followers": data.get("followers"),
                    "html_url": data.get("html_url"),
                    "created_at": data.get("created_at"),
                }
            elif res.error and res.status != 404:
                errors.append(f"GitHub: {res.error}")

        return AccountAuditReport(
            collector=self.name,
            target=raw,
            ok=not errors,
            error="; ".join(errors) if errors else None,
            email=email,
            username=gh_user or None,
            hibp_status=hibp_status,
            breaches=breaches,
            github_profile=gh_profile,
            rate_limit_notes=rate_notes,
        )
