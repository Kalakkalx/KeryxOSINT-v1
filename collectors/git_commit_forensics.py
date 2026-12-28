"""Collector #1: Git Commit Author Email & Patch Forensics.

Queries public GitHub and GitLab commits, repositories, and .patch headers
to extract real author names, personal/work emails, and commit timezone offsets.
"""

import re
import logging
from datetime import datetime
import httpx

logger = logging.getLogger("KeryxOSINT_git_forensics")

EMAIL_REGEX = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
PATCH_FROM_REGEX = re.compile(r"^From:\s+(.+?)\s+<([^>]+)>", re.MULTILINE)
PATCH_DATE_REGEX = re.compile(r"^Date:\s+(.+?)(?:[-+]\d{4}|\([A-Z]+\))?\s*$", re.MULTILINE)
TIMEZONE_REGEX = re.compile(r"\s+([-+]\d{4})\b")


async def run(username: str, timeout: float = 6.0) -> dict:
    clean_user = username.strip().lstrip("@")
    if not clean_user:
        return {"status": "skipped", "findings": {}}

    headers = {
        "User-Agent": "KeryxOSINT/2.0",
        "Accept": "application/vnd.github.v3+json"
    }

    results = {
        "target": clean_user,
        "author_names": set(),
        "author_emails": set(),
        "timezones": set(),
        "commit_count": 0,
        "repositories_checked": [],
        "status": "success"
    }

    async with httpx.AsyncClient(headers=headers, timeout=timeout, follow_redirects=True) as client:
        # 1. Query GitHub public user events
        try:
            url = f"https://api.github.com/users/{clean_user}/events/public"
            resp = await client.get(url)
            if resp.status_code == 200:
                events = resp.json()
                for ev in events[:20]:
                    if ev.get("type") == "PushEvent":
                        repo_name = ev.get("repo", {}).get("name")
                        if repo_name and repo_name not in results["repositories_checked"]:
                            results["repositories_checked"].append(repo_name)

                        commits = ev.get("payload", {}).get("commits", [])
                        for c in commits:
                            results["commit_count"] += 1
                            author = c.get("author", {})
                            name = author.get("name")
                            email = author.get("email")

                            if name and len(name) > 1 and "bot" not in name.lower():
                                results["author_names"].add(name)

                            if email and "@" in email and "noreply" not in email.lower() and not email.endswith(".local"):
                                results["author_emails"].add(email.lower())

                            # Check commit patch if sha is exposed
                            sha = c.get("sha")
                            if sha and repo_name and len(results["author_emails"]) < 3:
                                patch_url = f"https://github.com/{repo_name}/commit/{sha}.patch"
                                try:
                                    p_resp = await client.get(patch_url, timeout=3.5)
                                    if p_resp.status_code == 200:
                                        p_text = p_resp.text
                                        for match in PATCH_FROM_REGEX.finditer(p_text[:2000]):
                                            p_name, p_email = match.groups()
                                            if "noreply" not in p_email:
                                                results["author_names"].add(p_name.strip())
                                                results["author_emails"].add(p_email.strip().lower())
                                        tz_match = TIMEZONE_REGEX.search(p_text[:2000])
                                        if tz_match:
                                            results["timezones"].add(tz_match.group(1))
                                except Exception:
                                    pass
        except Exception as e:
            logger.debug(f"GitHub public events error for {clean_user}: {e}")

    # Convert sets to sorted lists for JSON serialization
    findings = {
        "author_names": sorted(list(results["author_names"])),
        "author_emails": sorted(list(results["author_emails"])),
        "timezones": sorted(list(results["timezones"])),
        "commit_count": results["commit_count"],
        "repositories_checked": results["repositories_checked"][:5]
    }

    return {
        "status": "success" if (findings["author_emails"] or findings["author_names"]) else "no_hits",
        "findings": findings
    }
