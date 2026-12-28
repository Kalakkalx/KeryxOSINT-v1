"""Modules 2621-2920: Git, Developer Footprints, Packages & Software Ecosystems.

All 300 modules are 100% free, privacy-respecting, zero-API-key checks returning
the MODULE_CONTRACT.md schema:
  {"module": str, "category": str, "found": bool, "identifier": str,
   "url": str | None, "data": dict, "error": str | None}
"""

from __future__ import annotations

from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import re
from typing import Any, Callable
from urllib.parse import quote, urlparse

try:
    from modules.free_batch_01 import make_result, safe_get, safe_json
except ImportError:  # pragma: no cover
    from free_batch_01 import make_result, safe_get, safe_json  # type: ignore

try:
    from modules.free_batch_321_370 import _dork_ddg_bing
except ImportError:  # pragma: no cover
    try:
        from free_batch_321_370 import _dork_ddg_bing  # type: ignore
    except ImportError:  # pragma: no cover
        def _dork_ddg_bing(query: str, limit: int = 10) -> tuple[list[dict[str, str]], list[str]]:
            return [], ["_dork_ddg_bing helper unavailable"]


_GITHUB_HEADERS: dict[str, str] = {
    "Accept": "application/vnd.github+json",
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) KeryxOSINT/1.0",
}

_BROWSER_HEADERS: dict[str, str] = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}

_BOT_MARKERS: tuple[str, ...] = (
    "cf-turnstile",
    "g-recaptcha",
    "hcaptcha",
    "please verify you are a human",
    "enable javascript and cookies to continue",
    "attention required! | cloudflare",
    "unusual traffic from your computer",
)

_DEFAULT_NOT_FOUND: tuple[str, ...] = (
    "no results found",
    "nothing found",
    "0 results",
    "page not found",
    "404 not found",
    "does not exist",
    "no records found",
    "no matches found",
    "package not found",
    "user not found",
)

_SUPPORTED_TARGETS: frozenset[str] = frozenset({
    "username",
    "package",
    "email",
    "domain",
    "company",
    "keyword",
})

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_pat", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("private_key_header", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("generic_api_assign", re.compile(r"(?i)(?:api_key|secret_key|access_token)\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}['\"]")),
)

_POPULAR_PACKAGES: tuple[str, ...] = (
    "requests", "numpy", "pandas", "flask", "django", "fastapi", "urllib3", "boto3",
    "pytest", "pydantic", "cryptography", "pillow", "scipy", "matplotlib", "sqlalchemy",
    "react", "lodash", "express", "axios", "typescript", "webpack", "eslint", "prettier",
    "next", "vue", "chalk", "commander", "moment", "rxjs", "tailwind", "vite",
    "serde", "tokio", "clap", "rand", "regex", "reqwest", "anyhow", "hyper",
    "rails", "rake", "bundler", "nokogiri", "rspec", "sinatra", "puma",
)

_COPYLEFT_LICENSES: frozenset[str] = frozenset({"GPL-2.0", "GPL-3.0", "AGPL-3.0", "LGPL-2.1", "LGPL-3.0", "MPL-2.0"})
_PERMISSIVE_LICENSES: frozenset[str] = frozenset({"MIT", "APACHE-2.0", "BSD-2-CLAUSE", "BSD-3-CLAUSE", "ISC", "UNLICENSE", "CC0-1.0"})


def _clean_query(target_value: str) -> str:
    return re.sub(r"\s+", " ", (target_value or "").strip())


def _slugify(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def _extract_nested(payload: Any, path: tuple[Any, ...]) -> Any:
    cur = payload
    for key in path:
        if cur is None:
            return None
        if isinstance(key, int) and isinstance(cur, list):
            if -len(cur) <= key < len(cur):
                cur = cur[key]
            else:
                return None
        elif isinstance(cur, dict):
            cur = cur.get(key)
        else:
            return None
    return cur


def _format_url(template: str, query: str) -> str:
    encoded = quote(query, safe="")
    slug = _slugify(query)
    return (
        template.replace("{q}", encoded)
        .replace("{q_upper}", quote(query.upper(), safe=""))
        .replace("{q_lower}", quote(query.lower(), safe=""))
        .replace("{slug}", slug)
        .replace("{raw}", query)
    )


def _gh_get_json(url: str) -> tuple[Any | None, int | None, str | None]:
    resp, err, _ = safe_get(url, headers=_GITHUB_HEADERS, timeout=8)
    if err or resp is None:
        return None, None, err or "No response"
    if resp.status_code in (401, 403, 404, 422, 429) or resp.status_code >= 500:
        return None, resp.status_code, f"HTTP {resp.status_code}"
    payload = safe_json(resp)
    if payload is None:
        return None, resp.status_code, "Non-JSON response"
    return payload, resp.status_code, None


def _parse_owner_repo(target: str) -> tuple[str | None, str | None]:
    q = _clean_query(target)
    if "github.com/" in q.lower():
        parts = [p for p in urlparse(q).path.split("/") if p]
        if len(parts) >= 2:
            return parts[0], parts[1].removesuffix(".git")
    if "/" in q and " " not in q and "@" not in q:
        parts = [p for p in q.split("/") if p]
        if len(parts) == 2:
            return parts[0], parts[1].removesuffix(".git")
    return None, None


def _resolve_github_repo(target: str) -> tuple[dict[str, Any] | None, str | None, str | None]:
    owner, repo = _parse_owner_repo(target)
    if owner and repo:
        url = f"https://api.github.com/repos/{quote(owner)}/{quote(repo)}"
        data, _, err = _gh_get_json(url)
        if isinstance(data, dict) and data.get("full_name"):
            return data, data.get("html_url") or url, None
        return None, url, err or "Repository not found"
    q = _clean_query(target)
    if not q:
        return None, None, "Empty query"
    search_url = f"https://api.github.com/search/repositories?q={quote(q)}&sort=stars&per_page=1"
    data, _, err = _gh_get_json(search_url)
    if err or not isinstance(data, dict):
        return None, search_url, err or "Search failed"
    items = data.get("items") or []
    if not items:
        return None, search_url, None
    top = items[0]
    return top, top.get("html_url") or search_url, None


def _resolve_github_user(target: str) -> str | None:
    q = _clean_query(target)
    if not q:
        return None
    if "@" in q and " " not in q:
        data, _, _ = _gh_get_json(f"https://api.github.com/search/users?q={quote(q)}+in:email&per_page=1")
        if isinstance(data, dict) and data.get("items"):
            return data["items"][0].get("login")
        return q.split("@", 1)[0]
    owner, _ = _parse_owner_repo(q)
    if owner:
        return owner
    return q.lstrip("@").split(" ")[0]


def _levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        return _levenshtein(b, a)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            curr.append(min(prev[j + 1] + 1, curr[j] + 1, prev[j] + (ca != cb)))
        prev = curr
    return prev[-1]


# ---------------------------------------------------------------------------
# Modules 2621-2640: Git & Developer Footprints (101-120)
# ---------------------------------------------------------------------------

def _h_git_public_repo_search(name: str, category: str, target_value: str) -> dict[str, Any]:
    q = _clean_query(target_value)
    if not q:
        return make_result(name, category, target_value, found=False, error="Empty query")
    url = f"https://api.github.com/search/repositories?q={quote(q)}&sort=stars&per_page=5"
    data, status, err = _gh_get_json(url)
    if err or not isinstance(data, dict):
        return make_result(name, category, target_value, found=False, url=url, data={"http_status": status}, error=err)
    items = data.get("items") or []
    if not items:
        return make_result(name, category, target_value, found=False, url=url, data={"total_count": 0})
    repos = [
        {
            "full_name": r.get("full_name"),
            "stars": r.get("stargazers_count"),
            "language": r.get("language"),
            "url": r.get("html_url"),
            "updated_at": r.get("updated_at"),
        }
        for r in items[:5]
    ]
    return make_result(
        name, category, target_value, found=True, url=repos[0].get("url") or url,
        data={"total_count": data.get("total_count", len(repos)), "repositories": repos},
    )


def _h_git_commit_author_analyzer(name: str, category: str, target_value: str) -> dict[str, Any]:
    q = _clean_query(target_value)
    if not q:
        return make_result(name, category, target_value, found=False, error="Empty query")
    owner, repo = _parse_owner_repo(q)
    if owner and repo:
        url = f"https://api.github.com/repos/{quote(owner)}/{quote(repo)}/commits?per_page=20"
        data, status, err = _gh_get_json(url)
        if err or not isinstance(data, list):
            return make_result(name, category, target_value, found=False, url=url, data={"http_status": status}, error=err)
        if not data:
            return make_result(name, category, target_value, found=False, url=url, data={"commits": 0})
        authors: Counter[str] = Counter()
        for item in data:
            c = (item.get("commit") or {}).get("author") or {}
            label = f"{c.get('name', 'unknown')} <{c.get('email', '')}>".strip()
            authors[label] += 1
        return make_result(
            name, category, target_value, found=True, url=f"https://github.com/{owner}/{repo}/commits",
            data={"commits_sampled": len(data), "top_authors": authors.most_common(10)},
        )
    user = _resolve_github_user(q)
    url = f"https://api.github.com/users/{quote(user or q)}/events/public?per_page=30"
    events, status, err = _gh_get_json(url)
    if err or not isinstance(events, list):
        return make_result(name, category, target_value, found=False, url=url, data={"http_status": status}, error=err)
    authors = Counter()
    for ev in events:
        if ev.get("type") == "PushEvent":
            for c in (ev.get("payload") or {}).get("commits") or []:
                au = c.get("author") or {}
                authors[f"{au.get('name', '')} <{au.get('email', '')}>".strip()] += 1
    if not authors:
        return make_result(name, category, target_value, found=False, url=url, data={"events_checked": len(events)})
    return make_result(
        name, category, target_value, found=True, url=f"https://github.com/{user}",
        data={"events_checked": len(events), "commit_authors": authors.most_common(10)},
    )


def _h_git_commit_email_classifier(name: str, category: str, target_value: str) -> dict[str, Any]:
    q = _clean_query(target_value)
    if not q:
        return make_result(name, category, target_value, found=False, error="Empty query")
    emails: set[str] = set()
    if "@" in q and " " not in q:
        emails.add(q.lower())
    else:
        user = _resolve_github_user(q)
        url = f"https://api.github.com/users/{quote(user or q)}/events/public?per_page=30"
        events, status, err = _gh_get_json(url)
        if err or not isinstance(events, list):
            return make_result(name, category, target_value, found=False, url=url, data={"http_status": status}, error=err)
        for ev in events:
            if ev.get("type") == "PushEvent":
                for c in (ev.get("payload") or {}).get("commits") or []:
                    em = ((c.get("author") or {}).get("email") or "").strip().lower()
                    if em and "@" in em:
                        emails.add(em)
    if not emails:
        return make_result(name, category, target_value, found=False, data={"emails_found": 0})
    free_domains = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "proton.me", "protonmail.com", "icloud.com"}
    classified = []
    for em in sorted(emails)[:15]:
        dom = em.split("@", 1)[1]
        if "noreply.github.com" in dom or "noreply" in em:
            kind = "noreply_masked"
        elif dom in free_domains:
            kind = "personal_webmail"
        else:
            kind = "corporate_or_custom_domain"
        classified.append({"email": em, "domain": dom, "classification": kind})
    return make_result(name, category, target_value, found=True, data={"classified_emails": classified})


def _h_git_org_membership_parser(name: str, category: str, target_value: str) -> dict[str, Any]:
    user = _resolve_github_user(target_value)
    if not user:
        return make_result(name, category, target_value, found=False, error="Empty query")
    url = f"https://api.github.com/users/{quote(user)}/orgs?per_page=30"
    orgs, status, err = _gh_get_json(url)
    if err or not isinstance(orgs, list):
        return make_result(name, category, target_value, found=False, url=url, data={"http_status": status}, error=err)
    if not orgs:
        return make_result(name, category, target_value, found=False, url=url, data={"org_count": 0})
    parsed = [{"login": o.get("login"), "description": o.get("description"), "url": f"https://github.com/{o.get('login')}"} for o in orgs]
    return make_result(
        name, category, target_value, found=True, url=f"https://github.com/{user}",
        data={"username": user, "org_count": len(parsed), "organizations": parsed[:15]},
    )


def _h_git_contribution_calendar_parser(name: str, category: str, target_value: str) -> dict[str, Any]:
    user = _resolve_github_user(target_value)
    if not user:
        return make_result(name, category, target_value, found=False, error="Empty query")
    url = f"https://github.com/users/{quote(user)}/contributions"
    resp, err, _ = safe_get(url, headers=_BROWSER_HEADERS, timeout=8)
    if err or resp is None:
        return make_result(name, category, target_value, found=False, url=url, error=err or "No response")
    if resp.status_code != 200:
        return make_result(name, category, target_value, found=False, url=url, data={"http_status": resp.status_code}, error=f"HTTP {resp.status_code}")
    text = resp.text or ""
    dates = re.findall(r'data-date="(\d{4}-\d{2}-\d{2})"[^>]*data-level="(\d+)"', text)
    if not dates:
        return make_result(name, category, target_value, found=False, url=url, data={"days_parsed": 0})
    active_days = sum(1 for _, lvl in dates if int(lvl) > 0)
    return make_result(
        name, category, target_value, found=True, url=f"https://github.com/{user}",
        data={"username": user, "days_in_calendar": len(dates), "active_days": active_days, "latest_date": dates[-1][0]},
    )


def _h_git_repo_language_summary(name: str, category: str, target_value: str) -> dict[str, Any]:
    repo_data, repo_url, err = _resolve_github_repo(target_value)
    if repo_data:
        lang_url = repo_data.get("languages_url")
        if lang_url:
            langs, _, _ = _gh_get_json(lang_url)
            if isinstance(langs, dict) and langs:
                total = sum(langs.values()) or 1
                breakdown = {k: round(v * 100.0 / total, 2) for k, v in langs.items()}
                return make_result(
                    name, category, target_value, found=True, url=repo_url,
                    data={"repository": repo_data.get("full_name"), "primary_language": repo_data.get("language"), "languages_pct": breakdown},
                )
    user = _resolve_github_user(target_value)
    if user:
        repos, status, u_err = _gh_get_json(f"https://api.github.com/users/{quote(user)}/repos?per_page=30&sort=updated")
        if isinstance(repos, list) and repos:
            counts = Counter(r.get("language") for r in repos if r.get("language"))
            if counts:
                return make_result(
                    name, category, target_value, found=True, url=f"https://github.com/{user}",
                    data={"username": user, "repos_scanned": len(repos), "languages": counts.most_common(10)},
                )
        return make_result(name, category, target_value, found=False, data={"http_status": status}, error=u_err or err)
    return make_result(name, category, target_value, found=False, error=err or "No language data")


def _h_git_repo_dependency_parser(name: str, category: str, target_value: str) -> dict[str, Any]:
    repo_data, repo_url, err = _resolve_github_repo(target_value)
    if not repo_data:
        return make_result(name, category, target_value, found=False, url=repo_url, error=err or "Repository not found")
    full_name = repo_data.get("full_name")
    branch = repo_data.get("default_branch") or "main"
    manifests = ("package.json", "requirements.txt", "pyproject.toml", "Cargo.toml", "go.mod")
    found_deps: dict[str, list[str]] = {}
    for mf in manifests:
        raw_url = f"https://raw.githubusercontent.com/{full_name}/{branch}/{mf}"
        resp, _, _ = safe_get(raw_url, timeout=6)
        if resp is not None and resp.status_code == 200 and resp.text:
            if mf == "package.json":
                js = safe_json(resp)
                if isinstance(js, dict):
                    deps = list((js.get("dependencies") or {}).keys())[:25]
                    if deps:
                        found_deps[mf] = deps
            elif mf == "requirements.txt":
                lines = [ln.strip().split("==")[0].split(">=")[0] for ln in resp.text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
                if lines:
                    found_deps[mf] = lines[:25]
            else:
                found_deps[mf] = [ln.strip() for ln in resp.text.splitlines()[:15] if ln.strip()]
            if found_deps:
                break
    if not found_deps:
        return make_result(name, category, target_value, found=False, url=repo_url, data={"repository": full_name, "manifests_checked": manifests})
    return make_result(name, category, target_value, found=True, url=repo_url, data={"repository": full_name, "dependencies": found_deps})


def _h_git_package_maintainer_lookup(name: str, category: str, target_value: str) -> dict[str, Any]:
    q = _clean_query(target_value)
    if not q:
        return make_result(name, category, target_value, found=False, error="Empty query")
    maintainers: dict[str, Any] = {}
    resp, _, _ = safe_get(f"https://registry.npmjs.org/-/v1/search?text=maintainer:{quote(q)}&size=5", timeout=8)
    if resp is not None and resp.status_code == 200:
        js = safe_json(resp)
        if isinstance(js, dict) and js.get("objects"):
            maintainers["npm_packages"] = [o.get("package", {}).get("name") for o in js["objects"]]
    resp_c, _, _ = safe_get(f"https://crates.io/api/v1/users/{quote(q)}", timeout=8)
    if resp_c is not None and resp_c.status_code == 200:
        jsc = safe_json(resp_c)
        if isinstance(jsc, dict) and jsc.get("user"):
            maintainers["crates_io_user"] = jsc["user"].get("login")
    if not maintainers:
        return make_result(name, category, target_value, found=False, data={"query": q})
    return make_result(name, category, target_value, found=True, data={"maintainer": q, "registries": maintainers})


def _h_git_release_history_parser(name: str, category: str, target_value: str) -> dict[str, Any]:
    repo_data, repo_url, err = _resolve_github_repo(target_value)
    if not repo_data:
        return make_result(name, category, target_value, found=False, url=repo_url, error=err or "Repository not found")
    full_name = repo_data.get("full_name")
    url = f"https://api.github.com/repos/{full_name}/releases?per_page=10"
    releases, status, r_err = _gh_get_json(url)
    if r_err or not isinstance(releases, list):
        return make_result(name, category, target_value, found=False, url=url, data={"http_status": status}, error=r_err)
    if not releases:
        return make_result(name, category, target_value, found=False, url=repo_url, data={"release_count": 0})
    parsed = [
        {"tag_name": r.get("tag_name"), "name": r.get("name"), "published_at": r.get("published_at"), "prerelease": r.get("prerelease")}
        for r in releases[:10]
    ]
    return make_result(name, category, target_value, found=True, url=f"{repo_url}/releases", data={"repository": full_name, "releases": parsed})


def _h_git_issue_author_analyzer(name: str, category: str, target_value: str) -> dict[str, Any]:
    user = _resolve_github_user(target_value)
    if not user:
        return make_result(name, category, target_value, found=False, error="Empty query")
    url = f"https://api.github.com/search/issues?q=author:{quote(user)}+type:issue&per_page=10"
    data, status, err = _gh_get_json(url)
    if err or not isinstance(data, dict):
        return make_result(name, category, target_value, found=False, url=url, data={"http_status": status}, error=err)
    items = data.get("items") or []
    if not items:
        return make_result(name, category, target_value, found=False, url=url, data={"total_count": 0})
    issues = [{"title": i.get("title"), "state": i.get("state"), "url": i.get("html_url"), "created_at": i.get("created_at")} for i in items[:5]]
    return make_result(name, category, target_value, found=True, url=f"https://github.com/{user}", data={"total_issues": data.get("total_count", len(items)), "recent_issues": issues})


def _h_git_pull_request_analyzer(name: str, category: str, target_value: str) -> dict[str, Any]:
    user = _resolve_github_user(target_value)
    if not user:
        return make_result(name, category, target_value, found=False, error="Empty query")
    url = f"https://api.github.com/search/issues?q=author:{quote(user)}+type:pr&per_page=10"
    data, status, err = _gh_get_json(url)
    if err or not isinstance(data, dict):
        return make_result(name, category, target_value, found=False, url=url, data={"http_status": status}, error=err)
    items = data.get("items") or []
    if not items:
        return make_result(name, category, target_value, found=False, url=url, data={"total_count": 0})
    prs = [{"title": i.get("title"), "state": i.get("state"), "url": i.get("html_url"), "created_at": i.get("created_at")} for i in items[:5]]
    return make_result(name, category, target_value, found=True, url=f"https://github.com/{user}", data={"total_prs": data.get("total_count", len(items)), "recent_prs": prs})


def _h_git_code_review_activity_summary(name: str, category: str, target_value: str) -> dict[str, Any]:
    user = _resolve_github_user(target_value)
    if not user:
        return make_result(name, category, target_value, found=False, error="Empty query")
    url = f"https://api.github.com/users/{quote(user)}/events/public?per_page=40"
    events, status, err = _gh_get_json(url)
    if err or not isinstance(events, list):
        return make_result(name, category, target_value, found=False, url=url, data={"http_status": status}, error=err)
    review_types = {"PullRequestReviewEvent", "PullRequestReviewCommentEvent", "CommitCommentEvent"}
    reviews = [ev for ev in events if ev.get("type") in review_types]
    if not reviews:
        return make_result(name, category, target_value, found=False, url=url, data={"events_checked": len(events), "review_events": 0})
    repos = Counter((ev.get("repo") or {}).get("name") for ev in reviews)
    return make_result(
        name, category, target_value, found=True, url=f"https://github.com/{user}",
        data={"review_events": len(reviews), "top_reviewed_repos": repos.most_common(5)},
    )


def _h_git_readme_contact_extractor(name: str, category: str, target_value: str) -> dict[str, Any]:
    repo_data, repo_url, err = _resolve_github_repo(target_value)
    if not repo_data:
        return make_result(name, category, target_value, found=False, url=repo_url, error=err or "Repository not found")
    full_name = repo_data.get("full_name")
    branch = repo_data.get("default_branch") or "main"
    for fname in ("README.md", "readme.md", "README.rst"):
        raw_url = f"https://raw.githubusercontent.com/{full_name}/{branch}/{fname}"
        resp, _, _ = safe_get(raw_url, timeout=6)
        if resp is not None and resp.status_code == 200 and resp.text:
            emails = sorted(set(re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", resp.text)))[:10]
            links = sorted(set(re.findall(r"https?://[^\s)\]>\"']+", resp.text)))[:15]
            if emails or links:
                return make_result(
                    name, category, target_value, found=True, url=repo_url,
                    data={"repository": full_name, "emails": emails, "external_links": links},
                )
            return make_result(name, category, target_value, found=False, url=repo_url, data={"repository": full_name, "contacts_found": 0})
    return make_result(name, category, target_value, found=False, url=repo_url, error="README not found")


def _h_git_repo_license_analyzer(name: str, category: str, target_value: str) -> dict[str, Any]:
    repo_data, repo_url, err = _resolve_github_repo(target_value)
    if not repo_data:
        return make_result(name, category, target_value, found=False, url=repo_url, error=err or "Repository not found")
    lic = repo_data.get("license")
    if not isinstance(lic, dict) or not lic.get("spdx_id"):
        return make_result(name, category, target_value, found=False, url=repo_url, data={"repository": repo_data.get("full_name"), "license": None})
    spdx = str(lic.get("spdx_id")).upper()
    category_type = "copyleft" if spdx in _COPYLEFT_LICENSES else ("permissive" if spdx in _PERMISSIVE_LICENSES else "other_or_custom")
    return make_result(
        name, category, target_value, found=True, url=repo_url,
        data={"repository": repo_data.get("full_name"), "spdx_id": lic.get("spdx_id"), "name": lic.get("name"), "license_class": category_type},
    )


def _h_git_repo_secret_pattern_warning(name: str, category: str, target_value: str) -> dict[str, Any]:
    repo_data, repo_url, err = _resolve_github_repo(target_value)
    if not repo_data:
        return make_result(name, category, target_value, found=False, url=repo_url, error=err or "Repository not found")
    full_name = repo_data.get("full_name")
    branch = repo_data.get("default_branch") or "main"
    findings: list[dict[str, Any]] = []
    for fname in ("README.md", ".env.example", "config.example.json", "docker-compose.yml"):
        resp, _, _ = safe_get(f"https://raw.githubusercontent.com/{full_name}/{branch}/{fname}", timeout=6)
        if resp is not None and resp.status_code == 200 and resp.text:
            for label, pat in _SECRET_PATTERNS:
                matches = pat.findall(resp.text)
                if matches:
                    findings.append({"file": fname, "pattern": label, "match_count": len(matches)})
    if not findings:
        return make_result(name, category, target_value, found=False, url=repo_url, data={"repository": full_name, "warnings": 0})
    return make_result(name, category, target_value, found=True, url=repo_url, data={"repository": full_name, "secret_pattern_warnings": findings})


def _h_git_repo_archival_status(name: str, category: str, target_value: str) -> dict[str, Any]:
    repo_data, repo_url, err = _resolve_github_repo(target_value)
    if not repo_data:
        return make_result(name, category, target_value, found=False, url=repo_url, error=err or "Repository not found")
    return make_result(
        name, category, target_value, found=True, url=repo_url,
        data={
            "repository": repo_data.get("full_name"),
            "archived": bool(repo_data.get("archived")),
            "disabled": bool(repo_data.get("disabled")),
            "pushed_at": repo_data.get("pushed_at"),
            "updated_at": repo_data.get("updated_at"),
        },
    )


def _h_git_fork_network_mapper(name: str, category: str, target_value: str) -> dict[str, Any]:
    repo_data, repo_url, err = _resolve_github_repo(target_value)
    if not repo_data:
        return make_result(name, category, target_value, found=False, url=repo_url, error=err or "Repository not found")
    full_name = repo_data.get("full_name")
    forks_url = f"https://api.github.com/repos/{full_name}/forks?sort=stargazers&per_page=10"
    forks, status, f_err = _gh_get_json(forks_url)
    if f_err or not isinstance(forks, list):
        return make_result(name, category, target_value, found=False, url=forks_url, data={"http_status": status}, error=f_err)
    if not forks and not repo_data.get("fork"):
        return make_result(name, category, target_value, found=False, url=repo_url, data={"forks_count": 0})
    top_forks = [{"full_name": f.get("full_name"), "stars": f.get("stargazers_count"), "updated_at": f.get("updated_at")} for f in forks[:10]]
    return make_result(
        name, category, target_value, found=True, url=f"{repo_url}/network/members",
        data={"repository": full_name, "is_fork": bool(repo_data.get("fork")), "forks_count": repo_data.get("forks_count", len(top_forks)), "top_forks": top_forks},
    )


def _h_git_repo_ownership_timeline(name: str, category: str, target_value: str) -> dict[str, Any]:
    repo_data, repo_url, err = _resolve_github_repo(target_value)
    if not repo_data:
        return make_result(name, category, target_value, found=False, url=repo_url, error=err or "Repository not found")
    owner = repo_data.get("owner") or {}
    return make_result(
        name, category, target_value, found=True, url=repo_url,
        data={
            "repository": repo_data.get("full_name"),
            "owner_login": owner.get("login"),
            "owner_type": owner.get("type"),
            "created_at": repo_data.get("created_at"),
            "updated_at": repo_data.get("updated_at"),
            "pushed_at": repo_data.get("pushed_at"),
        },
    )


def _h_git_developer_timezone_estimator(name: str, category: str, target_value: str) -> dict[str, Any]:
    user = _resolve_github_user(target_value)
    if not user:
        return make_result(name, category, target_value, found=False, error="Empty query")
    url = f"https://api.github.com/users/{quote(user)}/events/public?per_page=50"
    events, status, err = _gh_get_json(url)
    if err or not isinstance(events, list):
        return make_result(name, category, target_value, found=False, url=url, data={"http_status": status}, error=err)
    hours: Counter[int] = Counter()
    for ev in events:
        ts = ev.get("created_at")
        if isinstance(ts, str) and len(ts) >= 13:
            try:
                dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
                hours[dt.astimezone(timezone.utc).hour] += 1
            except ValueError:
                continue
    if not hours:
        return make_result(name, category, target_value, found=False, url=url, data={"events_checked": len(events)})
    quiet_hour = min(range(24), key=lambda h: hours.get(h, 0))
    est_utc_offset = (3 - quiet_hour)
    if est_utc_offset > 12:
        est_utc_offset -= 24
    if est_utc_offset < -12:
        est_utc_offset += 24
    return make_result(
        name, category, target_value, found=True, url=f"https://github.com/{user}",
        data={"username": user, "events_analyzed": sum(hours.values()), "quietest_utc_hour": quiet_hour, "estimated_utc_offset": f"UTC{est_utc_offset:+d}"},
    )


def _h_git_coding_activity_heatmap(name: str, category: str, target_value: str) -> dict[str, Any]:
    user = _resolve_github_user(target_value)
    if not user:
        return make_result(name, category, target_value, found=False, error="Empty query")
    url = f"https://api.github.com/users/{quote(user)}/events/public?per_page=50"
    events, status, err = _gh_get_json(url)
    if err or not isinstance(events, list):
        return make_result(name, category, target_value, found=False, url=url, data={"http_status": status}, error=err)
    weekdays: Counter[str] = Counter()
    utc_hours: Counter[int] = Counter()
    for ev in events:
        ts = ev.get("created_at")
        if isinstance(ts, str):
            try:
                dt = datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone(timezone.utc)
                weekdays[dt.strftime("%A")] += 1
                utc_hours[dt.hour] += 1
            except ValueError:
                continue
    if not weekdays:
        return make_result(name, category, target_value, found=False, url=url, data={"events_checked": len(events)})
    return make_result(
        name, category, target_value, found=True, url=f"https://github.com/{user}",
        data={"username": user, "weekday_counts": dict(weekdays), "peak_utc_hours": utc_hours.most_common(5)},
    )


# ---------------------------------------------------------------------------
# Modules 2641-2660: Packages & Software (121-140)
# ---------------------------------------------------------------------------

def _h_pkg_pypi_lookup(name: str, category: str, target_value: str) -> dict[str, Any]:
    pkg = _clean_query(target_value)
    if not pkg:
        return make_result(name, category, target_value, found=False, error="Empty query")
    url = f"https://pypi.org/pypi/{quote(pkg)}/json"
    resp, err, _ = safe_get(url, timeout=8)
    if err or resp is None:
        return make_result(name, category, target_value, found=False, url=url, error=err or "No response")
    if resp.status_code != 200:
        return make_result(name, category, target_value, found=False, url=url, data={"http_status": resp.status_code}, error=f"HTTP {resp.status_code}")
    js = safe_json(resp)
    info = js.get("info") if isinstance(js, dict) else None
    if not isinstance(info, dict):
        return make_result(name, category, target_value, found=False, url=url, error="Invalid PyPI JSON")
    return make_result(
        name, category, target_value, found=True, url=info.get("package_url") or f"https://pypi.org/project/{quote(pkg)}/",
        data={"name": info.get("name"), "version": info.get("version"), "author": info.get("author"), "license": info.get("license"), "summary": info.get("summary")},
    )


def _h_pkg_npm_lookup(name: str, category: str, target_value: str) -> dict[str, Any]:
    pkg = _clean_query(target_value)
    if not pkg:
        return make_result(name, category, target_value, found=False, error="Empty query")
    url = f"https://registry.npmjs.org/{quote(pkg, safe='@/')}"
    resp, err, _ = safe_get(url, timeout=8)
    if err or resp is None:
        return make_result(name, category, target_value, found=False, url=url, error=err or "No response")
    if resp.status_code != 200:
        return make_result(name, category, target_value, found=False, url=url, data={"http_status": resp.status_code}, error=f"HTTP {resp.status_code}")
    js = safe_json(resp)
    if not isinstance(js, dict) or not js.get("name"):
        return make_result(name, category, target_value, found=False, url=url, error="Invalid npm JSON")
    latest = (js.get("dist-tags") or {}).get("latest")
    return make_result(
        name, category, target_value, found=True, url=f"https://www.npmjs.com/package/{pkg}",
        data={"name": js.get("name"), "latest": latest, "license": js.get("license"), "maintainers": [m.get("name") for m in (js.get("maintainers") or [])[:10]]},
    )


def _h_pkg_maven_lookup(name: str, category: str, target_value: str) -> dict[str, Any]:
    q = _clean_query(target_value)
    if not q:
        return make_result(name, category, target_value, found=False, error="Empty query")
    url = f"https://search.maven.org/solrsearch/select?q={quote(q)}&rows=5&wt=json"
    resp, err, _ = safe_get(url, timeout=8)
    if err or resp is None:
        return make_result(name, category, target_value, found=False, url=url, error=err or "No response")
    if resp.status_code != 200:
        return make_result(name, category, target_value, found=False, url=url, data={"http_status": resp.status_code}, error=f"HTTP {resp.status_code}")
    js = safe_json(resp)
    docs = _extract_nested(js, ("response", "docs"))
    if not isinstance(docs, list) or not docs:
        return make_result(name, category, target_value, found=False, url=url, data={"num_found": 0})
    top = docs[0]
    return make_result(
        name, category, target_value, found=True,
        url=f"https://central.sonatype.com/artifact/{top.get('g')}/{top.get('a')}",
        data={"artifacts": [{"id": d.get("id"), "latestVersion": d.get("latestVersion"), "p": d.get("p")} for d in docs[:5]]},
    )


def _h_pkg_rubygems_lookup(name: str, category: str, target_value: str) -> dict[str, Any]:
    pkg = _clean_query(target_value)
    if not pkg:
        return make_result(name, category, target_value, found=False, error="Empty query")
    url = f"https://rubygems.org/api/v1/gems/{quote(pkg)}.json"
    resp, err, _ = safe_get(url, timeout=8)
    if err or resp is None:
        return make_result(name, category, target_value, found=False, url=url, error=err or "No response")
    if resp.status_code != 200:
        return make_result(name, category, target_value, found=False, url=url, data={"http_status": resp.status_code}, error=f"HTTP {resp.status_code}")
    js = safe_json(resp)
    if not isinstance(js, dict) or not js.get("name"):
        return make_result(name, category, target_value, found=False, url=url, error="Invalid RubyGems JSON")
    return make_result(
        name, category, target_value, found=True, url=js.get("project_uri") or f"https://rubygems.org/gems/{quote(pkg)}",
        data={"name": js.get("name"), "version": js.get("version"), "downloads": js.get("downloads"), "authors": js.get("authors"), "licenses": js.get("licenses")},
    )


def _h_pkg_crates_lookup(name: str, category: str, target_value: str) -> dict[str, Any]:
    pkg = _clean_query(target_value)
    if not pkg:
        return make_result(name, category, target_value, found=False, error="Empty query")
    url = f"https://crates.io/api/v1/crates/{quote(pkg)}"
    resp, err, _ = safe_get(url, headers={"User-Agent": "KeryxOSINT/1.0 (osint-research)"}, timeout=8)
    if err or resp is None:
        return make_result(name, category, target_value, found=False, url=url, error=err or "No response")
    if resp.status_code != 200:
        return make_result(name, category, target_value, found=False, url=url, data={"http_status": resp.status_code}, error=f"HTTP {resp.status_code}")
    js = safe_json(resp)
    crate = js.get("crate") if isinstance(js, dict) else None
    if not isinstance(crate, dict):
        return make_result(name, category, target_value, found=False, url=url, error="Invalid crates.io JSON")
    return make_result(
        name, category, target_value, found=True, url=f"https://crates.io/crates/{quote(pkg)}",
        data={"name": crate.get("name"), "max_version": crate.get("max_version"), "downloads": crate.get("downloads"), "repository": crate.get("repository")},
    )


def _h_pkg_nuget_lookup(name: str, category: str, target_value: str) -> dict[str, Any]:
    q = _clean_query(target_value)
    if not q:
        return make_result(name, category, target_value, found=False, error="Empty query")
    url = f"https://azuresearch-usnc.nuget.org/query?q={quote(q)}&take=5"
    resp, err, _ = safe_get(url, timeout=8)
    if err or resp is None:
        return make_result(name, category, target_value, found=False, url=url, error=err or "No response")
    if resp.status_code != 200:
        return make_result(name, category, target_value, found=False, url=url, data={"http_status": resp.status_code}, error=f"HTTP {resp.status_code}")
    js = safe_json(resp)
    items = js.get("data") if isinstance(js, dict) else None
    if not isinstance(items, list) or not items:
        return make_result(name, category, target_value, found=False, url=url, data={"totalHits": 0})
    top = items[0]
    return make_result(
        name, category, target_value, found=True, url=f"https://www.nuget.org/packages/{top.get('id')}",
        data={"packages": [{"id": p.get("id"), "version": p.get("version"), "totalDownloads": p.get("totalDownloads")} for p in items[:5]]},
    )


def _h_pkg_packagist_lookup(name: str, category: str, target_value: str) -> dict[str, Any]:
    q = _clean_query(target_value)
    if not q:
        return make_result(name, category, target_value, found=False, error="Empty query")
    if "/" in q and " " not in q:
        url = f"https://packagist.org/packages/{q}.json"
        resp, err, _ = safe_get(url, timeout=8)
        if resp is not None and resp.status_code == 200:
            js = safe_json(resp)
            pkg = js.get("package") if isinstance(js, dict) else None
            if isinstance(pkg, dict):
                return make_result(
                    name, category, target_value, found=True, url=f"https://packagist.org/packages/{q}",
                    data={"name": pkg.get("name"), "downloads": (pkg.get("downloads") or {}).get("total"), "repository": pkg.get("repository")},
                )
    url = f"https://packagist.org/search.json?q={quote(q)}&per_page=5"
    resp, err, _ = safe_get(url, timeout=8)
    if err or resp is None:
        return make_result(name, category, target_value, found=False, url=url, error=err or "No response")
    if resp.status_code != 200:
        return make_result(name, category, target_value, found=False, url=url, data={"http_status": resp.status_code}, error=f"HTTP {resp.status_code}")
    js = safe_json(resp)
    res = js.get("results") if isinstance(js, dict) else None
    if not isinstance(res, list) or not res:
        return make_result(name, category, target_value, found=False, url=url, data={"results": 0})
    return make_result(name, category, target_value, found=True, url=res[0].get("url") or url, data={"packages": res[:5]})


def _h_pkg_go_module_lookup(name: str, category: str, target_value: str) -> dict[str, Any]:
    mod = _clean_query(target_value)
    if not mod:
        return make_result(name, category, target_value, found=False, error="Empty query")
    if "/" not in mod:
        url = f"https://pkg.go.dev/search?q={quote(mod)}"
        resp, err, _ = safe_get(url, headers=_BROWSER_HEADERS, timeout=8)
        if err or resp is None:
            return make_result(name, category, target_value, found=False, url=url, error=err or "No response")
        found = resp.status_code == 200 and "SearchSnippet" in (resp.text or "")
        return make_result(name, category, target_value, found=found, url=url, data={"http_status": resp.status_code})
    url = f"https://proxy.golang.org/{mod}/@v/list"
    resp, err, _ = safe_get(url, timeout=8)
    if err or resp is None:
        return make_result(name, category, target_value, found=False, url=url, error=err or "No response")
    if resp.status_code != 200 or not (resp.text or "").strip():
        return make_result(name, category, target_value, found=False, url=url, data={"http_status": resp.status_code}, error=f"HTTP {resp.status_code}" if resp.status_code != 200 else None)
    versions = [v.strip() for v in resp.text.splitlines() if v.strip()]
    return make_result(name, category, target_value, found=True, url=f"https://pkg.go.dev/{mod}", data={"module": mod, "versions": versions[-10:]})


def _h_pkg_pubdev_lookup(name: str, category: str, target_value: str) -> dict[str, Any]:
    pkg = _clean_query(target_value)
    if not pkg:
        return make_result(name, category, target_value, found=False, error="Empty query")
    url = f"https://pub.dev/api/packages/{quote(pkg)}"
    resp, err, _ = safe_get(url, timeout=8)
    if err or resp is None:
        return make_result(name, category, target_value, found=False, url=url, error=err or "No response")
    if resp.status_code != 200:
        return make_result(name, category, target_value, found=False, url=url, data={"http_status": resp.status_code}, error=f"HTTP {resp.status_code}")
    js = safe_json(resp)
    if not isinstance(js, dict) or not js.get("name"):
        return make_result(name, category, target_value, found=False, url=url, error="Invalid pub.dev JSON")
    latest = (js.get("latest") or {}).get("version")
    return make_result(name, category, target_value, found=True, url=f"https://pub.dev/packages/{quote(pkg)}", data={"name": js.get("name"), "latest_version": latest})


def _h_pkg_hex_lookup(name: str, category: str, target_value: str) -> dict[str, Any]:
    pkg = _clean_query(target_value)
    if not pkg:
        return make_result(name, category, target_value, found=False, error="Empty query")
    url = f"https://hex.pm/api/packages/{quote(pkg)}"
    resp, err, _ = safe_get(url, timeout=8)
    if err or resp is None:
        return make_result(name, category, target_value, found=False, url=url, error=err or "No response")
    if resp.status_code != 200:
        return make_result(name, category, target_value, found=False, url=url, data={"http_status": resp.status_code}, error=f"HTTP {resp.status_code}")
    js = safe_json(resp)
    if not isinstance(js, dict) or not js.get("name"):
        return make_result(name, category, target_value, found=False, url=url, error="Invalid Hex JSON")
    return make_result(
        name, category, target_value, found=True, url=js.get("html_url") or f"https://hex.pm/packages/{quote(pkg)}",
        data={"name": js.get("name"), "downloads": js.get("downloads"), "licenses": (js.get("meta") or {}).get("licenses")},
    )


def _h_pkg_maintainer_correlation(name: str, category: str, target_value: str) -> dict[str, Any]:
    pkg = _clean_query(target_value)
    if not pkg:
        return make_result(name, category, target_value, found=False, error="Empty query")
    corr: dict[str, Any] = {}
    r_py, _, _ = safe_get(f"https://pypi.org/pypi/{quote(pkg)}/json", timeout=6)
    if r_py is not None and r_py.status_code == 200:
        info = (safe_json(r_py) or {}).get("info") or {}
        if info.get("author") or info.get("maintainer"):
            corr["pypi"] = {"author": info.get("author"), "maintainer": info.get("maintainer"), "author_email": info.get("author_email")}
    r_npm, _, _ = safe_get(f"https://registry.npmjs.org/{quote(pkg, safe='@/')}", timeout=6)
    if r_npm is not None and r_npm.status_code == 200:
        js = safe_json(r_npm) or {}
        if js.get("maintainers"):
            corr["npm"] = [m.get("name") for m in js["maintainers"][:10]]
    if not corr:
        return make_result(name, category, target_value, found=False, data={"package": pkg})
    return make_result(name, category, target_value, found=True, data={"package": pkg, "maintainers_by_registry": corr})


def _h_pkg_publication_timeline(name: str, category: str, target_value: str) -> dict[str, Any]:
    pkg = _clean_query(target_value)
    if not pkg:
        return make_result(name, category, target_value, found=False, error="Empty query")
    r_npm, _, _ = safe_get(f"https://registry.npmjs.org/{quote(pkg, safe='@/')}", timeout=6)
    if r_npm is not None and r_npm.status_code == 200:
        times = (safe_json(r_npm) or {}).get("time") or {}
        if isinstance(times, dict) and times:
            entries = [(k, v) for k, v in times.items() if k not in ("created", "modified")]
            return make_result(
                name, category, target_value, found=True, url=f"https://www.npmjs.com/package/{pkg}",
                data={"registry": "npm", "created": times.get("created"), "modified": times.get("modified"), "recent_releases": entries[-8:]},
            )
    r_py, _, _ = safe_get(f"https://pypi.org/pypi/{quote(pkg)}/json", timeout=6)
    if r_py is not None and r_py.status_code == 200:
        rels = (safe_json(r_py) or {}).get("releases") or {}
        if isinstance(rels, dict) and rels:
            return make_result(
                name, category, target_value, found=True, url=f"https://pypi.org/project/{quote(pkg)}/#history",
                data={"registry": "pypi", "version_count": len(rels), "recent_versions": list(rels.keys())[-10:]},
            )
    return make_result(name, category, target_value, found=False, data={"package": pkg})


def _h_pkg_dependency_graph(name: str, category: str, target_value: str) -> dict[str, Any]:
    pkg = _clean_query(target_value)
    if not pkg:
        return make_result(name, category, target_value, found=False, error="Empty query")
    r_py, _, _ = safe_get(f"https://pypi.org/pypi/{quote(pkg)}/json", timeout=6)
    if r_py is not None and r_py.status_code == 200:
        reqs = ((safe_json(r_py) or {}).get("info") or {}).get("requires_dist") or []
        if reqs:
            return make_result(name, category, target_value, found=True, url=f"https://pypi.org/project/{quote(pkg)}/", data={"registry": "pypi", "dependencies": reqs[:25]})
    r_npm, _, _ = safe_get(f"https://registry.npmjs.org/{quote(pkg, safe='@/')}/latest", timeout=6)
    if r_npm is not None and r_npm.status_code == 200:
        deps = (safe_json(r_npm) or {}).get("dependencies") or {}
        if deps:
            return make_result(name, category, target_value, found=True, url=f"https://www.npmjs.com/package/{pkg}", data={"registry": "npm", "dependencies": deps})
    return make_result(name, category, target_value, found=False, data={"package": pkg})


def _h_pkg_download_trend_collector(name: str, category: str, target_value: str) -> dict[str, Any]:
    pkg = _clean_query(target_value)
    if not pkg:
        return make_result(name, category, target_value, found=False, error="Empty query")
    trends: dict[str, Any] = {}
    r_npm, _, _ = safe_get(f"https://api.npmjs.org/downloads/point/last-month/{quote(pkg, safe='@/')}", timeout=6)
    if r_npm is not None and r_npm.status_code == 200:
        js = safe_json(r_npm) or {}
        if js.get("downloads") is not None:
            trends["npm_last_month"] = js.get("downloads")
    r_py, _, _ = safe_get(f"https://pypistats.org/api/packages/{quote(pkg)}/recent", timeout=6)
    if r_py is not None and r_py.status_code == 200:
        js = (safe_json(r_py) or {}).get("data") or {}
        if js:
            trends["pypi_recent"] = js
    if not trends:
        return make_result(name, category, target_value, found=False, data={"package": pkg})
    return make_result(name, category, target_value, found=True, data={"package": pkg, "download_trends": trends})


def _h_pkg_version_diff_analyzer(name: str, category: str, target_value: str) -> dict[str, Any]:
    pkg = _clean_query(target_value)
    if not pkg:
        return make_result(name, category, target_value, found=False, error="Empty query")
    r_py, _, _ = safe_get(f"https://pypi.org/pypi/{quote(pkg)}/json", timeout=6)
    if r_py is not None and r_py.status_code == 200:
        rels = list(((safe_json(r_py) or {}).get("releases") or {}).keys())
        if len(rels) >= 2:
            return make_result(
                name, category, target_value, found=True, url=f"https://pypi.org/project/{quote(pkg)}/#history",
                data={"registry": "pypi", "previous_version": rels[-2], "latest_version": rels[-1], "total_versions": len(rels)},
            )
    r_npm, _, _ = safe_get(f"https://registry.npmjs.org/{quote(pkg, safe='@/')}", timeout=6)
    if r_npm is not None and r_npm.status_code == 200:
        vers = list(((safe_json(r_npm) or {}).get("versions") or {}).keys())
        if len(vers) >= 2:
            return make_result(
                name, category, target_value, found=True, url=f"https://www.npmjs.com/package/{pkg}",
                data={"registry": "npm", "previous_version": vers[-2], "latest_version": vers[-1], "total_versions": len(vers)},
            )
    return make_result(name, category, target_value, found=False, data={"package": pkg})


def _h_pkg_license_compatibility(name: str, category: str, target_value: str) -> dict[str, Any]:
    pkg = _clean_query(target_value)
    if not pkg:
        return make_result(name, category, target_value, found=False, error="Empty query")
    lic: str | None = None
    src_url: str | None = None
    r_py, _, _ = safe_get(f"https://pypi.org/pypi/{quote(pkg)}/json", timeout=6)
    if r_py is not None and r_py.status_code == 200:
        lic = ((safe_json(r_py) or {}).get("info") or {}).get("license")
        src_url = f"https://pypi.org/project/{quote(pkg)}/"
    if not lic:
        r_npm, _, _ = safe_get(f"https://registry.npmjs.org/{quote(pkg, safe='@/')}/latest", timeout=6)
        if r_npm is not None and r_npm.status_code == 200:
            lic = (safe_json(r_npm) or {}).get("license")
            src_url = f"https://www.npmjs.com/package/{pkg}"
    if not lic:
        return make_result(name, category, target_value, found=False, data={"package": pkg})
    norm = str(lic).strip().upper()
    compat = "copyleft_viral" if any(c in norm for c in _COPYLEFT_LICENSES) else ("permissive_commercial_ok" if any(p in norm for p in _PERMISSIVE_LICENSES) else "review_required")
    return make_result(name, category, target_value, found=True, url=src_url, data={"package": pkg, "license": lic, "compatibility": compat})


def _h_pkg_repo_link_validator(name: str, category: str, target_value: str) -> dict[str, Any]:
    pkg = _clean_query(target_value)
    if not pkg:
        return make_result(name, category, target_value, found=False, error="Empty query")
    repo_url: str | None = None
    r_py, _, _ = safe_get(f"https://pypi.org/pypi/{quote(pkg)}/json", timeout=6)
    if r_py is not None and r_py.status_code == 200:
        urls = ((safe_json(r_py) or {}).get("info") or {}).get("project_urls") or {}
        repo_url = urls.get("Source") or urls.get("Repository") or urls.get("Homepage")
    if not repo_url:
        r_npm, _, _ = safe_get(f"https://registry.npmjs.org/{quote(pkg, safe='@/')}/latest", timeout=6)
        if r_npm is not None and r_npm.status_code == 200:
            repo = ((safe_json(r_npm) or {}).get("repository") or {}).get("url")
            if isinstance(repo, str):
                repo_url = repo.replace("git+", "").removesuffix(".git")
    if not repo_url or not repo_url.startswith("http"):
        return make_result(name, category, target_value, found=False, data={"package": pkg, "repo_url": repo_url})
    r_chk, err, _ = safe_get(repo_url, timeout=6)
    reachable = r_chk is not None and r_chk.status_code < 400
    return make_result(
        name, category, target_value, found=True, url=repo_url,
        data={"package": pkg, "repo_url": repo_url, "reachable": reachable, "http_status": r_chk.status_code if r_chk else None, "error": err},
    )


def _h_pkg_release_signature_checker(name: str, category: str, target_value: str) -> dict[str, Any]:
    pkg = _clean_query(target_value)
    if not pkg:
        return make_result(name, category, target_value, found=False, error="Empty query")
    r_py, _, _ = safe_get(f"https://pypi.org/pypi/{quote(pkg)}/json", timeout=6)
    if r_py is not None and r_py.status_code == 200:
        urls = (safe_json(r_py) or {}).get("urls") or []
        if urls:
            has_sig = any(u.get("has_sig") for u in urls if isinstance(u, dict))
            digests = [u.get("digests", {}).get("sha256") for u in urls[:3] if isinstance(u, dict)]
            return make_result(
                name, category, target_value, found=True, url=f"https://pypi.org/project/{quote(pkg)}/#files",
                data={"registry": "pypi", "has_pgp_signature": has_sig, "sha256_digests": digests},
            )
    r_npm, _, _ = safe_get(f"https://registry.npmjs.org/{quote(pkg, safe='@/')}/latest", timeout=6)
    if r_npm is not None and r_npm.status_code == 200:
        dist = (safe_json(r_npm) or {}).get("dist") or {}
        if dist.get("signatures") or dist.get("attestations") or dist.get("integrity"):
            return make_result(
                name, category, target_value, found=True, url=f"https://www.npmjs.com/package/{pkg}",
                data={"registry": "npm", "has_signatures": bool(dist.get("signatures")), "has_attestations": bool(dist.get("attestations")), "integrity": dist.get("integrity")},
            )
    return make_result(name, category, target_value, found=False, data={"package": pkg})


def _h_pkg_deprecation_detector(name: str, category: str, target_value: str) -> dict[str, Any]:
    pkg = _clean_query(target_value)
    if not pkg:
        return make_result(name, category, target_value, found=False, error="Empty query")
    r_npm, _, _ = safe_get(f"https://registry.npmjs.org/{quote(pkg, safe='@/')}/latest", timeout=6)
    if r_npm is not None and r_npm.status_code == 200:
        js = safe_json(r_npm) or {}
        dep = js.get("deprecated")
        return make_result(
            name, category, target_value, found=True, url=f"https://www.npmjs.com/package/{pkg}",
            data={"registry": "npm", "deprecated": bool(dep), "deprecation_message": dep},
        )
    r_py, _, _ = safe_get(f"https://pypi.org/pypi/{quote(pkg)}/json", timeout=6)
    if r_py is not None and r_py.status_code == 200:
        info = (safe_json(r_py) or {}).get("info") or {}
        classifiers = info.get("classifiers") or []
        inactive = any("Development Status :: 7 - Inactive" in c for c in classifiers)
        yanked = bool(info.get("yanked"))
        return make_result(
            name, category, target_value, found=True, url=f"https://pypi.org/project/{quote(pkg)}/",
            data={"registry": "pypi", "inactive_classifier": inactive, "yanked": yanked},
        )
    return make_result(name, category, target_value, found=False, data={"package": pkg})


def _h_pkg_typosquat_similarity(name: str, category: str, target_value: str) -> dict[str, Any]:
    pkg = _clean_query(target_value).lower().lstrip("@").split("/")[-1]
    if not pkg:
        return make_result(name, category, target_value, found=False, error="Empty query")
    matches = []
    for pop in _POPULAR_PACKAGES:
        if pkg != pop:
            dist = _levenshtein(pkg, pop)
            if dist <= 2:
                matches.append({"popular_package": pop, "edit_distance": dist})
    if not matches:
        return make_result(name, category, target_value, found=False, data={"package": pkg, "typosquat_candidates": []})
    return make_result(
        name, category, target_value, found=True,
        data={"package": pkg, "warning": "Close edit distance to popular package(s)", "typosquat_candidates": matches},
    )


_CUSTOM_HANDLERS: dict[str, Callable[[str, str, str], dict[str, Any]]] = {
    "check_git_public_repo_search": _h_git_public_repo_search,
    "check_git_commit_author_analyzer": _h_git_commit_author_analyzer,
    "check_git_commit_email_classifier": _h_git_commit_email_classifier,
    "check_git_org_membership_parser": _h_git_org_membership_parser,
    "check_git_contribution_calendar_parser": _h_git_contribution_calendar_parser,
    "check_git_repo_language_summary": _h_git_repo_language_summary,
    "check_git_repo_dependency_parser": _h_git_repo_dependency_parser,
    "check_git_package_maintainer_lookup": _h_git_package_maintainer_lookup,
    "check_git_release_history_parser": _h_git_release_history_parser,
    "check_git_issue_author_analyzer": _h_git_issue_author_analyzer,
    "check_git_pull_request_analyzer": _h_git_pull_request_analyzer,
    "check_git_code_review_activity_summary": _h_git_code_review_activity_summary,
    "check_git_readme_contact_extractor": _h_git_readme_contact_extractor,
    "check_git_repo_license_analyzer": _h_git_repo_license_analyzer,
    "check_git_repo_secret_pattern_warning": _h_git_repo_secret_pattern_warning,
    "check_git_repo_archival_status": _h_git_repo_archival_status,
    "check_git_fork_network_mapper": _h_git_fork_network_mapper,
    "check_git_repo_ownership_timeline": _h_git_repo_ownership_timeline,
    "check_git_developer_timezone_estimator": _h_git_developer_timezone_estimator,
    "check_git_coding_activity_heatmap": _h_git_coding_activity_heatmap,
    "check_pkg_pypi_lookup": _h_pkg_pypi_lookup,
    "check_pkg_npm_lookup": _h_pkg_npm_lookup,
    "check_pkg_maven_lookup": _h_pkg_maven_lookup,
    "check_pkg_rubygems_lookup": _h_pkg_rubygems_lookup,
    "check_pkg_crates_lookup": _h_pkg_crates_lookup,
    "check_pkg_nuget_lookup": _h_pkg_nuget_lookup,
    "check_pkg_packagist_lookup": _h_pkg_packagist_lookup,
    "check_pkg_go_module_lookup": _h_pkg_go_module_lookup,
    "check_pkg_pubdev_lookup": _h_pkg_pubdev_lookup,
    "check_pkg_hex_lookup": _h_pkg_hex_lookup,
    "check_pkg_maintainer_correlation": _h_pkg_maintainer_correlation,
    "check_pkg_publication_timeline": _h_pkg_publication_timeline,
    "check_pkg_dependency_graph": _h_pkg_dependency_graph,
    "check_pkg_download_trend_collector": _h_pkg_download_trend_collector,
    "check_pkg_version_diff_analyzer": _h_pkg_version_diff_analyzer,
    "check_pkg_license_compatibility": _h_pkg_license_compatibility,
    "check_pkg_repo_link_validator": _h_pkg_repo_link_validator,
    "check_pkg_release_signature_checker": _h_pkg_release_signature_checker,
    "check_pkg_deprecation_detector": _h_pkg_deprecation_detector,
    "check_pkg_typosquat_similarity": _h_pkg_typosquat_similarity,
}


# ---------------------------------------------------------------------------
# Generic JSON / HTML / Dork Probes for Modules 2661-2920
# ---------------------------------------------------------------------------

def _probe_json_api(
    module_name: str,
    category: str,
    target_value: str,
    url_template: str,
    *,
    results_path: tuple[Any, ...] = (),
) -> dict[str, Any]:
    q = _clean_query(target_value)
    if not q:
        return make_result(module_name, category, target_value, found=False, error="Empty query")
    url = _format_url(url_template, q)
    resp, err, _ = safe_get(url, headers={"Accept": "application/json, text/plain, */*"}, timeout=8)
    if err or resp is None:
        return make_result(module_name, category, target_value, found=False, url=url, error=err or "No response")
    if resp.status_code in (401, 403, 404, 422, 429) or resp.status_code >= 500:
        return make_result(module_name, category, target_value, found=False, url=url, data={"http_status": resp.status_code}, error=f"HTTP {resp.status_code}")
    payload = safe_json(resp)
    if payload is None:
        return make_result(module_name, category, target_value, found=False, url=url, data={"http_status": resp.status_code}, error="Non-JSON response")
    extracted = _extract_nested(payload, results_path) if results_path else payload
    if isinstance(extracted, list):
        if not extracted:
            return make_result(module_name, category, target_value, found=False, url=url, data={"count": 0})
        return make_result(module_name, category, target_value, found=True, url=url, data={"count": len(extracted), "items": extracted[:5]})
    if isinstance(extracted, dict):
        if not extracted or (extracted.get("total_count") == 0) or (extracted.get("count") == 0):
            return make_result(module_name, category, target_value, found=False, url=url, data={"empty": True})
        return make_result(module_name, category, target_value, found=True, url=url, data={"record": extracted})
    if isinstance(extracted, (str, int, float)) and str(extracted).strip():
        return make_result(module_name, category, target_value, found=True, url=url, data={"value": extracted})
    return make_result(module_name, category, target_value, found=False, url=url, data={"empty": True})


def _probe_html_endpoint(
    module_name: str,
    category: str,
    target_value: str,
    url_template: str,
    *,
    positive_markers: tuple[str, ...] = (),
    not_found_markers: tuple[str, ...] = (),
) -> dict[str, Any]:
    q = _clean_query(target_value)
    if not q:
        return make_result(module_name, category, target_value, found=False, error="Empty query")
    url = _format_url(url_template, q)
    resp, err, _ = safe_get(url, headers=_BROWSER_HEADERS, timeout=8)
    if err or resp is None:
        return make_result(module_name, category, target_value, found=False, url=url, error=err or "No response")
    if resp.status_code in (401, 403, 404, 429) or resp.status_code >= 500:
        return make_result(module_name, category, target_value, found=False, url=url, data={"http_status": resp.status_code}, error=f"HTTP {resp.status_code}")
    body = resp.text or ""
    low = body.lower()
    if any(m in low for m in _BOT_MARKERS):
        return make_result(module_name, category, target_value, found=False, url=url, data={"http_status": resp.status_code, "bot_gate": True}, error="Bot protection")
    if any(m in low for m in (*_DEFAULT_NOT_FOUND, *not_found_markers)):
        return make_result(module_name, category, target_value, found=False, url=url, data={"http_status": resp.status_code})
    title_match = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    title = re.sub(r"\s+", " ", title_match.group(1)).strip() if title_match else ""
    if positive_markers:
        matched = [m for m in positive_markers if m.lower() in low]
        if not matched:
            return make_result(module_name, category, target_value, found=False, url=url, data={"http_status": resp.status_code, "title": title})
    elif q.lower() not in low:
        return make_result(module_name, category, target_value, found=False, url=url, data={"http_status": resp.status_code, "title": title})
    return make_result(module_name, category, target_value, found=True, url=url, data={"http_status": resp.status_code, "title": title[:160]})


def _probe_dork(
    module_name: str,
    category: str,
    target_value: str,
    site_domain: str,
    *,
    extra_terms: str = "",
) -> dict[str, Any]:
    q = _clean_query(target_value)
    if not q:
        return make_result(module_name, category, target_value, found=False, error="Empty query")
    dork_query = f'site:{site_domain} "{q}"'
    if extra_terms:
        dork_query = f"{dork_query} {extra_terms}"
    hits, errors = _dork_ddg_bing(dork_query, limit=6)
    if not hits:
        return make_result(
            module_name, category, target_value, found=False,
            url=f"https://{site_domain}",
            data={"query": dork_query, "hit_count": 0},
            error="; ".join(errors) if errors else None,
        )
    return make_result(
        module_name, category, target_value, found=True,
        url=hits[0].get("url") or f"https://{site_domain}",
        data={"query": dork_query, "hit_count": len(hits), "hits": hits[:5]},
    )


def _custom_spec(mod_id: int, name: str, category: str, target_types: tuple[str, ...], priority: int = 1) -> dict[str, Any]:
    return {"id": mod_id, "name": name, "category": category, "kind": "custom", "target_types": target_types, "priority": priority}


def _json_spec(
    mod_id: int, name: str, category: str, url: str, target_types: tuple[str, ...],
    *, results_path: tuple[Any, ...] = (), priority: int = 2,
) -> dict[str, Any]:
    return {
        "id": mod_id, "name": name, "category": category, "kind": "json",
        "url": url, "results_path": results_path, "target_types": target_types, "priority": priority,
    }


def _html_spec(
    mod_id: int, name: str, category: str, url: str, target_types: tuple[str, ...],
    *, positive: tuple[str, ...] = (), not_found: tuple[str, ...] = (), priority: int = 3,
) -> dict[str, Any]:
    return {
        "id": mod_id, "name": name, "category": category, "kind": "html",
        "url": url, "positive": positive, "not_found": not_found, "target_types": target_types, "priority": priority,
    }


def _dork_spec(
    mod_id: int, name: str, category: str, domain: str, target_types: tuple[str, ...],
    *, extra: str = "", priority: int = 4,
) -> dict[str, Any]:
    return {
        "id": mod_id, "name": name, "category": category, "kind": "dork",
        "domain": domain, "extra": extra, "target_types": target_types, "priority": priority,
    }


_USER_OR_KW = ("username", "keyword", "company", "domain")
_PKG_TARGETS = ("package", "keyword")
_DEV_TARGETS = ("username", "email", "keyword", "company")
_ALL_TARGETS = ("username", "package", "email", "domain", "company", "keyword")


MODULE_SPECS: tuple[dict[str, Any], ...] = (
    # 2621-2640: Git & Developer Footprints (101-120)
    _custom_spec(2621, "check_git_public_repo_search", "git_footprints", ("username", "package", "domain", "company", "keyword")),
    _custom_spec(2622, "check_git_commit_author_analyzer", "git_footprints", ("username", "email", "keyword")),
    _custom_spec(2623, "check_git_commit_email_classifier", "git_footprints", ("username", "email", "domain")),
    _custom_spec(2624, "check_git_org_membership_parser", "git_footprints", ("username", "company")),
    _custom_spec(2625, "check_git_contribution_calendar_parser", "git_footprints", ("username",)),
    _custom_spec(2626, "check_git_repo_language_summary", "git_footprints", ("username", "package", "keyword")),
    _custom_spec(2627, "check_git_repo_dependency_parser", "git_footprints", ("package", "keyword", "username")),
    _custom_spec(2628, "check_git_package_maintainer_lookup", "git_footprints", ("username", "package", "email")),
    _custom_spec(2629, "check_git_release_history_parser", "git_footprints", ("package", "keyword", "username")),
    _custom_spec(2630, "check_git_issue_author_analyzer", "git_footprints", ("username", "email")),
    _custom_spec(2631, "check_git_pull_request_analyzer", "git_footprints", ("username", "email")),
    _custom_spec(2632, "check_git_code_review_activity_summary", "git_footprints", ("username",)),
    _custom_spec(2633, "check_git_readme_contact_extractor", "git_footprints", ("package", "keyword", "domain")),
    _custom_spec(2634, "check_git_repo_license_analyzer", "git_footprints", ("package", "keyword")),
    _custom_spec(2635, "check_git_repo_secret_pattern_warning", "git_footprints", ("package", "keyword", "company")),
    _custom_spec(2636, "check_git_repo_archival_status", "git_footprints", ("package", "keyword")),
    _custom_spec(2637, "check_git_fork_network_mapper", "git_footprints", ("package", "keyword")),
    _custom_spec(2638, "check_git_repo_ownership_timeline", "git_footprints", ("package", "keyword", "company")),
    _custom_spec(2639, "check_git_developer_timezone_estimator", "git_footprints", ("username", "email")),
    _custom_spec(2640, "check_git_coding_activity_heatmap", "git_footprints", ("username",)),

    # 2641-2660: Packages & Software (121-140)
    _custom_spec(2641, "check_pkg_pypi_lookup", "packages", _PKG_TARGETS),
    _custom_spec(2642, "check_pkg_npm_lookup", "packages", _PKG_TARGETS),
    _custom_spec(2643, "check_pkg_maven_lookup", "packages", _PKG_TARGETS),
    _custom_spec(2644, "check_pkg_rubygems_lookup", "packages", _PKG_TARGETS),
    _custom_spec(2645, "check_pkg_crates_lookup", "packages", _PKG_TARGETS),
    _custom_spec(2646, "check_pkg_nuget_lookup", "packages", _PKG_TARGETS),
    _custom_spec(2647, "check_pkg_packagist_lookup", "packages", _PKG_TARGETS),
    _custom_spec(2648, "check_pkg_go_module_lookup", "packages", _PKG_TARGETS),
    _custom_spec(2649, "check_pkg_pubdev_lookup", "packages", _PKG_TARGETS),
    _custom_spec(2650, "check_pkg_hex_lookup", "packages", _PKG_TARGETS),
    _custom_spec(2651, "check_pkg_maintainer_correlation", "packages", ("package", "username", "email")),
    _custom_spec(2652, "check_pkg_publication_timeline", "packages", ("package",)),
    _custom_spec(2653, "check_pkg_dependency_graph", "packages", ("package",)),
    _custom_spec(2654, "check_pkg_download_trend_collector", "packages", ("package",)),
    _custom_spec(2655, "check_pkg_version_diff_analyzer", "packages", ("package",)),
    _custom_spec(2656, "check_pkg_license_compatibility", "packages", ("package",)),
    _custom_spec(2657, "check_pkg_repo_link_validator", "packages", ("package",)),
    _custom_spec(2658, "check_pkg_release_signature_checker", "packages", ("package",)),
    _custom_spec(2659, "check_pkg_deprecation_detector", "packages", ("package",)),
    _custom_spec(2660, "check_pkg_typosquat_similarity", "packages", ("package",)),

    # 2661-2700: Alternative Git Forges, Code Hosting & Snippets (40)
    _json_spec(2661, "check_gitlab_user_api", "code_hosting", "https://gitlab.com/api/v4/users?username={q}", ("username", "email")),
    _json_spec(2662, "check_gitlab_projects_api", "code_hosting", "https://gitlab.com/api/v4/projects?search={q}&per_page=5", _USER_OR_KW),
    _json_spec(2663, "check_gitlab_groups_api", "code_hosting", "https://gitlab.com/api/v4/groups?search={q}&per_page=5", ("company", "keyword", "username")),
    _json_spec(2664, "check_bitbucket_workspace_api", "code_hosting", "https://api.bitbucket.org/2.0/workspaces/{q}", ("username", "company")),
    _json_spec(2665, "check_bitbucket_repos_api", "code_hosting", "https://api.bitbucket.org/2.0/repositories/{q}", ("username", "company")),
    _json_spec(2666, "check_codeberg_user_api", "code_hosting", "https://codeberg.org/api/v1/users/{q}", ("username",)),
    _json_spec(2667, "check_codeberg_repos_api", "code_hosting", "https://codeberg.org/api/v1/repos/search?q={q}&limit=5", _USER_OR_KW, results_path=("data",)),
    _json_spec(2668, "check_gitea_com_user_api", "code_hosting", "https://gitea.com/api/v1/users/{q}", ("username",)),
    _json_spec(2669, "check_gitea_com_repos_api", "code_hosting", "https://gitea.com/api/v1/repos/search?q={q}&limit=5", _USER_OR_KW, results_path=("data",)),
    _html_spec(2670, "check_sourcehut_user_profile", "code_hosting", "https://sr.ht/~{q}/", ("username",)),
    _json_spec(2671, "check_github_gists_user_api", "code_hosting", "https://api.github.com/users/{q}/gists?per_page=5", ("username",)),
    _json_spec(2672, "check_launchpad_person_api", "code_hosting", "https://api.launchpad.net/1.0/~{q}", ("username",)),
    _json_spec(2673, "check_launchpad_project_api", "code_hosting", "https://api.launchpad.net/1.0/{q}", ("package", "keyword")),
    _json_spec(2674, "check_sourceforge_project_api", "code_hosting", "https://sourceforge.net/rest/p/{q}", ("package", "keyword")),
    _json_spec(2675, "check_debian_salsa_user_api", "code_hosting", "https://salsa.debian.org/api/v4/users?username={q}", ("username",)),
    _json_spec(2676, "check_debian_salsa_projects_api", "code_hosting", "https://salsa.debian.org/api/v4/projects?search={q}&per_page=5", ("package", "keyword")),
    _json_spec(2677, "check_gnome_gitlab_user_api", "code_hosting", "https://gitlab.gnome.org/api/v4/users?username={q}", ("username",)),
    _json_spec(2678, "check_kde_invent_user_api", "code_hosting", "https://invent.kde.org/api/v4/users?username={q}", ("username",)),
    _json_spec(2679, "check_freedesktop_gitlab_api", "code_hosting", "https://gitlab.freedesktop.org/api/v4/projects?search={q}&per_page=5", ("package", "keyword")),
    _json_spec(2680, "check_framagit_user_api", "code_hosting", "https://framagit.org/api/v4/users?username={q}", ("username",)),
    _json_spec(2681, "check_notabug_user_api", "code_hosting", "https://notabug.org/api/v1/users/{q}", ("username",)),
    _json_spec(2682, "check_disroot_git_user_api", "code_hosting", "https://git.disroot.org/api/v1/users/{q}", ("username",)),
    _json_spec(2683, "check_pagure_project_api", "code_hosting", "https://pagure.io/api/0/{q}", ("package", "keyword")),
    _json_spec(2684, "check_fedora_pagure_user_api", "code_hosting", "https://src.fedoraproject.org/api/0/user/{q}", ("username",)),
    _json_spec(2685, "check_gitee_user_api", "code_hosting", "https://gitee.com/api/v5/users/{q}", ("username",)),
    _html_spec(2686, "check_savannah_gnu_project", "code_hosting", "https://savannah.gnu.org/projects/{q}/", ("package", "keyword")),
    _html_spec(2687, "check_kernel_org_git_dork", "code_hosting", "https://git.kernel.org/pub/scm/?q={q}", ("package", "keyword")),
    _html_spec(2688, "check_freebsd_cgit_repos", "code_hosting", "https://cgit.freebsd.org/ports/log/?qt=grep&q={q}", ("package", "keyword")),
    _html_spec(2689, "check_codepen_user_profile", "code_hosting", "https://codepen.io/{q}", ("username",)),
    _html_spec(2690, "check_replit_user_profile", "code_hosting", "https://replit.com/@{q}", ("username",)),
    _html_spec(2691, "check_glitch_user_profile", "code_hosting", "https://glitch.com/@{q}", ("username",)),
    _html_spec(2692, "check_observablehq_profile", "code_hosting", "https://observablehq.com/@{q}", ("username",)),
    _html_spec(2693, "check_kaggle_code_profile", "code_hosting", "https://www.kaggle.com/{q}/code", ("username",)),
    _dork_spec(2694, "check_codesandbox_dork", "code_hosting", "codesandbox.io", _USER_OR_KW),
    _dork_spec(2695, "check_stackblitz_dork", "code_hosting", "stackblitz.com", _USER_OR_KW),
    _dork_spec(2696, "check_jsfiddle_dork", "code_hosting", "jsfiddle.net", _USER_OR_KW),
    _dork_spec(2697, "check_pastebin_code_dork", "code_hosting", "pastebin.com", _ALL_TARGETS),
    _dork_spec(2698, "check_apache_gitbox_dork", "code_hosting", "gitbox.apache.org", ("package", "keyword", "username")),
    _dork_spec(2699, "check_eclipse_gitlab_dork", "code_hosting", "gitlab.eclipse.org", ("package", "keyword", "username")),
    _dork_spec(2700, "check_radicle_network_dork", "code_hosting", "app.radicle.xyz", _USER_OR_KW),

    # 2701-2745: Additional Language, System & Specialized Package Registries (45)
    _json_spec(2701, "check_homebrew_formula_api", "package_registries", "https://formulae.brew.sh/api/formula/{q}.json", _PKG_TARGETS),
    _json_spec(2702, "check_homebrew_cask_api", "package_registries", "https://formulae.brew.sh/api/cask/{q}.json", _PKG_TARGETS),
    _json_spec(2703, "check_anaconda_search_api", "package_registries", "https://api.anaconda.org/search?name={q}", _PKG_TARGETS),
    _json_spec(2704, "check_conda_forge_package_api", "package_registries", "https://api.anaconda.org/package/conda-forge/{q}", _PKG_TARGETS),
    _json_spec(2705, "check_cran_r_package_api", "package_registries", "https://crandb.r-pkg.org/{q}", _PKG_TARGETS),
    _json_spec(2706, "check_metacpan_perl_api", "package_registries", "https://fastapi.metacpan.org/v1/release/{q}", _PKG_TARGETS),
    _json_spec(2707, "check_metacpan_author_api", "package_registries", "https://fastapi.metacpan.org/v1/author/{q_upper}", ("username",)),
    _json_spec(2708, "check_hackage_haskell_api", "package_registries", "https://hackage.haskell.org/package/{q}.json", _PKG_TARGETS),
    _json_spec(2709, "check_clojars_clojure_api", "package_registries", "https://clojars.org/api/artifacts/{q}", _PKG_TARGETS),
    _json_spec(2710, "check_cocoapods_trunk_api", "package_registries", "https://trunk.cocoapods.org/api/v1/pods/{q}", _PKG_TARGETS),
    _json_spec(2711, "check_terraform_modules_api", "package_registries", "https://registry.terraform.io/v1/modules/search?q={q}&limit=5", _PKG_TARGETS, results_path=("modules",)),
    _json_spec(2712, "check_terraform_providers_api", "package_registries", "https://registry.terraform.io/v1/providers?q={q}", _PKG_TARGETS, results_path=("providers",)),
    _json_spec(2713, "check_ansible_galaxy_api", "package_registries", "https://galaxy.ansible.com/api/v3/collections/?keywords={q}&limit=5", _PKG_TARGETS, results_path=("data",)),
    _json_spec(2714, "check_puppet_forge_api", "package_registries", "https://forgeapi.puppet.com/v3/modules?query={q}&limit=5", _PKG_TARGETS, results_path=("results",)),
    _json_spec(2715, "check_chef_supermarket_api", "package_registries", "https://supermarket.chef.io/api/v1/cookbooks/{q}", _PKG_TARGETS),
    _json_spec(2716, "check_artifacthub_helm_api", "package_registries", "https://artifacthub.io/api/v1/packages/search?ts_query_web={q}&limit=5", _PKG_TARGETS, results_path=("packages",)),
    _json_spec(2717, "check_snapcraft_store_api", "package_registries", "https://api.snapcraft.io/v2/snaps/find?q={q}", _PKG_TARGETS, results_path=("results",)),
    _json_spec(2718, "check_flathub_apps_api", "package_registries", "https://flathub.org/api/v2/search?q={q}", _PKG_TARGETS, results_path=("hits",)),
    _json_spec(2719, "check_aur_archlinux_api", "package_registries", "https://aur.archlinux.org/rpc/v5/search/{q}", _PKG_TARGETS, results_path=("results",)),
    _json_spec(2720, "check_archlinux_official_api", "package_registries", "https://archlinux.org/packages/search/json/?q={q}", _PKG_TARGETS, results_path=("results",)),
    _json_spec(2721, "check_repology_project_api", "package_registries", "https://repology.org/api/v1/project/{q}", _PKG_TARGETS),
    _json_spec(2722, "check_deps_dev_npm_api", "package_registries", "https://api.deps.dev/v3/systems/npm/packages/{q}", _PKG_TARGETS),
    _json_spec(2723, "check_deps_dev_pypi_api", "package_registries", "https://api.deps.dev/v3/systems/pypi/packages/{q}", _PKG_TARGETS),
    _json_spec(2724, "check_deps_dev_cargo_api", "package_registries", "https://api.deps.dev/v3/systems/cargo/packages/{q}", _PKG_TARGETS),
    _json_spec(2725, "check_jsr_io_package_api", "package_registries", "https://api.jsr.io/packages?query={q}&limit=5", _PKG_TARGETS, results_path=("items",)),
    _json_spec(2726, "check_deno_land_x_api", "package_registries", "https://api.deno.land/modules?query={q}&limit=5", _PKG_TARGETS, results_path=("data", "results")),
    _json_spec(2727, "check_ctan_tex_api", "package_registries", "https://ctan.org/json/2.0/pkg/{q}", _PKG_TARGETS),
    _json_spec(2728, "check_debian_sources_api", "package_registries", "https://sources.debian.org/api/search/{q}/", _PKG_TARGETS, results_path=("results", "exact")),
    _json_spec(2729, "check_fedora_bodhi_api", "package_registries", "https://bodhi.fedoraproject.org/packages/?search={q}", _PKG_TARGETS, results_path=("packages",)),
    _json_spec(2730, "check_chocolatey_odata_dork", "package_registries", "https://community.chocolatey.org/packages/{q}", _PKG_TARGETS),
    _html_spec(2731, "check_luarocks_package", "package_registries", "https://luarocks.org/search?q={q}", _PKG_TARGETS),
    _html_spec(2732, "check_elm_packages", "package_registries", "https://package.elm-lang.org/packages/search?q={q}", _PKG_TARGETS),
    _html_spec(2733, "check_swift_package_index", "package_registries", "https://swiftpackageindex.com/search?query={q}", _PKG_TARGETS),
    _html_spec(2734, "check_alpine_linux_packages", "package_registries", "https://pkgs.alpinelinux.org/packages?name={q}", _PKG_TARGETS),
    _html_spec(2735, "check_nixos_packages_search", "package_registries", "https://search.nixos.org/packages?query={q}", _PKG_TARGETS),
    _html_spec(2736, "check_freebsd_freshports", "package_registries", "https://www.freshports.org/search.php?query={q}", _PKG_TARGETS),
    _dork_spec(2737, "check_bioconductor_dork", "package_registries", "bioconductor.org", _PKG_TARGETS),
    _dork_spec(2738, "check_juliahub_dork", "package_registries", "juliahub.com", _PKG_TARGETS),
    _dork_spec(2739, "check_nimble_directory_dork", "package_registries", "nimble.directory", _PKG_TARGETS),
    _dork_spec(2740, "check_shards_crystal_dork", "package_registries", "shards.info", _PKG_TARGETS),
    _dork_spec(2741, "check_scoop_installer_dork", "package_registries", "scoop.sh", _PKG_TARGETS),
    _dork_spec(2742, "check_winget_run_dork", "package_registries", "winget.run", _PKG_TARGETS),
    _dork_spec(2743, "check_ubuntu_packages_dork", "package_registries", "packages.ubuntu.com", _PKG_TARGETS),
    _dork_spec(2744, "check_stackage_haskell_dork", "package_registries", "stackage.org", _PKG_TARGETS),
    _dork_spec(2745, "check_bower_packages_dork", "package_registries", "bower.io", _PKG_TARGETS),

    # 2746-2780: Container, Artifact, Cloud-Native & OS Image Registries (35)
    _json_spec(2746, "check_dockerhub_search_api", "container_ide", "https://hub.docker.com/v2/search/repositories/?query={q}&page_size=5", ("package", "keyword", "company"), results_path=("results",)),
    _json_spec(2747, "check_dockerhub_user_repos_api", "container_ide", "https://hub.docker.com/v2/repositories/{q}/?page_size=5", ("username", "company"), results_path=("results",)),
    _json_spec(2748, "check_quay_io_repos_api", "container_ide", "https://quay.io/api/v1/find/repositories?query={q}", ("package", "keyword", "company"), results_path=("results",)),
    _json_spec(2749, "check_openvsx_extensions_api", "container_ide", "https://open-vsx.org/api/-/search?query={q}&size=5", _PKG_TARGETS, results_path=("extensions",)),
    _json_spec(2750, "check_jetbrains_plugins_api", "container_ide", "https://plugins.jetbrains.com/api/search/plugins?search={q}&max=5", _PKG_TARGETS, results_path=("plugins",)),
    _json_spec(2751, "check_vagrant_cloud_search_api", "container_ide", "https://app.vagrantup.com/api/v1/search?q={q}&limit=5", _PKG_TARGETS, results_path=("boxes",)),
    _json_spec(2752, "check_linuxserver_fleet_api", "container_ide", "https://api.linuxserver.io/api/v1/images?include_config=false", ("package", "keyword"), results_path=("data", "repositories", "linuxserver")),
    _json_spec(2753, "check_melpa_emacs_recipes_api", "container_ide", "https://melpa.org/recipes.json", _PKG_TARGETS),
    _html_spec(2754, "check_public_ecr_aws_gallery", "container_ide", "https://gallery.ecr.aws/?searchTerm={q}", ("package", "keyword", "company")),
    _html_spec(2755, "check_vscode_marketplace", "container_ide", "https://marketplace.visualstudio.com/search?term={q}&target=VSCode", _PKG_TARGETS),
    _html_spec(2756, "check_eclipse_marketplace", "container_ide", "https://marketplace.eclipse.org/search/site/{q}", _PKG_TARGETS),
    _html_spec(2757, "check_sublime_package_control", "container_ide", "https://packagecontrol.io/search/{q}", _PKG_TARGETS),
    _html_spec(2758, "check_conan_center_cpp", "container_ide", "https://conan.io/center/recipes/{q}", _PKG_TARGETS),
    _html_spec(2759, "check_vcpkg_ports_search", "container_ide", "https://vcpkg.io/en/packages?query={q}", _PKG_TARGETS),
    _html_spec(2760, "check_operatorhub_io", "container_ide", "https://operatorhub.io/?keyword={q}", ("package", "keyword")),
    _dork_spec(2761, "check_ghcr_io_dork", "container_ide", "ghcr.io", _USER_OR_KW),
    _dork_spec(2762, "check_redhat_catalog_dork", "container_ide", "catalog.redhat.com", ("package", "company", "keyword")),
    _dork_spec(2763, "check_chainguard_images_dork", "container_ide", "images.chainguard.dev", ("package", "keyword")),
    _dork_spec(2764, "check_bitnami_containers_dork", "container_ide", "bitnami.com", ("package", "keyword")),
    _dork_spec(2765, "check_cloudsmith_packages_dork", "container_ide", "cloudsmith.io", ("package", "company", "keyword")),
    _dork_spec(2766, "check_cncf_landscape_dork", "container_ide", "landscape.cncf.io", ("package", "company", "keyword")),
    _dork_spec(2767, "check_krew_plugins_dork", "container_ide", "krew.sigs.k8s.io", _PKG_TARGETS),
    _dork_spec(2768, "check_spack_packages_dork", "container_ide", "packages.spack.io", _PKG_TARGETS),
    _dork_spec(2769, "check_buildpacks_registry_dork", "container_ide", "registry.buildpacks.io", _PKG_TARGETS),
    _dork_spec(2770, "check_hashicorp_releases_dork", "container_ide", "releases.hashicorp.com", _PKG_TARGETS),
    _dork_spec(2771, "check_appimagehub_dork", "container_ide", "appimagehub.com", _PKG_TARGETS),
    _dork_spec(2772, "check_vimawesome_dork", "container_ide", "vimawesome.com", _PKG_TARGETS),
    _dork_spec(2773, "check_neovimcraft_dork", "container_ide", "neovimcraft.com", _PKG_TARGETS),
    _dork_spec(2774, "check_raycast_store_dork", "container_ide", "raycast.com", ("package", "username", "keyword")),
    _dork_spec(2775, "check_sylabs_cloud_dork", "container_ide", "cloud.sylabs.io", ("package", "username", "keyword")),
    _dork_spec(2776, "check_gcr_io_dork", "container_ide", "gcr.io", ("package", "company", "keyword")),
    _dork_spec(2777, "check_wolfi_os_dork", "container_ide", "apk.dag.dev", _PKG_TARGETS),
    _dork_spec(2778, "check_flatpak_flathub_dork", "container_ide", "flathub.org", _PKG_TARGETS),
    _dork_spec(2779, "check_obsidian_plugins_dork", "container_ide", "obsidian.md", _PKG_TARGETS),
    _dork_spec(2780, "check_chrome_webstore_dev_dork", "container_ide", "chromewebstore.google.com", _USER_OR_KW),

    # 2781-2815: AI/ML Model, Dataset & Prompt Registries (35)
    _json_spec(2781, "check_huggingface_models_api", "ai_registries", "https://huggingface.co/api/models?search={q}&limit=5", _USER_OR_KW),
    _json_spec(2782, "check_huggingface_datasets_api", "ai_registries", "https://huggingface.co/api/datasets?search={q}&limit=5", _USER_OR_KW),
    _json_spec(2783, "check_huggingface_spaces_api", "ai_registries", "https://huggingface.co/api/spaces?search={q}&limit=5", _USER_OR_KW),
    _json_spec(2784, "check_huggingface_user_models_api", "ai_registries", "https://huggingface.co/api/models?author={q}&limit=5", ("username", "company")),
    _json_spec(2785, "check_civitai_models_api", "ai_registries", "https://civitai.com/api/v1/models?query={q}&limit=5", ("username", "keyword", "package"), results_path=("items",)),
    _json_spec(2786, "check_paperswithcode_api", "ai_registries", "https://paperswithcode.com/api/v1/papers/?q={q}&items_per_page=5", ("keyword", "package", "username"), results_path=("results",)),
    _json_spec(2787, "check_openml_datasets_api", "ai_registries", "https://www.openml.org/api/v1/json/data/list/data_name/{q}", ("keyword", "package"), results_path=("data", "dataset")),
    _json_spec(2788, "check_zenodo_records_api", "ai_registries", "https://zenodo.org/api/records?q={q}&size=5", _ALL_TARGETS, results_path=("hits", "hits")),
    _json_spec(2789, "check_figshare_articles_api", "ai_registries", "https://api.figshare.com/v2/articles?search_for={q}&page_size=5", _ALL_TARGETS),
    _json_spec(2790, "check_datadryad_search_api", "ai_registries", "https://datadryad.org/api/v2/search?q={q}&per_page=5", ("keyword", "username", "company"), results_path=("_embedded", "stash:datasets")),
    _json_spec(2791, "check_harvard_dataverse_api", "ai_registries", "https://dataverse.harvard.edu/api/search?q={q}&per_page=5", ("keyword", "username", "company"), results_path=("data", "items")),
    _json_spec(2792, "check_osf_io_nodes_api", "ai_registries", "https://api.osf.io/v2/nodes/?filter[title]={q}", ("keyword", "username", "company"), results_path=("data",)),
    _json_spec(2793, "check_openrouter_models_api", "ai_registries", "https://openrouter.ai/api/v1/models", ("keyword", "package"), results_path=("data",)),
    _html_spec(2794, "check_ollama_library_model", "ai_registries", "https://ollama.com/library/{q}", ("package", "keyword")),
    _html_spec(2795, "check_replicate_user_profile", "ai_registries", "https://replicate.com/{q}", ("username", "company")),
    _html_spec(2796, "check_kaggle_datasets_profile", "ai_registries", "https://www.kaggle.com/{q}/datasets", ("username",)),
    _html_spec(2797, "check_dagshub_user_profile", "ai_registries", "https://dagshub.com/{q}", ("username", "company")),
    _dork_spec(2798, "check_kaggle_models_dork", "ai_registries", "kaggle.com", ("package", "keyword"), extra="models"),
    _dork_spec(2799, "check_pytorch_hub_dork", "ai_registries", "pytorch.org", ("package", "keyword"), extra="hub"),
    _dork_spec(2800, "check_onnx_model_zoo_dork", "ai_registries", "github.com/onnx/models", ("package", "keyword")),
    _dork_spec(2801, "check_wandb_public_dork", "ai_registries", "wandb.ai", _USER_OR_KW),
    _dork_spec(2802, "check_comet_ml_public_dork", "ai_registries", "comet.com", _USER_OR_KW),
    _dork_spec(2803, "check_roboflow_universe_dork", "ai_registries", "universe.roboflow.com", _USER_OR_KW),
    _dork_spec(2804, "check_streamlit_cloud_dork", "ai_registries", "streamlit.app", _USER_OR_KW),
    _dork_spec(2805, "check_langsmith_hub_dork", "ai_registries", "smith.langchain.com", _USER_OR_KW),
    _dork_spec(2806, "check_modelscope_dork", "ai_registries", "modelscope.cn", _USER_OR_KW),
    _dork_spec(2807, "check_openxlab_dork", "ai_registries", "openxlab.org.cn", _USER_OR_KW),
    _dork_spec(2808, "check_mendeley_data_dork", "ai_registries", "data.mendeley.com", ("keyword", "username")),
    _dork_spec(2809, "check_flowgpt_prompts_dork", "ai_registries", "flowgpt.com", ("username", "keyword")),
    _dork_spec(2810, "check_promptbase_dork", "ai_registries", "promptbase.com", ("username", "keyword")),
    _dork_spec(2811, "check_lmarena_lmsys_dork", "ai_registries", "lmarena.ai", ("package", "keyword", "company")),
    _dork_spec(2812, "check_together_ai_models_dork", "ai_registries", "together.ai", ("package", "keyword")),
    _dork_spec(2813, "check_gradio_apps_dork", "ai_registries", "gradio.app", _USER_OR_KW),
    _dork_spec(2814, "check_arxiv_code_links_dork", "ai_registries", "arxiv.org", ("package", "keyword", "username"), extra="github"),
    _dork_spec(2815, "check_mlflow_models_dork", "ai_registries", "mlflow.org", ("package", "keyword")),

    # 2816-2850: CI/CD, DevOps, Security Advisories & Software Supply Chain (35)
    _json_spec(2816, "check_github_advisories_api", "cicd_supply_chain", "https://api.github.com/advisories?affects={q}&per_page=5", _PKG_TARGETS),
    _json_spec(2817, "check_readthedocs_projects_api", "cicd_supply_chain", "https://readthedocs.org/api/v3/projects/?q={q}", ("package", "keyword")),
    _json_spec(2818, "check_swaggerhub_apis_api", "cicd_supply_chain", "https://api.swaggerhub.com/apis?query={q}&limit=5", ("package", "company", "domain", "keyword"), results_path=("apis",)),
    _json_spec(2819, "check_openssf_best_practices_api", "cicd_supply_chain", "https://www.bestpractices.dev/en/projects.json?q={q}", ("package", "keyword")),
    _json_spec(2820, "check_sonarcloud_projects_api", "cicd_supply_chain", "https://sonarcloud.io/api/components/search?qualifiers=TRK&q={q}&ps=5", ("package", "company", "keyword"), results_path=("components",)),
    _json_spec(2821, "check_govulndb_module_api", "cicd_supply_chain", "https://vuln.go.dev/ID/{q}.json", ("keyword", "package")),
    _json_spec(2822, "check_openssf_scorecard_github_api", "cicd_supply_chain", "https://api.securityscorecards.dev/projects/github.com/{q}", ("package", "keyword")),
    _html_spec(2823, "check_github_actions_marketplace", "cicd_supply_chain", "https://github.com/marketplace?type=actions&query={q}", ("package", "keyword")),
    _html_spec(2824, "check_circleci_orbs_registry", "cicd_supply_chain", "https://circleci.com/developer/orbs?query={q}", ("package", "keyword")),
    _html_spec(2825, "check_snyk_vulnerability_db", "cicd_supply_chain", "https://security.snyk.io/vuln/?search={q}", _PKG_TARGETS),
    _html_spec(2826, "check_bazel_central_registry", "cicd_supply_chain", "https://registry.bazel.build/modules/{q}", _PKG_TARGETS),
    _dork_spec(2827, "check_postman_public_network_dork", "cicd_supply_chain", "postman.com", ("company", "domain", "keyword")),
    _dork_spec(2828, "check_rapidapi_hub_dork", "cicd_supply_chain", "rapidapi.com", ("company", "package", "keyword")),
    _dork_spec(2829, "check_kong_insomnia_hub_dork", "cicd_supply_chain", "konghq.com", ("package", "keyword")),
    _dork_spec(2830, "check_sonatype_ossindex_dork", "cicd_supply_chain", "ossindex.sonatype.org", _PKG_TARGETS),
    _dork_spec(2831, "check_mend_vuln_db_dork", "cicd_supply_chain", "mend.io", _PKG_TARGETS, extra="vulnerability"),
    _dork_spec(2832, "check_rustsec_advisories_dork", "cicd_supply_chain", "rustsec.org", _PKG_TARGETS),
    _dork_spec(2833, "check_pypa_advisory_db_dork", "cicd_supply_chain", "github.com/pypa/advisory-database", _PKG_TARGETS),
    _dork_spec(2834, "check_rubysec_advisories_dork", "cicd_supply_chain", "rubysec.com", _PKG_TARGETS),
    _dork_spec(2835, "check_friendsofphp_advisories_dork", "cicd_supply_chain", "github.com/FriendsOfPHP/security-advisories", _PKG_TARGETS),
    _dork_spec(2836, "check_codecov_public_dork", "cicd_supply_chain", "app.codecov.io", _USER_OR_KW),
    _dork_spec(2837, "check_coveralls_public_dork", "cicd_supply_chain", "coveralls.io", _USER_OR_KW),
    _dork_spec(2838, "check_codacy_public_dork", "cicd_supply_chain", "app.codacy.com", _USER_OR_KW),
    _dork_spec(2839, "check_gitbook_docs_dork", "cicd_supply_chain", "gitbook.io", ("package", "company", "keyword")),
    _dork_spec(2840, "check_travis_ci_public_dork", "cicd_supply_chain", "app.travis-ci.com", _USER_OR_KW),
    _dork_spec(2841, "check_appveyor_ci_dork", "cicd_supply_chain", "ci.appveyor.com", _USER_OR_KW),
    _dork_spec(2842, "check_renovate_config_dork", "cicd_supply_chain", "docs.renovatebot.com", ("package", "keyword")),
    _dork_spec(2843, "check_precommit_hooks_dork", "cicd_supply_chain", "pre-commit.com", ("package", "keyword")),
    _dork_spec(2844, "check_gitpod_workspaces_dork", "cicd_supply_chain", "gitpod.io", _USER_OR_KW),
    _dork_spec(2845, "check_devcontainers_dork", "cicd_supply_chain", "containers.dev", ("package", "keyword")),
    _dork_spec(2846, "check_flakehub_nix_dork", "cicd_supply_chain", "flakehub.com", _USER_OR_KW),
    _dork_spec(2847, "check_daggerverse_ci_dork", "cicd_supply_chain", "daggerverse.dev", _PKG_TARGETS),
    _dork_spec(2848, "check_earthly_ci_dork", "cicd_supply_chain", "earthly.dev", ("package", "keyword")),
    _dork_spec(2849, "check_meson_wrapdb_dork", "cicd_supply_chain", "wrapdb.mesonbuild.com", _PKG_TARGETS),
    _dork_spec(2850, "check_gradle_plugins_dork", "cicd_supply_chain", "plugins.gradle.org", _PKG_TARGETS),

    # 2851-2920: Developer Profiles, Tech Communities, Q&A, Hackathons, Conferences & Code Footprints (70)
    _json_spec(2851, "check_stackoverflow_users_api", "dev_communities", "https://api.stackexchange.com/2.3/users?inname={q}&site=stackoverflow&pagesize=5", ("username", "keyword"), results_path=("items",)),
    _json_spec(2852, "check_serverfault_users_api", "dev_communities", "https://api.stackexchange.com/2.3/users?inname={q}&site=serverfault&pagesize=5", ("username", "keyword"), results_path=("items",)),
    _json_spec(2853, "check_superuser_users_api", "dev_communities", "https://api.stackexchange.com/2.3/users?inname={q}&site=superuser&pagesize=5", ("username", "keyword"), results_path=("items",)),
    _json_spec(2854, "check_askubuntu_users_api", "dev_communities", "https://api.stackexchange.com/2.3/users?inname={q}&site=askubuntu&pagesize=5", ("username", "keyword"), results_path=("items",)),
    _json_spec(2855, "check_infosec_se_users_api", "dev_communities", "https://api.stackexchange.com/2.3/users?inname={q}&site=security&pagesize=5", ("username", "keyword"), results_path=("items",)),
    _json_spec(2856, "check_devops_se_users_api", "dev_communities", "https://api.stackexchange.com/2.3/users?inname={q}&site=devops&pagesize=5", ("username", "keyword"), results_path=("items",)),
    _json_spec(2857, "check_dba_se_users_api", "dev_communities", "https://api.stackexchange.com/2.3/users?inname={q}&site=dba&pagesize=5", ("username", "keyword"), results_path=("items",)),
    _json_spec(2858, "check_unix_se_users_api", "dev_communities", "https://api.stackexchange.com/2.3/users?inname={q}&site=unix&pagesize=5", ("username", "keyword"), results_path=("items",)),
    _json_spec(2859, "check_lobsters_user_api", "dev_communities", "https://lobste.rs/u/{q}.json", ("username",)),
    _json_spec(2860, "check_hackernews_algolia_api", "dev_communities", "https://hn.algolia.com/api/v1/search?query={q}&hitsPerPage=5", _ALL_TARGETS, results_path=("hits",)),
    _json_spec(2861, "check_devto_user_api", "dev_communities", "https://dev.to/api/users/by_username?url={q}", ("username",)),
    _json_spec(2862, "check_devto_articles_tag_api", "dev_communities", "https://dev.to/api/articles?tag={q_lower}&per_page=5", ("package", "keyword")),
    _json_spec(2863, "check_codeforces_user_api", "dev_communities", "https://codeforces.com/api/user.info?handles={q}", ("username",), results_path=("result",)),
    _json_spec(2864, "check_opencollective_profile_api", "dev_communities", "https://opencollective.com/{q}.json", ("username", "company", "package")),
    _json_spec(2865, "check_liberapay_user_api", "dev_communities", "https://liberapay.com/{q}/public.json", ("username",)),
    _json_spec(2866, "check_ccc_media_events_api", "dev_communities", "https://media.ccc.de/public/events/search?q={q}", ("username", "keyword", "company"), results_path=("events",)),
    _json_spec(2867, "check_ietf_datatracker_person_api", "dev_communities", "https://datatracker.ietf.org/api/v1/person/person/?name__icontains={q}", ("username", "keyword"), results_path=("objects",)),
    _json_spec(2868, "check_ietf_datatracker_email_api", "dev_communities", "https://datatracker.ietf.org/api/v1/person/email/?address__icontains={q}", ("email", "domain"), results_path=("objects",)),
    _html_spec(2869, "check_hashnode_dev_profile", "dev_communities", "https://hashnode.com/@{q}", ("username",)),
    _html_spec(2870, "check_freecodecamp_profile", "dev_communities", "https://www.freecodecamp.org/{q}", ("username",)),
    _html_spec(2871, "check_exercism_profile", "dev_communities", "https://exercism.org/profiles/{q}", ("username",)),
    _html_spec(2872, "check_leetcode_profile", "dev_communities", "https://leetcode.com/u/{q}/", ("username",)),
    _html_spec(2873, "check_hackerrank_profile", "dev_communities", "https://www.hackerrank.com/profile/{q}", ("username",)),
    _html_spec(2874, "check_atcoder_profile", "dev_communities", "https://atcoder.jp/users/{q}", ("username",)),
    _html_spec(2875, "check_codechef_profile", "dev_communities", "https://www.codechef.com/users/{q}", ("username",)),
    _html_spec(2876, "check_spoj_profile", "dev_communities", "https://www.spoj.com/users/{q}/", ("username",)),
    _html_spec(2877, "check_devpost_profile", "dev_communities", "https://devpost.com/{q}", ("username",)),
    _html_spec(2878, "check_github_sponsors_profile", "dev_communities", "https://github.com/sponsors/{q}", ("username", "company")),
    _html_spec(2879, "check_polar_sh_profile", "dev_communities", "https://polar.sh/{q}", ("username", "company")),
    _html_spec(2880, "check_speakerdeck_profile", "dev_communities", "https://speakerdeck.com/{q}", ("username",)),
    _dork_spec(2881, "check_medium_tech_dork", "dev_communities", "medium.com", _DEV_TARGETS),
    _dork_spec(2882, "check_substack_tech_dork", "dev_communities", "substack.com", _DEV_TARGETS),
    _dork_spec(2883, "check_topcoder_dork", "dev_communities", "topcoder.com", ("username",)),
    _dork_spec(2884, "check_project_euler_dork", "dev_communities", "projecteuler.net", ("username", "keyword")),
    _dork_spec(2885, "check_advent_of_code_dork", "dev_communities", "adventofcode.com", ("username", "keyword")),
    _dork_spec(2886, "check_google_dev_profile_dork", "dev_communities", "g.dev", ("username", "keyword")),
    _dork_spec(2887, "check_microsoft_learn_dork", "dev_communities", "learn.microsoft.com", ("username", "keyword")),
    _dork_spec(2888, "check_aws_community_dork", "dev_communities", "community.aws", _DEV_TARGETS),
    _dork_spec(2889, "check_cloudflare_community_dork", "dev_communities", "community.cloudflare.com", _DEV_TARGETS),
    _dork_spec(2890, "check_docker_community_dork", "dev_communities", "forums.docker.com", _DEV_TARGETS),
    _dork_spec(2891, "check_kubernetes_discuss_dork", "dev_communities", "discuss.kubernetes.io", _DEV_TARGETS),
    _dork_spec(2892, "check_lfx_mentorship_dork", "dev_communities", "mentorship.lfx.linuxfoundation.org", _DEV_TARGETS),
    _dork_spec(2893, "check_gsoc_archive_dork", "dev_communities", "summerofcode.withgoogle.com", _DEV_TARGETS),
    _dork_spec(2894, "check_outreachy_alums_dork", "dev_communities", "outreachy.org", ("username", "keyword")),
    _dork_spec(2895, "check_mlh_hackathons_dork", "dev_communities", "mlh.io", ("username", "company", "keyword")),
    _dork_spec(2896, "check_ethglobal_projects_dork", "dev_communities", "ethglobal.com", ("username", "keyword")),
    _dork_spec(2897, "check_dorahacks_buidls_dork", "dev_communities", "dorahacks.io", ("username", "keyword")),
    _dork_spec(2898, "check_gitcoin_grants_dork", "dev_communities", "explorer.gitcoin.co", ("username", "company", "keyword")),
    _dork_spec(2899, "check_kofi_creators_dork", "dev_communities", "ko-fi.com", ("username",)),
    _dork_spec(2900, "check_buymeacoffee_dork", "dev_communities", "buymeacoffee.com", ("username",)),
    _dork_spec(2901, "check_patreon_tech_dork", "dev_communities", "patreon.com", ("username", "company")),
    _dork_spec(2902, "check_thanks_dev_dork", "dev_communities", "thanks.dev", ("username", "company", "package")),
    _dork_spec(2903, "check_tidelift_packages_dork", "dev_communities", "tidelift.com", ("package", "keyword")),
    _dork_spec(2904, "check_fosdem_archive_dork", "dev_communities", "archive.fosdem.org", ("username", "package", "keyword")),
    _dork_spec(2905, "check_pycon_talks_dork", "dev_communities", "pyvideo.org", ("username", "package", "keyword")),
    _dork_spec(2906, "check_cncf_kubecon_dork", "dev_communities", "sched.com", ("username", "company", "keyword"), extra="kubecon"),
    _dork_spec(2907, "check_defcon_speakers_dork", "dev_communities", "defcon.org", ("username", "keyword")),
    _dork_spec(2908, "check_blackhat_speakers_dork", "dev_communities", "blackhat.com", ("username", "company", "keyword")),
    _dork_spec(2909, "check_slideshare_tech_dork", "dev_communities", "slideshare.net", _DEV_TARGETS),
    _dork_spec(2910, "check_infoq_authors_dork", "dev_communities", "infoq.com", _DEV_TARGETS),
    _dork_spec(2911, "check_dzone_authors_dork", "dev_communities", "dzone.com", _DEV_TARGETS),
    _dork_spec(2912, "check_sitepoint_authors_dork", "dev_communities", "sitepoint.com", _DEV_TARGETS),
    _dork_spec(2913, "check_css_tricks_dork", "dev_communities", "css-tricks.com", ("username", "keyword")),
    _dork_spec(2914, "check_smashing_mag_dork", "dev_communities", "smashingmagazine.com", ("username", "keyword")),
    _dork_spec(2915, "check_w3c_specs_dork", "dev_communities", "w3.org", ("username", "company", "keyword")),
    _dork_spec(2916, "check_rfc_editor_dork", "dev_communities", "rfc-editor.org", ("username", "keyword")),
    _dork_spec(2917, "check_tc39_proposals_dork", "dev_communities", "tc39.es", ("username", "keyword")),
    _dork_spec(2918, "check_python_peps_dork", "dev_communities", "peps.python.org", ("username", "keyword")),
    _dork_spec(2919, "check_rust_rfcs_dork", "dev_communities", "rust-lang.github.io", ("username", "keyword"), extra="rfcs"),
    _dork_spec(2920, "check_go_proposals_dork", "dev_communities", "go.dev", ("username", "keyword"), extra="proposal"),
)


def _make_check_function(spec: dict[str, Any]) -> Callable[[str], dict[str, Any]]:
    name = spec["name"]
    category = spec["category"]
    kind = spec["kind"]
    mod_id = spec["id"]

    if kind == "custom":
        handler = _CUSTOM_HANDLERS[name]

        def _check(target_value: str) -> dict[str, Any]:
            try:
                return handler(name, category, target_value)
            except Exception as exc:  # pragma: no cover
                return make_result(name, category, target_value, found=False, error=f"Error: {exc}")
    elif kind == "json":
        url_tpl = spec["url"]
        results_path = spec.get("results_path", ())

        def _check(target_value: str) -> dict[str, Any]:
            return _probe_json_api(name, category, target_value, url_tpl, results_path=results_path)
    elif kind == "html":
        url_tpl = spec["url"]
        positive = spec.get("positive", ())
        not_found = spec.get("not_found", ())

        def _check(target_value: str) -> dict[str, Any]:
            return _probe_html_endpoint(
                name, category, target_value, url_tpl,
                positive_markers=positive, not_found_markers=not_found,
            )
    else:
        domain = spec["domain"]
        extra = spec.get("extra", "")

        def _check(target_value: str) -> dict[str, Any]:
            return _probe_dork(name, category, target_value, domain, extra_terms=extra)

    _check.__name__ = name
    _check.__qualname__ = name
    _check.__doc__ = f"Module {mod_id} ({category}): query {name} for target_value."
    return _check


BATCH_2621_2920_MODULES: dict[str, Callable[[str], dict[str, Any]]] = {}
_SPEC_BY_NAME: dict[str, dict[str, Any]] = {}

for _spec in MODULE_SPECS:
    _fn = _make_check_function(_spec)
    _mod_name = _spec["name"]
    BATCH_2621_2920_MODULES[_mod_name] = _fn
    _SPEC_BY_NAME[_mod_name] = _spec
    globals()[_mod_name] = _fn

BATCH_FUNCTIONS: dict[str, Callable[[str], dict[str, Any]]] = BATCH_2621_2920_MODULES


def run_batch_2621_2920(
    target_type: str,
    target_value: str,
    limit: int = 12,
) -> list[dict[str, Any]]:
    """Run eligible checks within the original batch limit, excluding search and link probes."""
    norm_type = (target_type or "").strip().lower()
    val = _clean_query(target_value)
    if not val or norm_type not in _SUPPORTED_TARGETS:
        return []

    matching_specs = [
        s for s in MODULE_SPECS if norm_type in s.get("target_types", ())
    ]
    matching_specs.sort(key=lambda s: (s.get("priority", 9), s["id"]))

    if limit and limit > 0:
        matching_specs = matching_specs[:limit]

    results: list[dict[str, Any]] = []
    from core.finding_quality import eligible_spec

    matching_specs = [spec for spec in matching_specs if eligible_spec(spec)]
    if not matching_specs:
        return []
    with ThreadPoolExecutor(max_workers=6) as executor:
        futures = {
            executor.submit(BATCH_2621_2920_MODULES[s["name"]], val): s["name"]
            for s in matching_specs
        }
        for fut in as_completed(futures):
            mod_name = futures[fut]
            spec = _SPEC_BY_NAME[mod_name]
            try:
                res = fut.result()
                if isinstance(res, dict):
                    results.append(res)
            except Exception as exc:  # pragma: no cover
                results.append(
                    make_result(
                        mod_name,
                        spec["category"],
                        val,
                        found=False,
                        error=f"Unhandled error: {exc}",
                    )
                )
    return results
