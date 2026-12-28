"""Modules 641-680: Developer Ecosystems, Packages, AI/ML & Academic/Code Forensics.

Zero-API-key, 100% free OSINT check functions returning the normalized KeryxOSINT
schema via ``make_result()`` from ``modules.free_batch_01``.
"""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable
from urllib.parse import quote

try:
    from modules.free_batch_01 import (
        KERYX_USER_AGENT,
        make_result,
        resolve_dns_records,
        safe_get,
        safe_head,
        safe_json,
        safe_post,
        safe_xml,
    )
except ImportError:  # pragma: no cover
    from free_batch_01 import (  # type: ignore
        KERYX_USER_AGENT,
        make_result,
        resolve_dns_records,
        safe_get,
        safe_head,
        safe_json,
        safe_post,
        safe_xml,
    )

try:
    from modules.free_batch_321_370 import _dork_ddg_bing
except ImportError:  # pragma: no cover
    try:
        from free_batch_321_370 import _dork_ddg_bing  # type: ignore
    except ImportError:  # pragma: no cover
        def _dork_ddg_bing(query: str, limit: int = 10) -> tuple[list[dict[str, str]], list[str]]:
            return [], ["_dork_ddg_bing helper unavailable"]


# =============================================================================
# Internal Helpers
# =============================================================================

_ARXIV_NS = {
    "atom": "http://www.w3.org/2005/Atom",
    "opensearch": "http://a9.com/-/spec/opensearch/1.1/",
}


def _clean_user(value: str) -> str:
    return (value or "").strip().lstrip("@")


def _clean_pkg(value: str) -> str:
    return (value or "").strip()


def _clean_name(value: str) -> str:
    return re.sub(r"\s+", " ", (value or "").strip())


def _api_headers(extra: dict[str, str] | None = None) -> dict[str, str]:
    headers = {
        "User-Agent": KERYX_USER_AGENT,
        "Accept": "application/json",
    }
    if extra:
        headers.update(extra)
    return headers


def _fetch_json_endpoint(
    module: str,
    category: str,
    identifier: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    params: dict[str, Any] | None = None,
    profile_url: str | None = None,
) -> tuple[Any, str | None, dict[str, Any], dict[str, Any] | None]:
    """Fetch JSON from an endpoint and return (payload, error, meta, early_result)."""
    if not identifier:
        return None, "Empty identifier", {}, make_result(
            module, category, identifier, found=False, error="Empty identifier"
        )
    resp, err, meta = safe_get(url, headers=headers or _api_headers(), params=params)
    if err or resp is None:
        return None, err or "Request failed", meta, make_result(
            module, category, identifier, found=False, url=profile_url or url, data=meta, error=err or "Request failed"
        )
    if resp.status_code == 404:
        return None, None, meta, make_result(
            module, category, identifier, found=False, url=profile_url or url, data={"http_status": 404}
        )
    if resp.status_code >= 400:
        err_msg = f"HTTP {resp.status_code}"
        return None, err_msg, meta, make_result(
            module, category, identifier, found=False, url=profile_url or url, data=meta, error=err_msg
        )
    payload, json_err = safe_json(resp)
    if json_err or payload is None:
        return None, json_err or "Invalid JSON", meta, make_result(
            module, category, identifier, found=False, url=profile_url or url, data=meta, error=json_err
        )
    return payload, None, meta, None


def _dork_module(
    module: str,
    category: str,
    identifier: str,
    query: str,
    *,
    limit: int = 8,
    filter_domain: str | None = None,
) -> dict[str, Any]:
    if not identifier:
        return make_result(module, category, identifier, found=False, error="Empty identifier")
    hits, errs = _dork_ddg_bing(query, limit=limit)
    if filter_domain:
        filtered = [h for h in hits if filter_domain in (h.get("url") or "").lower()]
        hits = filtered
    if not hits:
        return make_result(
            module,
            category,
            identifier,
            found=False,
            data={"query": query, "errors": errs} if errs else {"query": query},
            error="; ".join(errs) if errs else None,
        )
    return make_result(
        module,
        category,
        identifier,
        found=True,
        url=hits[0].get("url"),
        data={"query": query, "count": len(hits), "hits": hits},
    )


# =============================================================================
# 641-650: Developer Forges & Code Hosting
# =============================================================================

def check_github_user_profile_full(username: str) -> dict[str, Any]:
    """641. Fetch full public GitHub user profile metadata."""
    mod, cat = "github_user_profile_full", "Developer Identity"
    user = _clean_user(username)
    api_url = f"https://api.github.com/users/{quote(user, safe='')}"
    profile_url = f"https://github.com/{quote(user, safe='')}"
    payload, _, _, early = _fetch_json_endpoint(
        mod, cat, user, api_url,
        headers=_api_headers({"Accept": "application/vnd.github+json"}),
        profile_url=profile_url,
    )
    if early is not None:
        return early
    if not isinstance(payload, dict) or not payload.get("login"):
        return make_result(mod, cat, user, found=False, url=profile_url)
    return make_result(
        mod, cat, user,
        found=True,
        url=payload.get("html_url") or profile_url,
        data={
            "login": payload.get("login"),
            "id": payload.get("id"),
            "type": payload.get("type"),
            "name": payload.get("name"),
            "company": payload.get("company"),
            "blog": payload.get("blog"),
            "location": payload.get("location"),
            "email": payload.get("email"),
            "hireable": payload.get("hireable"),
            "bio": payload.get("bio"),
            "twitter_username": payload.get("twitter_username"),
            "public_repos": payload.get("public_repos"),
            "public_gists": payload.get("public_gists"),
            "followers": payload.get("followers"),
            "following": payload.get("following"),
            "created_at": payload.get("created_at"),
            "updated_at": payload.get("updated_at"),
            "avatar_url": payload.get("avatar_url"),
        },
    )


def check_github_user_orgs(username: str) -> dict[str, Any]:
    """642. Fetch public GitHub organizations for a user."""
    mod, cat = "github_user_orgs", "Developer Identity"
    user = _clean_user(username)
    api_url = f"https://api.github.com/users/{quote(user, safe='')}/orgs"
    profile_url = f"https://github.com/{quote(user, safe='')}"
    payload, _, _, early = _fetch_json_endpoint(
        mod, cat, user, api_url,
        headers=_api_headers({"Accept": "application/vnd.github+json"}),
        profile_url=profile_url,
    )
    if early is not None:
        return early
    if not isinstance(payload, list) or not payload:
        return make_result(mod, cat, user, found=False, url=profile_url)
    orgs = [
        {
            "login": o.get("login"),
            "id": o.get("id"),
            "description": o.get("description"),
            "url": f"https://github.com/{o.get('login')}" if o.get("login") else o.get("url"),
        }
        for o in payload[:20] if isinstance(o, dict)
    ]
    return make_result(
        mod, cat, user,
        found=bool(orgs),
        url=profile_url,
        data={"count": len(orgs), "orgs": orgs},
    )


def check_github_user_ssh_keys(username: str) -> dict[str, Any]:
    """643. Fetch public SSH keys registered to a GitHub user."""
    mod, cat = "github_user_ssh_keys", "Code Forensics"
    user = _clean_user(username)
    api_url = f"https://api.github.com/users/{quote(user, safe='')}/keys"
    keys_url = f"https://github.com/{quote(user, safe='')}.keys"
    payload, _, _, early = _fetch_json_endpoint(
        mod, cat, user, api_url,
        headers=_api_headers({"Accept": "application/vnd.github+json"}),
        profile_url=keys_url,
    )
    if early is not None:
        return early
    if not isinstance(payload, list) or not payload:
        return make_result(mod, cat, user, found=False, url=keys_url)
    keys = [
        {
            "id": k.get("id"),
            "key_type": (k.get("key") or "").split(" ", 1)[0],
            "key_preview": (k.get("key") or "")[:96],
        }
        for k in payload[:20] if isinstance(k, dict) and k.get("key")
    ]
    return make_result(
        mod, cat, user,
        found=bool(keys),
        url=keys_url,
        data={"count": len(keys), "ssh_keys": keys},
    )


def check_github_user_gpg_keys(username: str) -> dict[str, Any]:
    """644. Fetch public GPG keys registered to a GitHub user (often contains verified emails)."""
    mod, cat = "github_user_gpg_keys", "Code Forensics"
    user = _clean_user(username)
    api_url = f"https://api.github.com/users/{quote(user, safe='')}/gpg_keys"
    gpg_url = f"https://github.com/{quote(user, safe='')}.gpg"
    payload, _, _, early = _fetch_json_endpoint(
        mod, cat, user, api_url,
        headers=_api_headers({"Accept": "application/vnd.github+json"}),
        profile_url=gpg_url,
    )
    if early is not None:
        return early
    if not isinstance(payload, list) or not payload:
        return make_result(mod, cat, user, found=False, url=gpg_url)
    gpg_keys = []
    emails: list[str] = []
    for k in payload[:15]:
        if not isinstance(k, dict):
            continue
        k_emails = [e.get("email") for e in (k.get("emails") or []) if isinstance(e, dict) and e.get("email")]
        emails.extend(k_emails)
        gpg_keys.append({
            "id": k.get("id"),
            "key_id": k.get("key_id"),
            "emails": k_emails,
            "created_at": k.get("created_at"),
            "expires_at": k.get("expires_at"),
            "can_sign": k.get("can_sign"),
        })
    return make_result(
        mod, cat, user,
        found=bool(gpg_keys),
        url=gpg_url,
        data={"count": len(gpg_keys), "emails": sorted(set(emails)), "gpg_keys": gpg_keys},
    )


def check_github_user_gists(username: str) -> dict[str, Any]:
    """645. Fetch public GitHub Gists for a user."""
    mod, cat = "github_user_gists", "Code Forensics"
    user = _clean_user(username)
    api_url = f"https://api.github.com/users/{quote(user, safe='')}/gists"
    gists_url = f"https://gist.github.com/{quote(user, safe='')}"
    payload, _, _, early = _fetch_json_endpoint(
        mod, cat, user, api_url,
        headers=_api_headers({"Accept": "application/vnd.github+json"}),
        params={"per_page": 10},
        profile_url=gists_url,
    )
    if early is not None:
        return early
    if not isinstance(payload, list) or not payload:
        return make_result(mod, cat, user, found=False, url=gists_url)
    gists = [
        {
            "id": g.get("id"),
            "description": g.get("description"),
            "html_url": g.get("html_url"),
            "files": list((g.get("files") or {}).keys())[:10],
            "created_at": g.get("created_at"),
            "updated_at": g.get("updated_at"),
        }
        for g in payload[:10] if isinstance(g, dict)
    ]
    return make_result(
        mod, cat, user,
        found=bool(gists),
        url=gists_url,
        data={"count": len(gists), "gists": gists},
    )


def check_gitlab_user_api(username: str) -> dict[str, Any]:
    """646. Query GitLab public REST API for a username."""
    mod, cat = "gitlab_user_api", "Developer Identity"
    user = _clean_user(username)
    api_url = "https://gitlab.com/api/v4/users"
    profile_url = f"https://gitlab.com/{quote(user, safe='')}"
    payload, _, _, early = _fetch_json_endpoint(
        mod, cat, user, api_url,
        params={"username": user},
        profile_url=profile_url,
    )
    if early is not None:
        return early
    if not isinstance(payload, list) or not payload:
        return make_result(mod, cat, user, found=False, url=profile_url)
    u = payload[0] if isinstance(payload[0], dict) else {}
    if not u.get("username"):
        return make_result(mod, cat, user, found=False, url=profile_url)
    return make_result(
        mod, cat, user,
        found=True,
        url=u.get("web_url") or profile_url,
        data={
            "id": u.get("id"),
            "username": u.get("username"),
            "name": u.get("name"),
            "state": u.get("state"),
            "avatar_url": u.get("avatar_url"),
            "web_url": u.get("web_url"),
        },
    )


def check_bitbucket_workspace(username: str) -> dict[str, Any]:
    """647. Query Bitbucket 2.0 API for a public workspace/user."""
    mod, cat = "bitbucket_workspace", "Developer Identity"
    user = _clean_user(username)
    api_url = f"https://api.bitbucket.org/2.0/workspaces/{quote(user, safe='')}"
    profile_url = f"https://bitbucket.org/{quote(user, safe='')}"
    payload, _, _, early = _fetch_json_endpoint(mod, cat, user, api_url, profile_url=profile_url)
    if early is not None:
        return early
    if not isinstance(payload, dict) or not (payload.get("slug") or payload.get("uuid")):
        return make_result(mod, cat, user, found=False, url=profile_url)
    html_link = ((payload.get("links") or {}).get("html") or {}).get("href") or profile_url
    return make_result(
        mod, cat, user,
        found=True,
        url=html_link,
        data={
            "uuid": payload.get("uuid"),
            "slug": payload.get("slug"),
            "name": payload.get("name"),
            "is_private": payload.get("is_private"),
            "created_on": payload.get("created_on"),
        },
    )


def check_sourcehut_user(username: str) -> dict[str, Any]:
    """648. Check SourceHut (~user) public developer profile."""
    mod, cat = "sourcehut_user", "Developer Identity"
    user = _clean_user(username).lstrip("~")
    if not user:
        return make_result(mod, cat, user, found=False, error="Empty username")
    url = f"https://sr.ht/~{quote(user, safe='')}"
    resp, err, meta = safe_get(url, headers={"User-Agent": KERYX_USER_AGENT, "Accept": "text/html"})
    if err or resp is None:
        return make_result(mod, cat, user, found=False, url=url, data=meta, error=err or "Request failed")
    if resp.status_code == 404:
        return make_result(mod, cat, user, found=False, url=url, data={"http_status": 404})
    if resp.status_code >= 400:
        return make_result(mod, cat, user, found=False, url=url, data=meta, error=f"HTTP {resp.status_code}")
    body = resp.text or ""
    if "404" in body[:500] and "not found" in body.lower():
        return make_result(mod, cat, user, found=False, url=url, data={"http_status": resp.status_code})
    title_match = re.search(r"<title>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
    title = re.sub(r"\s+", " ", title_match.group(1)).strip() if title_match else ""
    return make_result(
        mod, cat, user,
        found=True,
        url=url,
        data={"username": f"~{user}", "title": title, "http_status": resp.status_code},
    )


def check_codeberg_user_api(username: str) -> dict[str, Any]:
    """649. Query Codeberg (Forgejo/Gitea) v1 API for a user profile."""
    mod, cat = "codeberg_user_api", "Developer Identity"
    user = _clean_user(username)
    api_url = f"https://codeberg.org/api/v1/users/{quote(user, safe='')}"
    profile_url = f"https://codeberg.org/{quote(user, safe='')}"
    payload, _, _, early = _fetch_json_endpoint(mod, cat, user, api_url, profile_url=profile_url)
    if early is not None:
        return early
    if not isinstance(payload, dict) or not (payload.get("login") or payload.get("username")):
        return make_result(mod, cat, user, found=False, url=profile_url)
    return make_result(
        mod, cat, user,
        found=True,
        url=payload.get("html_url") or profile_url,
        data={
            "id": payload.get("id"),
            "login": payload.get("login") or payload.get("username"),
            "full_name": payload.get("full_name"),
            "email": payload.get("email"),
            "website": payload.get("website"),
            "location": payload.get("location"),
            "description": payload.get("description"),
            "followers_count": payload.get("followers_count"),
            "following_count": payload.get("following_count"),
            "created": payload.get("created"),
        },
    )


def check_launchpad_ubuntu_user(username: str) -> dict[str, Any]:
    """650. Query Canonical Launchpad 1.0 API for an Ubuntu/OSS developer."""
    mod, cat = "launchpad_ubuntu_user", "Developer Identity"
    user = _clean_user(username).lstrip("~")
    api_url = f"https://api.launchpad.net/1.0/~{quote(user, safe='')}"
    profile_url = f"https://launchpad.net/~{quote(user, safe='')}"
    payload, _, _, early = _fetch_json_endpoint(mod, cat, user, api_url, profile_url=profile_url)
    if early is not None:
        return early
    if not isinstance(payload, dict) or not payload.get("name"):
        return make_result(mod, cat, user, found=False, url=profile_url)
    return make_result(
        mod, cat, user,
        found=True,
        url=payload.get("web_link") or profile_url,
        data={
            "name": payload.get("name"),
            "display_name": payload.get("display_name"),
            "is_team": payload.get("is_team"),
            "karma": payload.get("karma"),
            "time_zone": payload.get("time_zone"),
            "date_created": payload.get("date_created"),
            "description": (payload.get("description") or "")[:300],
        },
    )


# =============================================================================
# 651-665: Package Registries & Maintainer Forensics
# =============================================================================

def check_pypi_package_json(package: str) -> dict[str, Any]:
    """651. Fetch full PyPI package metadata JSON."""
    mod, cat = "pypi_package_json", "Package Registry"
    pkg = _clean_pkg(package)
    api_url = f"https://pypi.org/pypi/{quote(pkg, safe='')}/json"
    pkg_url = f"https://pypi.org/project/{quote(pkg, safe='')}/"
    payload, _, _, early = _fetch_json_endpoint(mod, cat, pkg, api_url, profile_url=pkg_url)
    if early is not None:
        return early
    info = payload.get("info") if isinstance(payload, dict) else None
    if not isinstance(info, dict) or not info.get("name"):
        return make_result(mod, cat, pkg, found=False, url=pkg_url)
    return make_result(
        mod, cat, pkg,
        found=True,
        url=info.get("package_url") or pkg_url,
        data={
            "name": info.get("name"),
            "version": info.get("version"),
            "summary": info.get("summary"),
            "author": info.get("author"),
            "author_email": info.get("author_email"),
            "maintainer": info.get("maintainer"),
            "maintainer_email": info.get("maintainer_email"),
            "license": info.get("license"),
            "home_page": info.get("home_page"),
            "project_urls": info.get("project_urls"),
            "requires_python": info.get("requires_python"),
        },
    )


def check_pypi_user_dork(username: str) -> dict[str, Any]:
    """652. Dork PyPI user/maintainer profile pages via DuckDuckGo/Bing."""
    user = _clean_user(username)
    return _dork_module(
        "pypi_user_dork",
        "Package Registry",
        user,
        f'site:pypi.org/user "{user}"',
        filter_domain="pypi.org",
    )


def check_npm_registry_package(package: str) -> dict[str, Any]:
    """653. Fetch npm registry package metadata and maintainers."""
    mod, cat = "npm_registry_package", "Package Registry"
    pkg = _clean_pkg(package)
    api_url = f"https://registry.npmjs.org/{quote(pkg, safe='@/')}"
    pkg_url = f"https://www.npmjs.com/package/{quote(pkg, safe='@/')}"
    payload, _, _, early = _fetch_json_endpoint(mod, cat, pkg, api_url, profile_url=pkg_url)
    if early is not None:
        return early
    if not isinstance(payload, dict) or not payload.get("name"):
        return make_result(mod, cat, pkg, found=False, url=pkg_url)
    dist_tags = payload.get("dist-tags") or {}
    maintainers = [
        {"name": m.get("name"), "email": m.get("email")}
        for m in (payload.get("maintainers") or [])[:15] if isinstance(m, dict)
    ]
    return make_result(
        mod, cat, pkg,
        found=True,
        url=pkg_url,
        data={
            "name": payload.get("name"),
            "latest": dist_tags.get("latest"),
            "description": payload.get("description"),
            "license": payload.get("license"),
            "homepage": payload.get("homepage"),
            "maintainers": maintainers,
            "time_modified": (payload.get("time") or {}).get("modified"),
        },
    )


def check_npm_maintainer_search(username: str) -> dict[str, Any]:
    """654. Search npm registry for packages maintained by a username."""
    mod, cat = "npm_maintainer_search", "Package Registry"
    user = _clean_user(username)
    api_url = "https://registry.npmjs.org/-/v1/search"
    profile_url = f"https://www.npmjs.com/~{quote(user, safe='')}"
    payload, _, _, early = _fetch_json_endpoint(
        mod, cat, user, api_url,
        params={"text": f"maintainer:{user}", "size": 10},
        profile_url=profile_url,
    )
    if early is not None:
        return early
    objects = payload.get("objects") if isinstance(payload, dict) else None
    if not isinstance(objects, list) or not objects:
        return make_result(mod, cat, user, found=False, url=profile_url)
    packages = []
    for obj in objects[:10]:
        p = (obj or {}).get("package") or {}
        if p.get("name"):
            packages.append({
                "name": p.get("name"),
                "version": p.get("version"),
                "description": p.get("description"),
                "date": p.get("date"),
                "npm_url": (p.get("links") or {}).get("npm"),
            })
    return make_result(
        mod, cat, user,
        found=bool(packages),
        url=profile_url,
        data={"total": payload.get("total", len(packages)), "packages": packages},
    )


def check_crates_io_user(username: str) -> dict[str, Any]:
    """655. Query Crates.io Rust registry for a user profile."""
    mod, cat = "crates_io_user", "Package Registry"
    user = _clean_user(username)
    api_url = f"https://crates.io/api/v1/users/{quote(user, safe='')}"
    profile_url = f"https://crates.io/users/{quote(user, safe='')}"
    payload, _, _, early = _fetch_json_endpoint(mod, cat, user, api_url, profile_url=profile_url)
    if early is not None:
        return early
    u = payload.get("user") if isinstance(payload, dict) else None
    if not isinstance(u, dict) or not u.get("login"):
        return make_result(mod, cat, user, found=False, url=profile_url)
    return make_result(
        mod, cat, user,
        found=True,
        url=u.get("url") or profile_url,
        data={
            "id": u.get("id"),
            "login": u.get("login"),
            "name": u.get("name"),
            "avatar": u.get("avatar"),
        },
    )


def check_crates_io_crate(package: str) -> dict[str, Any]:
    """656. Query Crates.io Rust registry for crate metadata."""
    mod, cat = "crates_io_crate", "Package Registry"
    pkg = _clean_pkg(package)
    api_url = f"https://crates.io/api/v1/crates/{quote(pkg, safe='')}"
    pkg_url = f"https://crates.io/crates/{quote(pkg, safe='')}"
    payload, _, _, early = _fetch_json_endpoint(mod, cat, pkg, api_url, profile_url=pkg_url)
    if early is not None:
        return early
    crate = payload.get("crate") if isinstance(payload, dict) else None
    if not isinstance(crate, dict) or not crate.get("name"):
        return make_result(mod, cat, pkg, found=False, url=pkg_url)
    return make_result(
        mod, cat, pkg,
        found=True,
        url=pkg_url,
        data={
            "name": crate.get("name"),
            "max_version": crate.get("max_version"),
            "downloads": crate.get("downloads"),
            "recent_downloads": crate.get("recent_downloads"),
            "description": crate.get("description"),
            "repository": crate.get("repository"),
            "homepage": crate.get("homepage"),
            "updated_at": crate.get("updated_at"),
        },
    )


def check_rubygems_user_gems(username: str) -> dict[str, Any]:
    """657. Fetch RubyGems owned by a specific username/handle."""
    mod, cat = "rubygems_user_gems", "Package Registry"
    user = _clean_user(username)
    api_url = f"https://rubygems.org/api/v1/owners/{quote(user, safe='')}/gems.json"
    profile_url = f"https://rubygems.org/profiles/{quote(user, safe='')}"
    payload, _, _, early = _fetch_json_endpoint(mod, cat, user, api_url, profile_url=profile_url)
    if early is not None:
        return early
    if not isinstance(payload, list) or not payload:
        return make_result(mod, cat, user, found=False, url=profile_url)
    gems = [
        {
            "name": g.get("name"),
            "version": g.get("version"),
            "downloads": g.get("downloads"),
            "project_uri": g.get("project_uri"),
            "info": (g.get("info") or "")[:180],
        }
        for g in payload[:15] if isinstance(g, dict) and g.get("name")
    ]
    return make_result(
        mod, cat, user,
        found=bool(gems),
        url=profile_url,
        data={"count": len(gems), "gems": gems},
    )


def check_rubygems_gem_info(package: str) -> dict[str, Any]:
    """658. Fetch RubyGems metadata for a gem package."""
    mod, cat = "rubygems_gem_info", "Package Registry"
    pkg = _clean_pkg(package)
    api_url = f"https://rubygems.org/api/v1/gems/{quote(pkg, safe='')}.json"
    pkg_url = f"https://rubygems.org/gems/{quote(pkg, safe='')}"
    payload, _, _, early = _fetch_json_endpoint(mod, cat, pkg, api_url, profile_url=pkg_url)
    if early is not None:
        return early
    if not isinstance(payload, dict) or not payload.get("name"):
        return make_result(mod, cat, pkg, found=False, url=pkg_url)
    return make_result(
        mod, cat, pkg,
        found=True,
        url=payload.get("project_uri") or pkg_url,
        data={
            "name": payload.get("name"),
            "version": payload.get("version"),
            "authors": payload.get("authors"),
            "downloads": payload.get("downloads"),
            "licenses": payload.get("licenses"),
            "homepage_uri": payload.get("homepage_uri"),
            "source_code_uri": payload.get("source_code_uri"),
            "info": (payload.get("info") or "")[:240],
        },
    )


def check_packagist_composer_pkg(package: str) -> dict[str, Any]:
    """659. Query Packagist (PHP Composer) by vendor/package or search query."""
    mod, cat = "packagist_composer_pkg", "Package Registry"
    pkg = _clean_pkg(package)
    if "/" in pkg:
        api_url = f"https://packagist.org/packages/{quote(pkg, safe='/')}.json"
        pkg_url = f"https://packagist.org/packages/{quote(pkg, safe='/')}"
        payload, _, _, early = _fetch_json_endpoint(mod, cat, pkg, api_url, profile_url=pkg_url)
        if early is not None:
            return early
        p = payload.get("package") if isinstance(payload, dict) else None
        if not isinstance(p, dict) or not p.get("name"):
            return make_result(mod, cat, pkg, found=False, url=pkg_url)
        return make_result(
            mod, cat, pkg,
            found=True,
            url=pkg_url,
            data={
                "name": p.get("name"),
                "description": p.get("description"),
                "repository": p.get("repository"),
                "downloads": p.get("downloads"),
                "maintainers": p.get("maintainers"),
            },
        )
    api_url = "https://packagist.org/search.json"
    search_url = f"https://packagist.org/?query={quote(pkg, safe='')}"
    payload, _, _, early = _fetch_json_endpoint(
        mod, cat, pkg, api_url, params={"q": pkg, "per_page": 5}, profile_url=search_url
    )
    if early is not None:
        return early
    results = payload.get("results") if isinstance(payload, dict) else None
    if not isinstance(results, list) or not results:
        return make_result(mod, cat, pkg, found=False, url=search_url)
    items = [
        {
            "name": r.get("name"),
            "description": r.get("description"),
            "url": r.get("url"),
            "downloads": r.get("downloads"),
            "favers": r.get("favers"),
        }
        for r in results[:5] if isinstance(r, dict)
    ]
    return make_result(
        mod, cat, pkg,
        found=bool(items),
        url=items[0].get("url") or search_url,
        data={"total": payload.get("total", len(items)), "results": items},
    )


def check_nuget_package_search(package: str) -> dict[str, Any]:
    """660. Search NuGet (.NET) public package registry."""
    mod, cat = "nuget_package_search", "Package Registry"
    pkg = _clean_pkg(package)
    api_url = "https://azuresearch-usnc.nuget.org/query"
    search_url = f"https://www.nuget.org/packages?q={quote(pkg, safe='')}"
    payload, _, _, early = _fetch_json_endpoint(
        mod, cat, pkg, api_url, params={"q": pkg, "take": 5}, profile_url=search_url
    )
    if early is not None:
        return early
    items = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(items, list) or not items:
        return make_result(mod, cat, pkg, found=False, url=search_url)
    packages = [
        {
            "id": p.get("id"),
            "version": p.get("version"),
            "authors": p.get("authors"),
            "totalDownloads": p.get("totalDownloads"),
            "projectUrl": p.get("projectUrl"),
            "description": (p.get("description") or "")[:180],
        }
        for p in items[:5] if isinstance(p, dict) and p.get("id")
    ]
    top_id = packages[0]["id"] if packages else pkg
    return make_result(
        mod, cat, pkg,
        found=bool(packages),
        url=f"https://www.nuget.org/packages/{quote(top_id, safe='')}",
        data={"totalHits": payload.get("totalHits", len(packages)), "packages": packages},
    )


def check_maven_central_search(query: str) -> dict[str, Any]:
    """661. Search Maven Central (Java/JVM) artifact repository."""
    mod, cat = "maven_central_search", "Package Registry"
    q = _clean_pkg(query)
    api_url = "https://search.maven.org/solrsearch/select"
    search_url = f"https://central.sonatype.com/search?q={quote(q, safe='')}"
    payload, _, _, early = _fetch_json_endpoint(
        mod, cat, q, api_url, params={"q": q, "rows": 5, "wt": "json"}, profile_url=search_url
    )
    if early is not None:
        return early
    docs = ((payload.get("response") or {}).get("docs")) if isinstance(payload, dict) else None
    if not isinstance(docs, list) or not docs:
        return make_result(mod, cat, q, found=False, url=search_url)
    artifacts = [
        {
            "id": d.get("id"),
            "group": d.get("g"),
            "artifact": d.get("a"),
            "latestVersion": d.get("latestVersion"),
            "packaging": d.get("p"),
            "timestamp": d.get("timestamp"),
        }
        for d in docs[:5] if isinstance(d, dict)
    ]
    return make_result(
        mod, cat, q,
        found=bool(artifacts),
        url=search_url,
        data={"numFound": (payload.get("response") or {}).get("numFound", len(artifacts)), "artifacts": artifacts},
    )


def check_golang_proxy_module(module_path: str) -> dict[str, Any]:
    """662. Query Go module proxy (proxy.golang.org) for latest version metadata."""
    mod, cat = "golang_proxy_module", "Package Registry"
    pkg = _clean_pkg(module_path).strip("/")
    if not pkg:
        return make_result(mod, cat, pkg, found=False, error="Empty module path")
    # Go proxy requires uppercase letters to be !-escaped.
    escaped = re.sub(r"[A-Z]", lambda m: "!" + m.group(0).lower(), pkg)
    api_url = f"https://proxy.golang.org/{escaped}/@latest"
    pkg_url = f"https://pkg.go.dev/{pkg}"
    payload, _, _, early = _fetch_json_endpoint(mod, cat, pkg, api_url, profile_url=pkg_url)
    if early is not None:
        return early
    if not isinstance(payload, dict) or not payload.get("Version"):
        return make_result(mod, cat, pkg, found=False, url=pkg_url)
    return make_result(
        mod, cat, pkg,
        found=True,
        url=pkg_url,
        data={
            "module": pkg,
            "version": payload.get("Version"),
            "time": payload.get("Time"),
            "origin": payload.get("Origin"),
        },
    )


def check_pubdev_dart_package(package: str) -> dict[str, Any]:
    """663. Query pub.dev API for a Dart/Flutter package."""
    mod, cat = "pubdev_dart_package", "Package Registry"
    pkg = _clean_pkg(package)
    api_url = f"https://pub.dev/api/packages/{quote(pkg, safe='')}"
    pkg_url = f"https://pub.dev/packages/{quote(pkg, safe='')}"
    payload, _, _, early = _fetch_json_endpoint(mod, cat, pkg, api_url, profile_url=pkg_url)
    if early is not None:
        return early
    if not isinstance(payload, dict) or not payload.get("name"):
        return make_result(mod, cat, pkg, found=False, url=pkg_url)
    latest = payload.get("latest") or {}
    pubspec = latest.get("pubspec") or {}
    return make_result(
        mod, cat, pkg,
        found=True,
        url=pkg_url,
        data={
            "name": payload.get("name"),
            "latest_version": latest.get("version"),
            "published": latest.get("published"),
            "description": pubspec.get("description"),
            "homepage": pubspec.get("homepage"),
            "repository": pubspec.get("repository"),
        },
    )


def check_hexpm_elixir_package(package: str) -> dict[str, Any]:
    """664. Query Hex.pm API for an Elixir/Erlang package."""
    mod, cat = "hexpm_elixir_package", "Package Registry"
    pkg = _clean_pkg(package)
    api_url = f"https://hex.pm/api/packages/{quote(pkg, safe='')}"
    pkg_url = f"https://hex.pm/packages/{quote(pkg, safe='')}"
    payload, _, _, early = _fetch_json_endpoint(mod, cat, pkg, api_url, profile_url=pkg_url)
    if early is not None:
        return early
    if not isinstance(payload, dict) or not payload.get("name"):
        return make_result(mod, cat, pkg, found=False, url=pkg_url)
    meta_info = payload.get("meta") or {}
    return make_result(
        mod, cat, pkg,
        found=True,
        url=payload.get("html_url") or pkg_url,
        data={
            "name": payload.get("name"),
            "latest_stable_version": payload.get("latest_stable_version"),
            "downloads": payload.get("downloads"),
            "description": meta_info.get("description"),
            "licenses": meta_info.get("licenses"),
            "links": meta_info.get("links"),
            "updated_at": payload.get("updated_at"),
        },
    )


def check_metacpan_author(username: str) -> dict[str, Any]:
    """665. Query MetaCPAN v1 API for a Perl PAUSE author ID."""
    mod, cat = "metacpan_author", "Developer Identity"
    user = _clean_user(username).upper()
    api_url = f"https://fastapi.metacpan.org/v1/author/{quote(user, safe='')}"
    profile_url = f"https://metacpan.org/author/{quote(user, safe='')}"
    payload, _, _, early = _fetch_json_endpoint(mod, cat, user, api_url, profile_url=profile_url)
    if early is not None:
        return early
    if not isinstance(payload, dict) or not payload.get("pauseid"):
        return make_result(mod, cat, user, found=False, url=profile_url)
    return make_result(
        mod, cat, user,
        found=True,
        url=profile_url,
        data={
            "pauseid": payload.get("pauseid"),
            "name": payload.get("name"),
            "asciiname": payload.get("asciiname"),
            "email": payload.get("email"),
            "website": payload.get("website"),
            "city": payload.get("city"),
            "country": payload.get("country"),
            "updated": payload.get("updated"),
        },
    )


# =============================================================================
# 666-673: Containers, Desktop Apps & AI/ML Ecosystems
# =============================================================================

def check_dockerhub_user_repos(username: str) -> dict[str, Any]:
    """666. Query Docker Hub v2 API for public repositories under a namespace."""
    mod, cat = "dockerhub_user_repos", "Container Registry"
    user = _clean_user(username).lower()
    api_url = f"https://hub.docker.com/v2/repositories/{quote(user, safe='')}/"
    profile_url = f"https://hub.docker.com/u/{quote(user, safe='')}"
    payload, _, _, early = _fetch_json_endpoint(
        mod, cat, user, api_url, params={"page_size": 10}, profile_url=profile_url
    )
    if early is not None:
        return early
    results = payload.get("results") if isinstance(payload, dict) else None
    if not isinstance(results, list) or not results:
        return make_result(mod, cat, user, found=False, url=profile_url)
    repos = [
        {
            "name": r.get("name"),
            "namespace": r.get("namespace"),
            "pull_count": r.get("pull_count"),
            "star_count": r.get("star_count"),
            "last_updated": r.get("last_updated"),
            "description": (r.get("description") or "")[:160],
        }
        for r in results[:10] if isinstance(r, dict)
    ]
    return make_result(
        mod, cat, user,
        found=bool(repos),
        url=profile_url,
        data={"count": payload.get("count", len(repos)), "repositories": repos},
    )


def check_quay_io_namespace(username: str) -> dict[str, Any]:
    """667. Query Red Hat Quay.io API for public container repositories in a namespace."""
    mod, cat = "quay_io_namespace", "Container Registry"
    user = _clean_user(username).lower()
    api_url = "https://quay.io/api/v1/repository"
    profile_url = f"https://quay.io/user/{quote(user, safe='')}"
    payload, _, _, early = _fetch_json_endpoint(
        mod, cat, user, api_url, params={"namespace": user}, profile_url=profile_url
    )
    if early is not None:
        return early
    repos_raw = payload.get("repositories") if isinstance(payload, dict) else None
    if not isinstance(repos_raw, list) or not repos_raw:
        return make_result(mod, cat, user, found=False, url=profile_url)
    repos = [
        {
            "namespace": r.get("namespace"),
            "name": r.get("name"),
            "kind": r.get("kind"),
            "is_public": r.get("is_public"),
            "last_modified": r.get("last_modified"),
            "description": (r.get("description") or "")[:160],
        }
        for r in repos_raw[:15] if isinstance(r, dict)
    ]
    return make_result(
        mod, cat, user,
        found=bool(repos),
        url=profile_url,
        data={"count": len(repos), "repositories": repos},
    )


def check_homebrew_formula_api(package: str) -> dict[str, Any]:
    """668. Query Homebrew formulae JSON API for a macOS/Linux CLI formula."""
    mod, cat = "homebrew_formula_api", "Package Registry"
    pkg = _clean_pkg(package).lower()
    api_url = f"https://formulae.brew.sh/api/formula/{quote(pkg, safe='')}.json"
    pkg_url = f"https://formulae.brew.sh/formula/{quote(pkg, safe='')}"
    payload, _, _, early = _fetch_json_endpoint(mod, cat, pkg, api_url, profile_url=pkg_url)
    if early is not None:
        return early
    if not isinstance(payload, dict) or not payload.get("name"):
        return make_result(mod, cat, pkg, found=False, url=pkg_url)
    return make_result(
        mod, cat, pkg,
        found=True,
        url=pkg_url,
        data={
            "name": payload.get("name"),
            "full_name": payload.get("full_name"),
            "desc": payload.get("desc"),
            "homepage": payload.get("homepage"),
            "license": payload.get("license"),
            "stable_version": (payload.get("versions") or {}).get("stable"),
            "tap": payload.get("tap"),
        },
    )


def check_flathub_app_search(query: str) -> dict[str, Any]:
    """669. Search Flathub Linux desktop application registry via v2 API."""
    mod, cat = "flathub_app_search", "Package Registry"
    q = _clean_pkg(query)
    if not q:
        return make_result(mod, cat, q, found=False, error="Empty query")
    api_url = "https://flathub.org/api/v2/search"
    search_url = f"https://flathub.org/apps/search?q={quote(q, safe='')}"
    resp, err, meta = safe_post(api_url, json_body={"query": q}, headers=_api_headers())
    if err or resp is None:
        return make_result(mod, cat, q, found=False, url=search_url, data=meta, error=err or "Request failed")
    if resp.status_code >= 400:
        return make_result(mod, cat, q, found=False, url=search_url, data=meta, error=f"HTTP {resp.status_code}")
    payload, json_err = safe_json(resp)
    if json_err or not isinstance(payload, dict):
        return make_result(mod, cat, q, found=False, url=search_url, data=meta, error=json_err or "Invalid JSON")
    hits = payload.get("hits") or []
    if not isinstance(hits, list) or not hits:
        return make_result(mod, cat, q, found=False, url=search_url)
    apps = [
        {
            "app_id": h.get("app_id"),
            "name": h.get("name"),
            "summary": h.get("summary"),
            "developer_name": h.get("developer_name"),
            "installs_last_month": h.get("installs_last_month"),
        }
        for h in hits[:5] if isinstance(h, dict)
    ]
    top_id = apps[0].get("app_id") if apps else None
    return make_result(
        mod, cat, q,
        found=bool(apps),
        url=f"https://flathub.org/apps/{quote(top_id, safe='')}" if top_id else search_url,
        data={"totalHits": payload.get("totalHits", len(apps)), "apps": apps},
    )


def check_huggingface_datasets_api(username: str) -> dict[str, Any]:
    """670. Query Hugging Face Hub API for datasets authored by a user/org."""
    mod, cat = "huggingface_datasets_api", "AI/ML Ecosystem"
    user = _clean_user(username)
    api_url = "https://huggingface.co/api/datasets"
    profile_url = f"https://huggingface.co/{quote(user, safe='')}"
    payload, _, _, early = _fetch_json_endpoint(
        mod, cat, user, api_url, params={"author": user, "limit": 10}, profile_url=profile_url
    )
    if early is not None:
        return early
    if not isinstance(payload, list) or not payload:
        return make_result(mod, cat, user, found=False, url=profile_url)
    datasets = [
        {
            "id": d.get("id"),
            "downloads": d.get("downloads"),
            "likes": d.get("likes"),
            "lastModified": d.get("lastModified"),
            "tags": (d.get("tags") or [])[:8],
        }
        for d in payload[:10] if isinstance(d, dict) and d.get("id")
    ]
    return make_result(
        mod, cat, user,
        found=bool(datasets),
        url=profile_url,
        data={"count": len(datasets), "datasets": datasets},
    )


def check_huggingface_spaces_api(username: str) -> dict[str, Any]:
    """671. Query Hugging Face Hub API for Spaces authored by a user/org."""
    mod, cat = "huggingface_spaces_api", "AI/ML Ecosystem"
    user = _clean_user(username)
    api_url = "https://huggingface.co/api/spaces"
    profile_url = f"https://huggingface.co/{quote(user, safe='')}"
    payload, _, _, early = _fetch_json_endpoint(
        mod, cat, user, api_url, params={"author": user, "limit": 10}, profile_url=profile_url
    )
    if early is not None:
        return early
    if not isinstance(payload, list) or not payload:
        return make_result(mod, cat, user, found=False, url=profile_url)
    spaces = [
        {
            "id": s.get("id"),
            "sdk": s.get("sdk"),
            "likes": s.get("likes"),
            "lastModified": s.get("lastModified"),
        }
        for s in payload[:10] if isinstance(s, dict) and s.get("id")
    ]
    return make_result(
        mod, cat, user,
        found=bool(spaces),
        url=profile_url,
        data={"count": len(spaces), "spaces": spaces},
    )


def check_civitai_creator_models(username: str) -> dict[str, Any]:
    """672. Query Civitai public v1 API for AI models published by a creator."""
    mod, cat = "civitai_creator_models", "AI/ML Ecosystem"
    user = _clean_user(username)
    api_url = "https://civitai.com/api/v1/models"
    profile_url = f"https://civitai.com/user/{quote(user, safe='')}"
    payload, _, _, early = _fetch_json_endpoint(
        mod, cat, user, api_url, params={"username": user, "limit": 5}, profile_url=profile_url
    )
    if early is not None:
        return early
    items = payload.get("items") if isinstance(payload, dict) else None
    if not isinstance(items, list) or not items:
        return make_result(mod, cat, user, found=False, url=profile_url)
    models = [
        {
            "id": m.get("id"),
            "name": m.get("name"),
            "type": m.get("type"),
            "nsfw": m.get("nsfw"),
            "stats": m.get("stats"),
        }
        for m in items[:5] if isinstance(m, dict)
    ]
    return make_result(
        mod, cat, user,
        found=bool(models),
        url=profile_url,
        data={"count": len(models), "models": models},
    )


def check_ollama_library_dork(query: str) -> dict[str, Any]:
    """673. Dork Ollama model library for models or publishers."""
    q = _clean_pkg(query)
    return _dork_module(
        "ollama_library_dork",
        "AI/ML Ecosystem",
        q,
        f'site:ollama.com/library "{q}"',
        filter_domain="ollama.com",
    )


# =============================================================================
# 674-680: Academic, Research & Publication Forensics
# =============================================================================

def check_arxiv_author_search(name: str) -> dict[str, Any]:
    """674. Search arXiv Atom API for papers by author name."""
    mod, cat = "arxiv_author_search", "Academic & Research"
    author = _clean_name(name)
    if not author:
        return make_result(mod, cat, author, found=False, error="Empty author name")
    api_url = "https://export.arxiv.org/api/query"
    search_url = f"https://arxiv.org/search/?query={quote(author, safe='')}&searchtype=author"
    resp, err, meta = safe_get(
        api_url,
        params={"search_query": f'au:"{author}"', "max_results": 5},
        headers={"User-Agent": KERYX_USER_AGENT, "Accept": "application/atom+xml, application/xml"},
    )
    if err or resp is None:
        return make_result(mod, cat, author, found=False, url=search_url, data=meta, error=err or "Request failed")
    if resp.status_code >= 400:
        return make_result(mod, cat, author, found=False, url=search_url, data=meta, error=f"HTTP {resp.status_code}")
    root, xml_err = safe_xml(resp.content)
    if xml_err or root is None:
        return make_result(mod, cat, author, found=False, url=search_url, data=meta, error=xml_err or "Invalid XML")
    entries = root.findall("atom:entry", _ARXIV_NS)
    if not entries:
        return make_result(mod, cat, author, found=False, url=search_url)
    papers = []
    for entry in entries[:5]:
        title_el = entry.find("atom:title", _ARXIV_NS)
        id_el = entry.find("atom:id", _ARXIV_NS)
        pub_el = entry.find("atom:published", _ARXIV_NS)
        authors = [
            a.findtext("atom:name", default="", namespaces=_ARXIV_NS)
            for a in entry.findall("atom:author", _ARXIV_NS)
        ]
        papers.append({
            "id": (id_el.text or "").strip() if id_el is not None else "",
            "title": re.sub(r"\s+", " ", (title_el.text or "")).strip() if title_el is not None else "",
            "published": (pub_el.text or "").strip() if pub_el is not None else "",
            "authors": [a for a in authors if a][:8],
        })
    return make_result(
        mod, cat, author,
        found=bool(papers),
        url=papers[0].get("id") or search_url,
        data={"count": len(papers), "papers": papers},
    )


def check_semanticscholar_author(name: str) -> dict[str, Any]:
    """675. Search Semantic Scholar Graph API for researcher profiles."""
    mod, cat = "semanticscholar_author", "Academic & Research"
    author = _clean_name(name)
    api_url = "https://api.semanticscholar.org/graph/v1/author/search"
    search_url = f"https://www.semanticscholar.org/search?q={quote(author, safe='')}"
    payload, _, _, early = _fetch_json_endpoint(
        mod, cat, author, api_url,
        params={
            "query": author,
            "limit": 5,
            "fields": "name,url,affiliations,paperCount,citationCount,hIndex",
        },
        profile_url=search_url,
    )
    if early is not None:
        return early
    items = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(items, list) or not items:
        return make_result(mod, cat, author, found=False, url=search_url)
    authors = [
        {
            "authorId": a.get("authorId"),
            "name": a.get("name"),
            "url": a.get("url"),
            "affiliations": a.get("affiliations"),
            "paperCount": a.get("paperCount"),
            "citationCount": a.get("citationCount"),
            "hIndex": a.get("hIndex"),
        }
        for a in items[:5] if isinstance(a, dict)
    ]
    return make_result(
        mod, cat, author,
        found=bool(authors),
        url=authors[0].get("url") or search_url,
        data={"total": payload.get("total", len(authors)), "authors": authors},
    )


def check_openalex_author_api(name: str) -> dict[str, Any]:
    """676. Search OpenAlex open scholarly catalog for author profiles."""
    mod, cat = "openalex_author_api", "Academic & Research"
    author = _clean_name(name)
    api_url = "https://api.openalex.org/authors"
    search_url = f"https://openalex.org/authors?search={quote(author, safe='')}"
    payload, _, _, early = _fetch_json_endpoint(
        mod, cat, author, api_url, params={"search": author, "per-page": 5}, profile_url=search_url
    )
    if early is not None:
        return early
    results = payload.get("results") if isinstance(payload, dict) else None
    if not isinstance(results, list) or not results:
        return make_result(mod, cat, author, found=False, url=search_url)
    authors = [
        {
            "id": a.get("id"),
            "orcid": a.get("orcid"),
            "display_name": a.get("display_name"),
            "works_count": a.get("works_count"),
            "cited_by_count": a.get("cited_by_count"),
            "last_known_institutions": [
                inst.get("display_name")
                for inst in (a.get("last_known_institutions") or [])[:3] if isinstance(inst, dict)
            ],
        }
        for a in results[:5] if isinstance(a, dict)
    ]
    return make_result(
        mod, cat, author,
        found=bool(authors),
        url=authors[0].get("id") or search_url,
        data={"count": (payload.get("meta") or {}).get("count", len(authors)), "authors": authors},
    )


def check_orcid_researcher_api(name: str) -> dict[str, Any]:
    """677. Search ORCID public v3.0 API for researcher identifiers."""
    mod, cat = "orcid_researcher_api", "Academic & Research"
    author = _clean_name(name)
    api_url = "https://pub.orcid.org/v3.0/search/"
    search_url = f"https://orcid.org/orcid-search/search?searchQuery={quote(author, safe='')}"
    payload, _, _, early = _fetch_json_endpoint(
        mod, cat, author, api_url,
        headers=_api_headers({"Accept": "application/json"}),
        params={"q": author, "rows": 5},
        profile_url=search_url,
    )
    if early is not None:
        return early
    results = payload.get("result") if isinstance(payload, dict) else None
    if not isinstance(results, list) or not results:
        return make_result(mod, cat, author, found=False, url=search_url)
    orcids = []
    for r in results[:5]:
        oid = (r or {}).get("orcid-identifier") or {}
        if oid.get("path"):
            orcids.append({
                "orcid": oid.get("path"),
                "uri": oid.get("uri") or f"https://orcid.org/{oid.get('path')}",
            })
    return make_result(
        mod, cat, author,
        found=bool(orcids),
        url=orcids[0].get("uri") if orcids else search_url,
        data={"num_found": payload.get("num-found", len(orcids)), "orcids": orcids},
    )


def check_crossref_works_author(name: str) -> dict[str, Any]:
    """678. Search Crossref DOI registry for publications by author name."""
    mod, cat = "crossref_works_author", "Academic & Research"
    author = _clean_name(name)
    api_url = "https://api.crossref.org/works"
    search_url = f"https://search.crossref.org/?q={quote(author, safe='')}&from_ui=yes"
    payload, _, _, early = _fetch_json_endpoint(
        mod, cat, author, api_url,
        params={"query.author": author, "rows": 5},
        profile_url=search_url,
    )
    if early is not None:
        return early
    msg = payload.get("message") if isinstance(payload, dict) else None
    items = msg.get("items") if isinstance(msg, dict) else None
    if not isinstance(items, list) or not items:
        return make_result(mod, cat, author, found=False, url=search_url)
    works = [
        {
            "DOI": w.get("DOI"),
            "title": (w.get("title") or [""])[0],
            "type": w.get("type"),
            "publisher": w.get("publisher"),
            "URL": w.get("URL"),
        }
        for w in items[:5] if isinstance(w, dict)
    ]
    return make_result(
        mod, cat, author,
        found=bool(works),
        url=works[0].get("URL") or search_url,
        data={"total_results": msg.get("total-results", len(works)), "works": works},
    )


def check_zenodo_records_api(query: str) -> dict[str, Any]:
    """679. Search Zenodo open research repository for datasets, code, and papers."""
    mod, cat = "zenodo_records_api", "Academic & Research"
    q = _clean_name(query)
    api_url = "https://zenodo.org/api/records"
    search_url = f"https://zenodo.org/search?q={quote(q, safe='')}"
    payload, _, _, early = _fetch_json_endpoint(
        mod, cat, q, api_url, params={"q": q, "size": 5}, profile_url=search_url
    )
    if early is not None:
        return early
    hits_obj = payload.get("hits") if isinstance(payload, dict) else None
    hits = hits_obj.get("hits") if isinstance(hits_obj, dict) else None
    if not isinstance(hits, list) or not hits:
        return make_result(mod, cat, q, found=False, url=search_url)
    records = []
    for h in hits[:5]:
        if not isinstance(h, dict):
            continue
        meta_rec = h.get("metadata") or {}
        records.append({
            "id": h.get("id"),
            "doi": h.get("doi"),
            "title": meta_rec.get("title"),
            "publication_date": meta_rec.get("publication_date"),
            "html_url": (h.get("links") or {}).get("html"),
            "creators": [c.get("name") for c in (meta_rec.get("creators") or [])[:5] if isinstance(c, dict)],
        })
    return make_result(
        mod, cat, q,
        found=bool(records),
        url=records[0].get("html_url") or search_url,
        data={"total": hits_obj.get("total", len(records)), "records": records},
    )


def check_dblp_author_api(name: str) -> dict[str, Any]:
    """680. Search DBLP Computer Science Bibliography API for authors."""
    mod, cat = "dblp_author_api", "Academic & Research"
    author = _clean_name(name)
    api_url = "https://dblp.org/search/author/api"
    search_url = f"https://dblp.org/search?q={quote(author, safe='')}"
    payload, _, _, early = _fetch_json_endpoint(
        mod, cat, author, api_url, params={"q": author, "format": "json", "h": 5}, profile_url=search_url
    )
    if early is not None:
        return early
    hits_obj = ((payload.get("result") or {}).get("hits")) if isinstance(payload, dict) else None
    hit_list = hits_obj.get("hit") if isinstance(hits_obj, dict) else None
    if not isinstance(hit_list, list) or not hit_list:
        return make_result(mod, cat, author, found=False, url=search_url)
    authors = []
    for h in hit_list[:5]:
        info = (h or {}).get("info") or {}
        if info.get("author"):
            authors.append({
                "author": info.get("author"),
                "url": info.get("url"),
                "aliases": (info.get("aliases") or {}).get("alias"),
            })
    return make_result(
        mod, cat, author,
        found=bool(authors),
        url=authors[0].get("url") if authors else search_url,
        data={"total": hits_obj.get("@total", len(authors)), "authors": authors},
    )


# =============================================================================
# Registry & Orchestrator
# =============================================================================

BATCH_641_680_MODULES: dict[str, Callable[[str], dict[str, Any]]] = {
    "check_github_user_profile_full": check_github_user_profile_full,
    "check_github_user_orgs": check_github_user_orgs,
    "check_github_user_ssh_keys": check_github_user_ssh_keys,
    "check_github_user_gpg_keys": check_github_user_gpg_keys,
    "check_github_user_gists": check_github_user_gists,
    "check_gitlab_user_api": check_gitlab_user_api,
    "check_bitbucket_workspace": check_bitbucket_workspace,
    "check_sourcehut_user": check_sourcehut_user,
    "check_codeberg_user_api": check_codeberg_user_api,
    "check_launchpad_ubuntu_user": check_launchpad_ubuntu_user,
    "check_pypi_package_json": check_pypi_package_json,
    "check_pypi_user_dork": check_pypi_user_dork,
    "check_npm_registry_package": check_npm_registry_package,
    "check_npm_maintainer_search": check_npm_maintainer_search,
    "check_crates_io_user": check_crates_io_user,
    "check_crates_io_crate": check_crates_io_crate,
    "check_rubygems_user_gems": check_rubygems_user_gems,
    "check_rubygems_gem_info": check_rubygems_gem_info,
    "check_packagist_composer_pkg": check_packagist_composer_pkg,
    "check_nuget_package_search": check_nuget_package_search,
    "check_maven_central_search": check_maven_central_search,
    "check_golang_proxy_module": check_golang_proxy_module,
    "check_pubdev_dart_package": check_pubdev_dart_package,
    "check_hexpm_elixir_package": check_hexpm_elixir_package,
    "check_metacpan_author": check_metacpan_author,
    "check_dockerhub_user_repos": check_dockerhub_user_repos,
    "check_quay_io_namespace": check_quay_io_namespace,
    "check_homebrew_formula_api": check_homebrew_formula_api,
    "check_flathub_app_search": check_flathub_app_search,
    "check_huggingface_datasets_api": check_huggingface_datasets_api,
    "check_huggingface_spaces_api": check_huggingface_spaces_api,
    "check_civitai_creator_models": check_civitai_creator_models,
    "check_ollama_library_dork": check_ollama_library_dork,
    "check_arxiv_author_search": check_arxiv_author_search,
    "check_semanticscholar_author": check_semanticscholar_author,
    "check_openalex_author_api": check_openalex_author_api,
    "check_orcid_researcher_api": check_orcid_researcher_api,
    "check_crossref_works_author": check_crossref_works_author,
    "check_zenodo_records_api": check_zenodo_records_api,
    "check_dblp_author_api": check_dblp_author_api,
}

BATCH_FUNCTIONS = BATCH_641_680_MODULES


def run_batch_641_680(target_type: str, target_value: str) -> list[dict[str, Any]]:
    """Run applicable Modules 641-680 for target_type and target_value."""
    t_type = (target_type or "").strip().lower()
    t_val = (target_value or "").strip()
    if not t_val:
        return []

    tasks: list[tuple[Callable[[str], dict[str, Any]], str]] = []
    if t_type == "username":
        u = _clean_user(t_val)
        tasks = [
            (check_github_user_profile_full, u),
            (check_github_user_orgs, u),
            (check_github_user_ssh_keys, u),
            (check_github_user_gpg_keys, u),
            (check_github_user_gists, u),
            (check_gitlab_user_api, u),
            (check_bitbucket_workspace, u),
            (check_sourcehut_user, u),
            (check_codeberg_user_api, u),
            (check_launchpad_ubuntu_user, u),
            (check_pypi_user_dork, u),
            (check_npm_maintainer_search, u),
            (check_crates_io_user, u),
            (check_rubygems_user_gems, u),
            (check_metacpan_author, u),
            (check_dockerhub_user_repos, u),
            (check_quay_io_namespace, u),
            (check_huggingface_datasets_api, u),
            (check_huggingface_spaces_api, u),
            (check_civitai_creator_models, u),
            (check_ollama_library_dork, u),
        ]
    elif t_type == "package":
        p = _clean_pkg(t_val)
        tasks = [
            (check_pypi_package_json, p),
            (check_npm_registry_package, p),
            (check_crates_io_crate, p),
            (check_rubygems_gem_info, p),
            (check_packagist_composer_pkg, p),
            (check_nuget_package_search, p),
            (check_maven_central_search, p),
            (check_golang_proxy_module, p),
            (check_pubdev_dart_package, p),
            (check_hexpm_elixir_package, p),
            (check_homebrew_formula_api, p),
            (check_flathub_app_search, p),
            (check_ollama_library_dork, p),
        ]
    elif t_type in ("person", "author"):
        name = _clean_name(t_val)
        tasks = [
            (check_arxiv_author_search, name),
            (check_semanticscholar_author, name),
            (check_openalex_author_api, name),
            (check_orcid_researcher_api, name),
            (check_crossref_works_author, name),
            (check_zenodo_records_api, name),
            (check_dblp_author_api, name),
            (check_pypi_user_dork, name),
        ]
    elif t_type in ("company", "org"):
        org = _clean_name(t_val)
        slug = re.sub(r"[^a-zA-Z0-9_-]+", "", org).lower()
        tasks = [
            (check_zenodo_records_api, org),
            (check_crossref_works_author, org),
        ]
        if slug:
            tasks.extend([
                (check_github_user_profile_full, slug),
                (check_bitbucket_workspace, slug),
                (check_dockerhub_user_repos, slug),
                (check_quay_io_namespace, slug),
                (check_huggingface_datasets_api, slug),
                (check_huggingface_spaces_api, slug),
            ])
    elif t_type == "keyword":
        kw = _clean_name(t_val)
        tasks = [
            (check_packagist_composer_pkg, kw),
            (check_nuget_package_search, kw),
            (check_maven_central_search, kw),
            (check_flathub_app_search, kw),
            (check_ollama_library_dork, kw),
            (check_arxiv_author_search, kw),
            (check_openalex_author_api, kw),
            (check_crossref_works_author, kw),
            (check_zenodo_records_api, kw),
            (check_dblp_author_api, kw),
        ]
    elif t_type == "email" and "@" in t_val:
        local = _clean_user(t_val.split("@", 1)[0])
        if local:
            tasks = [
                (check_github_user_profile_full, local),
                (check_github_user_gpg_keys, local),
                (check_gitlab_user_api, local),
                (check_codeberg_user_api, local),
                (check_npm_maintainer_search, local),
                (check_pypi_user_dork, local),
            ]

    if not tasks:
        return []

    results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=6) as pool:
        future_map = {pool.submit(fn, arg): fn.__name__ for fn, arg in tasks}
        for fut in as_completed(future_map):
            fn_name = future_map[fut]
            try:
                res = fut.result()
                if isinstance(res, dict):
                    results.append(res)
            except Exception as exc:
                results.append(make_result(fn_name, "Error", t_val, error=str(exc)))
    return results
