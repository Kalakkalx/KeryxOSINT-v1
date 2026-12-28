"""Multi-Vector Email Harvester & Recursive Pivot Engine for DEEP SCAN and DARK SCAN."""

from __future__ import annotations

import html
import random
import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any
from urllib.parse import quote, unquote, urlparse

from modules.free_batch_01 import (
    check_gravatar,
    check_hudsonrock_email,
    check_xposedornot_analytics,
    check_xposedornot_email,
    resolve_dns_records,
    safe_get,
    safe_json,
)
from modules.free_batch_121_150 import check_email_gravatar_avatar_hash
from modules.email_phone_deep import run_deep_email_osint

try:
    import trio
    import httpx
    from holehe.core import (
        get_functions as holehe_funcs,
        import_submodules as holehe_import,
        launch_module as holehe_launch,
    )
    HAS_HOLEHE = True
except ImportError:
    HAS_HOLEHE = False


DESKTOP_USER_AGENTS = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36",
)

JUNK_LOCAL_PREFIXES = (
    "noreply",
    "no-reply",
    "donotreply",
    "do-not-reply",
    "mailer-daemon",
    "postmaster",
    "bounce",
    "notifications",
    "error-lite",
    "error-html",
)

JUNK_DOMAINS = frozenset({
    "example.com",
    "example.org",
    "example.net",
    "domain.com",
    "yourdomain.com",
    "email.com",
    "test.com",
    "localhost",
    "sentry.io",
    "ingest.sentry.io",
    "wixpress.com",
    "wix.com",
    "w3.org",
    "schema.org",
    "cloudflare.com",
    "placeholder.com",
    "company.com",
    "mysite.com",
    "users.noreply.github.com",
    "noreply.github.com",
    "duckduckgo.com",
    "bing.com",
})

JUNK_SUFFIXES = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico",
    ".css", ".js", ".jsx", ".ts", ".tsx", ".woff", ".woff2",
    ".ttf", ".eot", ".map", ".json", ".xml", ".mp4", ".webm",
)

BLOCKED_SCRAPE_DOMAINS = (
    "linkedin.com",
    "facebook.com",
    "instagram.com",
    "twitter.com",
    "x.com",
    "tiktok.com",
)

_STANDARD_EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,15}\b")
_OBFUSCATED_EMAIL_RE = re.compile(
    r"\b([a-zA-Z0-9._%+-]{1,64})\s*(?:\[at\]|\(at\)|\{at\}|<at>|\s+at\s+)\s*"
    r"([a-zA-Z0-9-]+(?:\s*(?:\[dot\]|\(dot\)|\{dot\}|<dot>|\s+dot\s+|\.)\s*[a-zA-Z0-9-]+)+)\b",
    re.IGNORECASE,
)


def _is_valid_candidate_email(email: str) -> bool:
    em = (email or "").strip().lower()
    if not em or "@" not in em or len(em) > 254:
        return False
    local, domain = em.split("@", 1)
    if not local or not domain or "." not in domain:
        return False
    if local.startswith(".") or local.endswith(".") or ".." in local or ".." in domain:
        return False
    if any(local == p or local.startswith(f"{p}+") for p in JUNK_LOCAL_PREFIXES):
        return False
    if domain in JUNK_DOMAINS or any(domain.endswith(f".{jd}") for jd in JUNK_DOMAINS):
        return False
    if any(em.endswith(ext) for ext in JUNK_SUFFIXES):
        return False
    if re.match(r"^\d+x\.", domain):
        return False
    tld = domain.rsplit(".", 1)[-1]
    if not tld.isalpha() or len(tld) < 2:
        return False
    return True


def extract_emails_from_text(text: str) -> list[str]:
    """Extract standard and de-obfuscated emails while filtering false positives."""
    if not text:
        return []

    decoded = html.unescape(text)
    decoded = decoded.replace("%40", "@").replace("&#64;", "@").replace("&#x40;", "@")
    found: list[str] = []
    seen: set[str] = set()

    def _add(candidate: str) -> None:
        c = candidate.strip(".,;:!?\"'<>()[]{}").lower()
        if _is_valid_candidate_email(c) and c not in seen:
            seen.add(c)
            found.append(c)

    for m in _STANDARD_EMAIL_RE.findall(decoded):
        _add(m)

    for local, dom_raw in _OBFUSCATED_EMAIL_RE.findall(decoded):
        dom_norm = re.sub(r"\s*(?:\[dot\]|\(dot\)|\{dot\}|<dot>|\s+dot\s+)\s*", ".", dom_raw, flags=re.IGNORECASE)
        dom_norm = re.sub(r"\s+", "", dom_norm)
        _add(f"{local}@{dom_norm}")

    return found


def _browser_headers(referer: str | None = None) -> dict[str, str]:
    hdrs = {
        "User-Agent": random.choice(DESKTOP_USER_AGENTS),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
    }
    if referer:
        hdrs["Referer"] = referer
    return hdrs


def _safe_get_capped_text(
    url: str,
    *,
    max_bytes: int = 65536,
    headers: dict[str, str] | None = None,
    timeout: int | float = 6,
) -> tuple[int, str]:
    """Stream-download up to max_bytes from url so huge .patch or HTML files never stall."""
    import requests as _req
    try:
        with _req.get(
            url,
            headers=headers or _browser_headers(),
            timeout=timeout,
            stream=True,
            allow_redirects=True,
        ) as resp:
            if resp.status_code != 200:
                return resp.status_code, ""
            chunks: list[bytes] = []
            total = 0
            for chunk in resp.iter_content(chunk_size=8192):
                if not chunk:
                    continue
                chunks.append(chunk)
                total += len(chunk)
                if total >= max_bytes:
                    break
            return resp.status_code, b"".join(chunks).decode("utf-8", errors="replace")
    except Exception:
        return 0, ""


def _run_holehe_on_email(email: str) -> list[dict[str, Any]]:
    """Run Holehe asynchronously in an isolated trio runner with a 15s cap."""
    out: list[dict[str, Any]] = []
    if not HAS_HOLEHE:
        return out

    async def _runner() -> None:
        async with httpx.AsyncClient(timeout=6.0) as client:
            mods = holehe_import("holehe.modules")
            funcs = holehe_funcs(mods)
            with trio.move_on_after(15.0):
                async with trio.open_nursery() as nursery:
                    for fn in funcs:
                        nursery.start_soon(holehe_launch, fn, email, client, out)

    try:
        trio.run(_runner)
    except Exception:
        pass
    return [item for item in out if isinstance(item, dict) and item.get("exists") is True]


def _vector_a_github_forensics(username: str) -> tuple[list[tuple[str, str, int]], list[str], list[str]]:
    """Vector A: Deep GitHub profile, HTML, repo commits (.patch), and README email mining."""
    hits: list[tuple[str, str, int]] = []
    discovered_urls: list[str] = []
    discovered_bios: list[str] = []
    uname = (username or "").strip().lstrip("@")
    if not uname:
        return hits, discovered_urls, discovered_bios

    gh_headers = {"Accept": "application/vnd.github+json"}
    user_resp, user_err, _ = safe_get(f"https://api.github.com/users/{quote(uname, safe='')}", headers=gh_headers)
    if not user_err and user_resp is not None and user_resp.status_code == 200:
        u_json, j_err = safe_json(user_resp)
        if not j_err and isinstance(u_json, dict):
            if u_json.get("email"):
                for em in extract_emails_from_text(str(u_json["email"])):
                    hits.append((em, "GitHub Profile", 95))
            if u_json.get("bio"):
                discovered_bios.append(str(u_json["bio"]))
                for em in extract_emails_from_text(str(u_json["bio"])):
                    hits.append((em, "GitHub Bio", 95))
            if u_json.get("blog"):
                blog = str(u_json["blog"]).strip()
                if blog and not blog.startswith("http"):
                    blog = f"https://{blog}"
                if blog:
                    discovered_urls.append(blog)

    # Always scrape profile HTML for mailto / pinned repos / fallback if API rate-limited
    html_repos: list[str] = []
    prof_resp, prof_err, _ = safe_get(f"https://github.com/{quote(uname, safe='')}", headers=_browser_headers())
    if not prof_err and prof_resp is not None and prof_resp.status_code == 200:
        p_text = prof_resp.text or ""
        for mailto in re.findall(r'mailto:([^"\'\s<>?]+)', p_text, re.IGNORECASE):
            for em in extract_emails_from_text(mailto):
                hits.append((em, "GitHub Profile HTML", 95))
        for em in extract_emails_from_text(p_text):
            hits.append((em, "GitHub Profile HTML", 90))
        for repo_name in re.findall(rf'href="/{re.escape(uname)}/([A-Za-z0-9._-]+)"', p_text, re.IGNORECASE):
            if repo_name not in ("followers", "following", "repositories", "projects", "packages", "stars") and repo_name not in html_repos:
                html_repos.append(repo_name)

    # Public events quick commit scan
    ev_resp, ev_err, _ = safe_get(f"https://api.github.com/users/{quote(uname, safe='')}/events/public", headers=gh_headers)
    if not ev_err and ev_resp is not None and ev_resp.status_code == 200:
        ev_json, j_err = safe_json(ev_resp)
        if not j_err and isinstance(ev_json, list):
            for ev in ev_json:
                if not isinstance(ev, dict):
                    continue
                for c in (ev.get("payload") or {}).get("commits") or []:
                    if isinstance(c, dict):
                        em_raw = ((c.get("author") or {}).get("email")) or ""
                        for em in extract_emails_from_text(str(em_raw)):
                            hits.append((em, "GitHub Public Events", 95))

    # Up to 5 non-fork recently pushed repos
    repos_to_scan: list[tuple[str, str]] = []
    r_resp, r_err, _ = safe_get(
        f"https://api.github.com/users/{quote(uname, safe='')}/repos",
        params={"sort": "pushed", "per_page": 10},
        headers=gh_headers,
    )
    if not r_err and r_resp is not None and r_resp.status_code == 200:
        r_json, j_err = safe_json(r_resp)
        if not j_err and isinstance(r_json, list):
            for repo in r_json:
                if isinstance(repo, dict) and not repo.get("fork") and repo.get("name"):
                    repos_to_scan.append((str(repo["name"]), str(repo.get("default_branch") or "main")))
                    if len(repos_to_scan) >= 5:
                        break
    if not repos_to_scan:
        tab_resp, tab_err, _ = safe_get(f"https://github.com/{quote(uname, safe='')}?tab=repositories", headers=_browser_headers())
        if not tab_err and tab_resp is not None and tab_resp.status_code == 200:
            for rn in re.findall(rf'href="/{re.escape(uname)}/([A-Za-z0-9._-]+)"', tab_resp.text or "", re.IGNORECASE):
                if rn not in [x[0] for x in repos_to_scan] and rn not in ("followers", "following"):
                    repos_to_scan.append((rn, "main"))
                    if len(repos_to_scan) >= 5:
                        break
        for rn in html_repos:
            if rn not in [x[0] for x in repos_to_scan]:
                repos_to_scan.append((rn, "main"))
                if len(repos_to_scan) >= 5:
                    break

    def _scan_single_repo(repo_item: tuple[str, str]) -> list[tuple[str, str, int]]:
        repo_name, default_branch = repo_item
        local_hits: list[tuple[str, str, int]] = []
        shas: list[str] = []
        c_resp, c_err, _ = safe_get(
            f"https://api.github.com/repos/{quote(uname, safe='')}/{quote(repo_name, safe='')}/commits",
            params={"per_page": 3},
            headers=gh_headers,
            timeout=6,
        )
        if not c_err and c_resp is not None and c_resp.status_code == 200:
            c_json, j_err = safe_json(c_resp)
            if not j_err and isinstance(c_json, list):
                for cm in c_json[:3]:
                    if isinstance(cm, dict):
                        if cm.get("sha"):
                            shas.append(str(cm["sha"]))
                        author_email = (((cm.get("commit") or {}).get("author") or {}).get("email")) or ""
                        for em in extract_emails_from_text(str(author_email)):
                            local_hits.append((em, "GitHub Commit API", 95))
        if not shas:
            ch_resp, ch_err, _ = safe_get(
                f"https://github.com/{quote(uname, safe='')}/{quote(repo_name, safe='')}/commits",
                headers=_browser_headers(),
                timeout=6,
            )
            if not ch_err and ch_resp is not None and ch_resp.status_code == 200:
                shas = list(dict.fromkeys(
                    re.findall(rf'/{re.escape(uname)}/{re.escape(repo_name)}/commit/([0-9a-f]{{7,40}})', ch_resp.text or "", re.IGNORECASE)
                ))[:3]

        for sha in shas[:2]:
            p_code, patch_head = _safe_get_capped_text(
                f"https://github.com/{quote(uname, safe='')}/{quote(repo_name, safe='')}/commit/{sha}.patch",
                max_bytes=16384,
                headers=_browser_headers(),
                timeout=6,
            )
            if p_code == 200 and patch_head:
                for hdr_line in re.findall(r"^(?:From|Signed-off-by|Co-authored-by):\s*(.+)$", patch_head, re.MULTILINE | re.IGNORECASE):
                    for em in extract_emails_from_text(hdr_line):
                        local_hits.append((em, "GitHub Commit Patch", 95))

        for branch in dict.fromkeys((default_branch, "main", "master")):
            rm_code, rm_text = _safe_get_capped_text(
                f"https://raw.githubusercontent.com/{quote(uname, safe='')}/{quote(repo_name, safe='')}/{branch}/README.md",
                max_bytes=65536,
                timeout=5,
            )
            if rm_code == 200 and rm_text:
                for em in extract_emails_from_text(rm_text):
                    local_hits.append((em, "GitHub Repo README", 95))
                break
        return local_hits

    if repos_to_scan:
        with ThreadPoolExecutor(max_workers=5) as repo_exec:
            for repo_hits in repo_exec.map(_scan_single_repo, repos_to_scan[:5]):
                hits.extend(repo_hits)

    return hits, discovered_urls, discovered_bios


def _parse_search_links_and_snippets(engine: str, html_text: str) -> tuple[list[tuple[str, str]], list[str]]:
    """Extract (snippet_source_label, text_block) and external result URLs from DDG/Bing HTML."""
    snippets: list[tuple[str, str]] = []
    urls: list[str] = []
    clean_text = html.unescape(re.sub(r"<[^>]+>", " ", html_text or ""))

    for href in re.findall(r'href=["\']([^"\']+)["\']', html_text or "", re.IGNORECASE):
        u = html.unescape(href)
        if "uddg=" in u:
            m = re.search(r"uddg=([^&]+)", u)
            if m:
                u = unquote(m.group(1))
        if u.startswith(("http://", "https://")):
            host = (urlparse(u).netloc or "").lower()
            if not any(eng in host for eng in ("duckduckgo.com", "bing.com", "microsoft.com", "msn.com")):
                urls.append(u)

    if "linkedin.com" in clean_text.lower():
        snippets.append(("LinkedIn Search Snippet", clean_text))
    elif "github.com" in clean_text.lower():
        snippets.append(("GitHub Search Snippet", clean_text))
    else:
        snippets.append((f"{engine} Search Snippet", clean_text))

    return snippets, urls


def _vector_b_search_dorks(
    username: str,
    dark_mode: bool = False,
    priority_keywords: list[str] | None = None,
) -> list[tuple[str, str, int]]:
    """Vector B: Multi-engine search dorking (DDG HTML, DDG Lite, Bing) + top 8 page scrape."""
    hits: list[tuple[str, str, int]] = []
    uname = (username or "").strip().lstrip("@")
    if not uname:
        return hits

    priority_dorks: list[str] = []
    for kw in (priority_keywords or [])[:3]:
        kw_clean = str(kw or "").strip()
        if kw_clean and kw_clean.lower() != uname.lower():
            priority_dorks.append(f'"{uname}" "{kw_clean}" email')

    dorks = priority_dorks + [
        f'"{uname}" email',
        f'"{uname}" "@gmail.com" OR "@yahoo.com" OR "@outlook.com" OR "@proton.me" OR "@protonmail.com"',
        f'site:linkedin.com/in/ "{uname}"',
        f'site:github.com "{uname}"',
        f'site:linktr.ee "{uname}" OR site:beacons.ai "{uname}" OR site:about.me "{uname}"',
    ]
    if dark_mode:
        dorks.append(f'"{uname}" "password" OR "leak" OR "breach" OR "pastebin" OR "contact"')

    engines = (
        ("DuckDuckGo HTML", "https://html.duckduckgo.com/html/", "q"),
        ("DuckDuckGo Lite", "https://lite.duckduckgo.com/lite/", "q"),
        ("Bing", "https://www.bing.com/search", "q"),
    )

    candidate_urls: list[str] = []
    seen_urls: set[str] = set()

    for idx, query in enumerate(dorks):
        eng_name, base_url, param_key = engines[idx % len(engines)]
        if idx > 0:
            time.sleep(random.uniform(1.0, 1.4))

        resp, err, _ = safe_get(base_url, params={param_key: query}, headers=_browser_headers("https://duckduckgo.com/"), timeout=5)
        if err or resp is None or resp.status_code not in (200, 202):
            # Polite fallback to secondary engine
            fb_name, fb_url, fb_key = engines[(idx + 1) % len(engines)]
            time.sleep(0.8)
            resp, err, _ = safe_get(fb_url, params={fb_key: query}, headers=_browser_headers(), timeout=5)
            eng_name = fb_name
            if err or resp is None or resp.status_code not in (200, 202):
                continue

        snippets, urls = _parse_search_links_and_snippets(eng_name, resp.text or "")
        for src_label, txt in snippets:
            for em in extract_emails_from_text(txt):
                conf = 85 if uname.lower() in txt.lower() else 70
                hits.append((em, src_label, conf))
        for u in urls:
            for em in extract_emails_from_text(u):
                hits.append((em, f"{eng_name} Result URL", 85))
            host = (urlparse(u).netloc or "").lower()
            if any(b in host for b in BLOCKED_SCRAPE_DOMAINS):
                continue
            if u not in seen_urls:
                seen_urls.add(u)
                candidate_urls.append(u)

    def _scrape_result_page(target_url: str) -> list[tuple[str, str, int]]:
        local_hits: list[tuple[str, str, int]] = []
        code, body = _safe_get_capped_text(target_url, max_bytes=131072, headers=_browser_headers(), timeout=5)
        if code != 200 or not body:
            return local_hits
        for em in extract_emails_from_text(body):
            local_hits.append((em, f"Search Page ({urlparse(target_url).netloc})", 70))
        return local_hits

    if candidate_urls:
        with ThreadPoolExecutor(max_workers=6) as executor:
            for res_list in executor.map(_scrape_result_page, candidate_urls[:8]):
                hits.extend(res_list)

    return hits


def _vector_c_bio_links_registries(
    username: str,
    discovered_urls: list[str],
    discovered_bios: list[str],
) -> list[tuple[str, str, int]]:
    """Vector C: Scan bios, link-in-bio pages, personal sites, Keybase, npm, PyPI & OpenPGP."""
    hits: list[tuple[str, str, int]] = []
    uname = (username or "").strip().lstrip("@")

    for bio in discovered_bios or []:
        for em in extract_emails_from_text(str(bio)):
            hits.append((em, "Discovered Profile Bio", 95))

    link_in_bio_hosts = ("linktr.ee", "beacons.ai", "komi.io", "pillar.io", "lnk.bio", "link.me", "carrd.co", "about.me")
    urls_to_fetch: list[str] = []
    seen: set[str] = set()

    def _queue_url(u: str) -> None:
        u_clean = (u or "").strip()
        if not u_clean or not u_clean.startswith(("http://", "https://")):
            return
        host = (urlparse(u_clean).netloc or "").lower()
        if any(b in host for b in BLOCKED_SCRAPE_DOMAINS):
            return
        if u_clean not in seen:
            seen.add(u_clean)
            urls_to_fetch.append(u_clean)

    for u in discovered_urls or []:
        _queue_url(u)
        parsed = urlparse(u)
        if parsed.scheme in ("http", "https") and parsed.netloc and not any(lb in parsed.netloc.lower() for lb in link_in_bio_hosts):
            base = f"{parsed.scheme}://{parsed.netloc}"
            _queue_url(f"{base}/contact")
            _queue_url(f"{base}/about")

    if uname:
        q_u = quote(uname, safe="")
        for lb in (
            f"https://linktr.ee/{q_u}",
            f"https://beacons.ai/{q_u}",
            f"https://about.me/{q_u}",
            f"https://{q_u}.carrd.co",
        ):
            _queue_url(lb)

    def _fetch_page(u: str) -> list[tuple[str, str, int]]:
        out: list[tuple[str, str, int]] = []
        resp, err, _ = safe_get(u, headers=_browser_headers())
        if err or resp is None or resp.status_code != 200:
            return out
        host = (urlparse(u).netloc or "").lower()
        is_lb = any(lb in host for lb in link_in_bio_hosts)
        label = f"Link-in-Bio ({host})" if is_lb else f"Linked Site ({host})"
        conf = 95 if is_lb else 70
        for em in extract_emails_from_text((resp.text or "")[:131072]):
            out.append((em, label, conf))
        return out

    if urls_to_fetch:
        with ThreadPoolExecutor(max_workers=6) as executor:
            for res_list in executor.map(_fetch_page, urls_to_fetch[:16]):
                hits.extend(res_list)

    if uname:
        # Keybase
        kb_resp, kb_err, _ = safe_get("https://keybase.io/_/api/1.0/user/lookup.json", params={"usernames": uname})
        if not kb_err and kb_resp is not None and kb_resp.status_code == 200:
            kb_json, j_err = safe_json(kb_resp)
            if not j_err and isinstance(kb_json, dict):
                for em in extract_emails_from_text(str(kb_json)):
                    hits.append((em, "Keybase Lookup", 95))

        # Ubuntu / OpenPGP keyserver index lookup
        pgp_resp, pgp_err, _ = safe_get(
            "https://keyserver.ubuntu.com/pks/lookup",
            params={"search": uname, "op": "index", "options": "mr"},
        )
        if not pgp_err and pgp_resp is not None and pgp_resp.status_code == 200:
            for em in extract_emails_from_text(pgp_resp.text or ""):
                hits.append((em, "PGP Keyserver UID", 95))

        # npm maintainer email lookup
        npm_resp, npm_err, _ = safe_get("https://registry.npmjs.org/-/v1/search", params={"text": f"maintainer:{uname}", "size": 10})
        if not npm_err and npm_resp is not None and npm_resp.status_code == 200:
            npm_json, j_err = safe_json(npm_resp)
            if not j_err and isinstance(npm_json, dict):
                for obj in npm_json.get("objects") or []:
                    pkg = (obj.get("package") or {}) if isinstance(obj, dict) else {}
                    for m in pkg.get("maintainers") or []:
                        if isinstance(m, dict) and m.get("username", "").lower() == uname.lower() and m.get("email"):
                            for em in extract_emails_from_text(str(m["email"])):
                                hits.append((em, "npm Maintainer Registry", 95))
                    pub = pkg.get("publisher") or {}
                    if isinstance(pub, dict) and pub.get("username", "").lower() == uname.lower() and pub.get("email"):
                        for em in extract_emails_from_text(str(pub["email"])):
                            hits.append((em, "npm Publisher Registry", 95))

        # PyPI maintainer email lookup
        pypi_resp, pypi_err, _ = safe_get(f"https://pypi.org/user/{quote(uname, safe='')}/", headers=_browser_headers())
        if not pypi_err and pypi_resp is not None and pypi_resp.status_code == 200:
            pkgs = list(dict.fromkeys(re.findall(r'href="/project/([^/"]+)/"', pypi_resp.text or "")))[:3]
            for pkg_name in pkgs:
                pj_resp, pj_err, _ = safe_get(f"https://pypi.org/pypi/{quote(pkg_name, safe='')}/json")
                if not pj_err and pj_resp is not None and pj_resp.status_code == 200:
                    pj_json, j_err = safe_json(pj_resp)
                    if not j_err and isinstance(pj_json, dict):
                        info = pj_json.get("info") or {}
                        for k in ("author_email", "maintainer_email"):
                            if info.get(k):
                                for em in extract_emails_from_text(str(info[k])):
                                    hits.append((em, f"PyPI Package ({pkg_name})", 95))

    return hits


def _verify_mx_and_pgp(email: str, mx_cache: dict[str, tuple[bool, list[str]]]) -> tuple[bool, list[str], bool]:
    domain = email.split("@", 1)[1].lower()
    if domain not in mx_cache:
        raw, err = resolve_dns_records(domain, "MX")
        mx_hosts = [str(r.exchange).rstrip(".") for r in raw]
        mx_valid = len(mx_hosts) > 0

        # If UDP/53 DNS is blocked or timed out, fallback to DNS-over-HTTPS (Google DoH)
        if not mx_valid and err:
            doh_resp, doh_err, _ = safe_get(
                "https://dns.google/resolve",
                params={"name": domain, "type": "MX"},
                timeout=5,
            )
            if not doh_err and doh_resp is not None and doh_resp.status_code == 200:
                doh_json, j_err = safe_json(doh_resp)
                if not j_err and isinstance(doh_json, dict):
                    status_code = doh_json.get("Status")
                    answers = doh_json.get("Answer") or []
                    mx_hosts = [
                        str(a.get("data", "")).split()[-1].rstrip(".")
                        for a in answers
                        if isinstance(a, dict) and a.get("type") == 15 and a.get("data")
                    ]
                    if mx_hosts:
                        mx_valid = True
                    elif status_code in (0, 3):
                        # Confirmed NXDOMAIN (3) or valid domain with 0 MX records (0)
                        mx_valid = False
                        err = None
            # Only discard if DNS/DoH positively confirmed dead/no-MX; if both timed out, don't drop valid hits
            if not mx_valid and err is not None:
                mx_valid = True
                mx_hosts = ["MX lookup timed out (unverified)"]

        mx_cache[domain] = (mx_valid, mx_hosts)
    mx_valid, mx_hosts = mx_cache[domain]

    pgp_found = False
    if mx_valid:
        pgp_resp, pgp_err, _ = safe_get(f"https://keys.openpgp.org/vks/v1/by-email/{quote(email, safe='')}", timeout=5)
        if not pgp_err and pgp_resp is not None and pgp_resp.status_code == 200 and (pgp_resp.text or "").strip():
            pgp_found = True

    return mx_valid, mx_hosts, pgp_found


def _recursive_pivot_email(email: str, priority_keywords: list[str] | None = None) -> dict[str, Any]:
    """Vector D: Automatically run Holehe + XposedOrNot + Hudson Rock + Gravatar + Deep Email OSINT for a discovered email."""
    xo_email = check_xposedornot_email(email)
    time.sleep(0.5)
    xo_analytics = check_xposedornot_analytics(email)
    hudson = check_hudsonrock_email(email)
    grav = check_gravatar(email)
    grav_hash = check_email_gravatar_avatar_hash(email)
    holehe_hits = _run_holehe_on_email(email)
    try:
        deep_email_hits = run_deep_email_osint(email, priority_keywords=priority_keywords)
    except Exception:
        deep_email_hits = []

    pivot_usernames: list[str] = []
    for d_item in deep_email_hits:
        if isinstance(d_item, dict):
            for uname in (d_item.get("data") or {}).get("pivot_usernames") or []:
                if uname and uname not in pivot_usernames:
                    pivot_usernames.append(str(uname))

    return {
        "holehe_accounts": holehe_hits,
        "xposedornot": xo_email,
        "xposedornot_analytics": xo_analytics,
        "hudsonrock": hudson,
        "gravatar": grav,
        "gravatar_avatar": grav_hash,
        "deep_email_osint": deep_email_hits,
        "pivot_usernames": pivot_usernames,
    }


def harvest_emails_everywhere(
    username: str,
    seed_emails: list[str],
    discovered_urls: list[str],
    discovered_bios: list[str],
    *,
    dark_mode: bool = False,
    run_pivots: bool = True,
    priority_selectors: dict[str, list[str]] | None = None,
    priority_keywords: list[str] | None = None,
) -> dict[str, Any]:
    """Hunt, de-obfuscate, MX-validate, and recursively pivot on emails, prioritizing pinned selectors first."""
    uname = (username or "").strip().lstrip("@")
    candidates: dict[str, dict[str, Any]] = {}
    p_sel = priority_selectors or {}
    p_emails = {str(e).strip().lower() for e in (p_sel.get("emails") or []) if str(e).strip()}
    p_usernames = [str(u).strip().lstrip("@") for u in (p_sel.get("usernames") or []) if str(u).strip()]
    p_domains = {str(d).strip().lower() for d in (p_sel.get("domains") or []) if str(d).strip()}
    p_kws = [str(k).strip() for k in (priority_keywords or []) if str(k).strip()]

    def _record(email: str, source: str, confidence: int) -> None:
        em = (email or "").strip().lower()
        if not _is_valid_candidate_email(em):
            return
        local, _, dom = em.partition("@")
        corroborates_pin = (
            em in p_emails
            or dom in p_domains
            or any(u.lower() in local for u in p_usernames if len(u) >= 3)
            or any(kw.lower() in local for kw in p_kws if len(kw) >= 4)
        )
        effective_conf = min(100, confidence + 15) if corroborates_pin else confidence
        entry = candidates.setdefault(em, {"confidence": effective_conf, "sources": []})
        if effective_conf > entry["confidence"]:
            entry["confidence"] = effective_conf
        if corroborates_pin and "Pinned Selector Corroboration (+15%)" not in entry["sources"]:
            entry["sources"].append("Pinned Selector Corroboration (+15%)")
        if source not in entry["sources"]:
            entry["sources"].append(source)

    for pem in p_emails:
        for em in extract_emails_from_text(pem):
            _record(em, "Pinned Evidence Card", 95)

    for s_em in seed_emails or []:
        for em in extract_emails_from_text(str(s_em)):
            _record(em, "Seed / Profile Metadata", 85)

    # Execute pinned priority handle dorks & GitHub forensics first if different from primary username
    for p_u in [u for u in p_usernames if u.lower() != uname.lower()][:2]:
        try:
            pu_hits, pu_urls, pu_bios = _vector_a_github_forensics(p_u)
            for em, src, conf in pu_hits:
                _record(em, f"Pinned Handle ({p_u}): {src}", conf)
            discovered_urls = list(dict.fromkeys([*pu_urls, *(discovered_urls or [])]))
            discovered_bios = list(dict.fromkeys([*pu_bios, *(discovered_bios or [])]))
            for em, src, conf in _vector_b_search_dorks(p_u, dark_mode, priority_keywords=p_kws):
                _record(em, f"Pinned Handle Dork ({p_u}): {src}", conf)
        except Exception:
            pass

    # Run Vectors A, B, and C concurrently
    gh_urls: list[str] = []
    gh_bios: list[str] = []
    with ThreadPoolExecutor(max_workers=3) as executor:
        fut_a = executor.submit(_vector_a_github_forensics, uname)
        fut_b = executor.submit(_vector_b_search_dorks, uname, dark_mode, p_kws)

        try:
            a_hits, gh_urls, gh_bios = fut_a.result()
            for em, src, conf in a_hits:
                _record(em, src, conf)
        except Exception:
            pass

        merged_urls = list(dict.fromkeys([*(p_sel.get("urls") or []), *(discovered_urls or []), *gh_urls]))
        merged_bios = list(dict.fromkeys([*(discovered_bios or []), *gh_bios]))
        fut_c = executor.submit(_vector_c_bio_links_registries, uname, merged_urls, merged_bios)

        for fut in (fut_b, fut_c):
            try:
                for em, src, conf in fut.result():
                    _record(em, src, conf)
            except Exception:
                pass

    # Vector D: MX Validation + Concurrent Recursive Pivot
    mx_cache: dict[str, tuple[bool, list[str]]] = {}
    verified_emails: list[dict[str, Any]] = []
    pivot_results: list[dict[str, Any]] = []
    holehe_matches: list[dict[str, Any]] = []
    all_pivot_usernames: list[str] = []

    sorted_candidates = sorted(
        candidates.items(),
        key=lambda kv: (1 if kv[0] in p_emails else 0, kv[1]["confidence"]),
        reverse=True,
    )
    mx_passed: list[tuple[str, dict[str, Any], list[str], bool]] = []
    for em, meta in sorted_candidates:
        mx_valid, mx_hosts, pgp_found = _verify_mx_and_pgp(em, mx_cache)
        if not mx_valid:
            continue
        if pgp_found and "OpenPGP VKS Key" not in meta["sources"]:
            meta["sources"].append("OpenPGP VKS Key")
            meta["confidence"] = min(100, max(meta["confidence"], 95))
        mx_passed.append((em, meta, mx_hosts, pgp_found))

    pivots_map: dict[str, dict[str, Any]] = {}
    if run_pivots:
        # Pinned emails first, then highest confidence candidates
        pinned_first = [em for em, _, _, _ in mx_passed if em in p_emails]
        other_targets = [em for em, meta, _, _ in mx_passed if em not in p_emails and meta["confidence"] >= 70]
        pivot_targets = (pinned_first + other_targets)[:6]
        if pivot_targets:
            with ThreadPoolExecutor(max_workers=3) as piv_exec:
                fut_map = {piv_exec.submit(_recursive_pivot_email, em, p_kws): em for em in pivot_targets}
                for fut in as_completed(fut_map):
                    em_key = fut_map[fut]
                    try:
                        pivots_map[em_key] = fut.result()
                    except Exception:
                        pivots_map[em_key] = {}

    for em, meta, mx_hosts, pgp_found in mx_passed:
        pivots_data = pivots_map.get(em, {})
        for k in ("xposedornot", "xposedornot_analytics", "hudsonrock", "gravatar", "gravatar_avatar"):
            res_obj = pivots_data.get(k)
            if isinstance(res_obj, dict) and res_obj.get("found"):
                pivot_results.append(res_obj)
        for deep_obj in pivots_data.get("deep_email_osint") or []:
            if isinstance(deep_obj, dict) and deep_obj.get("found"):
                pivot_results.append(deep_obj)
        for uname in pivots_data.get("pivot_usernames") or []:
            if uname and uname not in all_pivot_usernames:
                all_pivot_usernames.append(uname)
        for h_item in pivots_data.get("holehe_accounts") or []:
            holehe_matches.append({"email": em, **h_item})

        verified_emails.append({
            "email": em,
            "confidence": meta["confidence"],
            "source": meta["sources"][0],
            "sources": meta["sources"],
            "mx_valid": True,
            "mx_records": mx_hosts,
            "pgp_key_found": pgp_found,
            "pivot_usernames": list(pivots_data.get("pivot_usernames") or []),
            "pivots": pivots_data,
        })

    return {
        "username": uname,
        "emails": verified_emails,
        "email_list": [e["email"] for e in verified_emails],
        "pivot_results": pivot_results,
        "pivot_usernames": all_pivot_usernames,
        "holehe_matches": holehe_matches,
        "stats": {
            "total_candidates": len(candidates),
            "verified_mx_emails": len(verified_emails),
            "recursive_pivots_found": len(pivot_results) + len(holehe_matches),
        },
    }
