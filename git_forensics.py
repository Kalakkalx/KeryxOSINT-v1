import logging
import httpx
from datetime import datetime

logger = logging.getLogger("KeryxOSINT_git_forensics")


async def analyze_github_commit_forensics(username: str) -> dict:
    """Extracts hidden author emails, real names, and active commit hours from

    public GitHub event logs and commit author headers. 100% free, no API key required.
    """
    clean_user = username.strip().lstrip("@")
    if not clean_user or "@" in clean_user:
        return {"has_data": False}

    url = f"https://api.github.com/users/{clean_user}/events/public?per_page=100"
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Accept": "application/vnd.github.v3+json"
    }

    discovered_authors = {}
    discovered_repos = set()
    commit_timestamps = []

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            res = await client.get(url, headers=headers)
            if res.status_code == 200:
                events = res.json()
                if not isinstance(events, list):
                    return {"has_data": False}

                for ev in events:
                    ev_type = ev.get("type")
                    created_at = ev.get("created_at")
                    if created_at:
                        commit_timestamps.append(created_at)

                    repo_name = ev.get("repo", {}).get("name")
                    if repo_name:
                        discovered_repos.add(repo_name)

                    if ev_type == "PushEvent":
                        payload = ev.get("payload", {})
                        commits = payload.get("commits", [])
                        for c in commits:
                            author = c.get("author", {})
                            name = author.get("name", "").strip()
                            email = author.get("email", "").strip().lower()

                            # Exclude noreply privacy emails from being primary, but still track them
                            if email:
                                if email not in discovered_authors:
                                    discovered_authors[email] = {
                                        "email": email,
                                        "names": set(),
                                        "is_noreply": "noreply.github.com" in email,
                                        "commit_count": 0
                                    }
                                discovered_authors[email]["commit_count"] += 1
                                if name:
                                    discovered_authors[email]["names"].add(name)

                # Format results
                author_list = []
                hidden_emails = []
                real_names = set()

                for email, info in discovered_authors.items():
                    names_str = ", ".join(info["names"]) if info["names"] else "Unknown"
                    author_list.append({
                        "email": email,
                        "associated_names": list(info["names"]),
                        "is_noreply": info["is_noreply"],
                        "commits_sampled": info["commit_count"]
                    })
                    if not info["is_noreply"]:
                        hidden_emails.append(email)
                    for n in info["names"]:
                        if len(n) > 2 and "bot" not in n.lower():
                            real_names.add(n)

                return {
                    "has_data": len(author_list) > 0 or len(commit_timestamps) > 0,
                    "target_user": clean_user,
                    "hidden_personal_emails": hidden_emails,
                    "extracted_real_names": list(real_names),
                    "commit_authors": author_list,
                    "active_public_repos": sorted(list(discovered_repos)),
                    "activity_timestamps": commit_timestamps
                }
    except Exception as e:
        logger.debug(f"GitHub git forensics lookup error: {e}")

    return {"has_data": False}
