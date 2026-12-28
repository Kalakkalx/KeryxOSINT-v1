"""Collector #14: Username Permutation & Typo-Squat Generator.

Automatically generates smart handle variations (target, target_, target.dev, thetarget, target1)
and tests high-priority platforms to catch alt accounts and brand impersonators.
"""

import logging
import asyncio
import httpx

logger = logging.getLogger("KeryxOSINT_username_permutator")


def generate_permutations(base_handle: str) -> list[str]:
    h = base_handle.strip().lower().lstrip("@")
    if not h:
        return []

    variations = [
        h,
        f"{h}_",
        f"_{h}",
        f"{h}dev",
        f"{h}official",
        f"the{h}",
        f"real{h}",
        f"{h}1",
        f"{h}x",
        f"{h}app"
    ]
    # Remove dots or add dot variant
    if "." not in h and len(h) > 5:
        variations.append(f"{h[:len(h)//2]}.{h[len(h)//2:]}")

    seen = set()
    return [v for v in variations if not (v in seen or seen.add(v))]


async def check_github_availability(handle: str, client: httpx.AsyncClient) -> dict:
    url = f"https://github.com/{handle}"
    try:
        resp = await client.get(url, timeout=3.0)
        return {
            "handle": handle,
            "platform": "GitHub",
            "url": url,
            "exists": resp.status_code == 200
        }
    except Exception:
        return {"handle": handle, "platform": "GitHub", "url": url, "exists": False}


async def run(username: str, timeout: float = 6.0) -> dict:
    clean_user = username.strip().lstrip("@")
    if not clean_user or len(clean_user) < 3:
        return {"status": "skipped", "permutations": []}

    permutations = generate_permutations(clean_user)
    active_matches = []

    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
    }

    async with httpx.AsyncClient(headers=headers, timeout=timeout, follow_redirects=True) as client:
        tasks = [check_github_availability(p, client) for p in permutations[:8]]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for r in results:
            if isinstance(r, dict) and r.get("exists"):
                active_matches.append(r)

    return {
        "status": "success",
        "target": clean_user,
        "total_permutations_generated": len(permutations),
        "permutations": permutations,
        "active_discoveries": active_matches
    }
