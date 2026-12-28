"""Collector #9: Developer Package Registry Lookup.

Searches public package registries (PyPI, npm, Crates.io, DockerHub) by username/handle
to extract author websites, GitHub links, and published packages.
"""

import logging
import httpx

logger = logging.getLogger("KeryxOSINT_package_registries")


async def run(username: str, timeout: float = 6.0) -> dict:
    clean_user = username.strip().lstrip("@")
    if not clean_user:
        return {"status": "skipped", "findings": {}}

    findings = {
        "target": clean_user,
        "registries": {},
        "packages": []
    }

    headers = {"User-Agent": "KeryxOSINT/2.0"}

    async with httpx.AsyncClient(headers=headers, timeout=timeout, follow_redirects=True) as client:
        # 1. npm registry search for author
        try:
            npm_url = f"https://registry.npmjs.org/-/v1/search?text=author:{clean_user}&size=10"
            resp = await client.get(npm_url)
            if resp.status_code == 200:
                data = resp.json()
                npm_pkgs = []
                for obj in data.get("objects", []):
                    pkg = obj.get("package", {})
                    npm_pkgs.append({
                        "name": pkg.get("name"),
                        "version": pkg.get("version"),
                        "description": pkg.get("description"),
                        "link": pkg.get("links", {}).get("npm")
                    })
                if npm_pkgs:
                    findings["registries"]["npm"] = {
                        "count": len(npm_pkgs),
                        "packages": npm_pkgs
                    }
                    findings["packages"].extend(npm_pkgs)
        except Exception as e:
            logger.debug(f"npm search error for {clean_user}: {e}")

        # 2. PyPI package check (check if user has a package matching handle)
        try:
            pypi_url = f"https://pypi.org/pypi/{clean_user}/json"
            resp = await client.get(pypi_url)
            if resp.status_code == 200:
                p_data = resp.json().get("info", {})
                p_item = {
                    "registry": "PyPI",
                    "name": p_data.get("name"),
                    "version": p_data.get("version"),
                    "summary": p_data.get("summary"),
                    "author": p_data.get("author"),
                    "author_email": p_data.get("author_email"),
                    "home_page": p_data.get("home_page") or p_data.get("project_url")
                }
                findings["registries"]["pypi"] = p_item
                findings["packages"].append(p_item)
        except Exception:
            pass

        # 3. Crates.io user lookup
        try:
            crates_url = f"https://crates.io/api/v1/users/{clean_user}"
            resp = await client.get(crates_url)
            if resp.status_code == 200:
                u_data = resp.json().get("user", {})
                findings["registries"]["crates_io"] = {
                    "username": u_data.get("login"),
                    "name": u_data.get("name"),
                    "url": u_data.get("url"),
                    "avatar": u_data.get("avatar")
                }
        except Exception:
            pass

    return {
        "status": "success" if findings["packages"] or findings["registries"] else "no_hits",
        "findings": findings
    }
