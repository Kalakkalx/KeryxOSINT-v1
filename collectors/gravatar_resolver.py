"""Collector #3: Gravatar & Libravatar Hash Resolver.

Hashes discovered emails (MD5 and SHA256) to fetch hidden Gravatar/Libravatar
JSON profiles, linked accounts, bios, and avatars for dHash matching.
"""

import hashlib
import logging
import httpx

try:
    from modules.images.dhash import compute_dhash_from_bytes
except ImportError:
    try:
        from image_hasher import compute_dhash_from_bytes
    except ImportError:
        def compute_dhash_from_bytes(b):
            return None

logger = logging.getLogger("KeryxOSINT_gravatar_resolver")


async def run(email: str, timeout: float = 6.0) -> dict:
    clean_email = email.strip().lower()
    if not clean_email or "@" not in clean_email:
        return {"status": "skipped", "findings": {}}

    md5_hash = hashlib.md5(clean_email.encode("utf-8")).hexdigest()
    sha256_hash = hashlib.sha256(clean_email.encode("utf-8")).hexdigest()

    findings = {
        "email": clean_email,
        "md5": md5_hash,
        "sha256": sha256_hash,
        "profile_found": False,
        "display_name": "",
        "username": "",
        "about_me": "",
        "location": "",
        "avatar_url": "",
        "avatar_dhash": "",
        "verified_accounts": [],
        "urls": []
    }

    headers = {"User-Agent": "KeryxOSINT/2.0"}

    async with httpx.AsyncClient(headers=headers, timeout=timeout, follow_redirects=True) as client:
        # 1. Query Gravatar JSON profile
        try:
            grav_url = f"https://en.gravatar.com/{md5_hash}.json"
            resp = await client.get(grav_url)
            if resp.status_code == 200:
                data = resp.json()
                entry = (data.get("entry") or [{}])[0]
                findings["profile_found"] = True
                findings["display_name"] = entry.get("displayName") or entry.get("name", {}).get("formatted", "")
                findings["username"] = entry.get("preferredUsername", "")
                findings["about_me"] = entry.get("aboutMe", "")
                findings["location"] = entry.get("currentLocation", "")
                findings["avatar_url"] = entry.get("thumbnailUrl", f"https://www.gravatar.com/avatar/{md5_hash}?s=400")

                for acc in entry.get("accounts", []):
                    findings["verified_accounts"].append({
                        "domain": acc.get("domain", ""),
                        "username": acc.get("username", ""),
                        "url": acc.get("url", "")
                    })

                for u in entry.get("urls", []):
                    findings["urls"].append({"title": u.get("title", ""), "value": u.get("value", "")})
            elif resp.status_code == 404:
                # Check if avatar image exists even without full JSON profile
                img_url = f"https://www.gravatar.com/avatar/{md5_hash}?d=404&s=400"
                img_resp = await client.get(img_url)
                if img_resp.status_code == 200 and len(img_resp.content) > 100:
                    findings["profile_found"] = True
                    findings["avatar_url"] = img_url
                    findings["avatar_dhash"] = str(compute_dhash_from_bytes(img_resp.content) or "")
        except Exception as e:
            logger.debug(f"Gravatar lookup error for {clean_email}: {e}")

        # Compute dHash if avatar found and not yet hashed
        if findings["avatar_url"] and not findings["avatar_dhash"]:
            try:
                av_resp = await client.get(findings["avatar_url"], timeout=4.0)
                if av_resp.status_code == 200 and len(av_resp.content) > 100:
                    findings["avatar_dhash"] = str(compute_dhash_from_bytes(av_resp.content) or "")
            except Exception:
                pass

    return {
        "status": "success" if findings["profile_found"] else "no_hits",
        "findings": findings
    }
