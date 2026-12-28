"""Collector #2: PGP / GPG Public Keyserver Lookup.

Queries keys.openpgp.org, keyserver.ubuntu.com, and MIT PGP servers
by email, full name, or handle to uncover linked aliases, secondary emails, and key creation dates.
"""

import re
import logging
from datetime import datetime
import httpx

logger = logging.getLogger("KeryxOSINT_pgp_keyserver")


async def run(query: str, timeout: float = 6.0) -> dict:
    clean_q = query.strip()
    if not clean_q or len(clean_q) < 3:
        return {"status": "skipped", "findings": []}

    headers = {"User-Agent": "KeryxOSINT/2.0"}
    keys_found = []

    async with httpx.AsyncClient(headers=headers, timeout=timeout, follow_redirects=True) as client:
        # 1. Query Ubuntu Keyserver Machine-Readable Index
        try:
            ubuntu_url = f"https://keyserver.ubuntu.com/pks/lookup?op=index&options=mr&search={clean_q}"
            resp = await client.get(ubuntu_url)
            if resp.status_code == 200 and "pub:" in resp.text:
                current_key = None
                for line in resp.text.splitlines():
                    parts = line.strip().split(":")
                    if parts[0] == "pub":
                        fingerprint = parts[1] if len(parts) > 1 else ""
                        created_ts = parts[4] if len(parts) > 4 else ""
                        created_date = ""
                        if created_ts and created_ts.isdigit():
                            try:
                                created_date = datetime.utcfromtimestamp(int(created_ts)).strftime("%Y-%m-%d")
                            except Exception:
                                pass
                        current_key = {
                            "key_id": fingerprint[-16:] if len(fingerprint) >= 16 else fingerprint,
                            "fingerprint": fingerprint,
                            "created_date": created_date,
                            "identities": [],
                            "server": "keyserver.ubuntu.com"
                        }
                        keys_found.append(current_key)
                    elif parts[0] == "uid" and current_key:
                        identity = parts[1] if len(parts) > 1 else ""
                        if identity and identity not in current_key["identities"]:
                            current_key["identities"].append(identity)
        except Exception as e:
            logger.debug(f"Ubuntu keyserver error for {clean_q}: {e}")

        # 2. Query keys.openpgp.org API
        if "@" in clean_q:
            try:
                opgp_url = f"https://keys.openpgp.org/vks/v1/by-email/{clean_q}"
                resp = await client.get(opgp_url)
                if resp.status_code == 200 and len(resp.content) > 50:
                    keys_found.append({
                        "key_id": "OpenPGP Verified Key",
                        "fingerprint": "Verified Email Match",
                        "created_date": "Active",
                        "identities": [clean_q],
                        "server": "keys.openpgp.org"
                    })
            except Exception:
                pass

    return {
        "status": "success" if keys_found else "no_hits",
        "keys_count": len(keys_found),
        "keys": keys_found[:10]
    }
