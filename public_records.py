import logging
import datetime
import httpx

logger = logging.getLogger("KeryxOSINT_public_records")


def flatten_dict(d: dict, parent_key: str = "", sep: str = ".") -> dict:
    """Recursively flattens nested dictionaries into dot-separated keys."""
    items = []
    for k, v in d.items():
        new_key = f"{parent_key}{sep}{k}" if parent_key else k
        if isinstance(v, dict):
            items.extend(flatten_dict(v, new_key, sep=sep).items())
        elif isinstance(v, list):
            items.append((new_key, ", ".join(map(str, v)) if v else "[]"))
        else:
            items.append((new_key, v))
    return dict(items)


async def search_keybase_identity(username: str) -> dict | None:
    """Queries Keybase public cryptographic identity directory.

    Extracts verified proofs (PGP keys, Twitter, GitHub, Reddit, HackerNews, personal domains).
    """
    clean_user = username.strip().lstrip("@")
    if not clean_user:
        return None

    url = f"https://keybase.io/_/api/1.0/user/lookup.json?usernames={clean_user}"
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            res = await client.get(url)
            if res.status_code == 200:
                data = res.json()
                them = data.get("them", [])
                if them and isinstance(them, list) and them[0]:
                    user_data = them[0]
                    profile = user_data.get("profile", {}) or {}
                    proofs = []
                    proofs_summary = user_data.get("proofs_summary", {}) or {}
                    for proof in proofs_summary.get("all", []):
                        proofs.append({
                            "type": proof.get("proof_type"),
                            "handle": proof.get("nametag"),
                            "service": proof.get("service_url") or proof.get("human_url")
                        })
                    fingerprint = None
                    pub_keys = user_data.get("public_keys", {}) or {}
                    pgp_keys = pub_keys.get("pgp_public_keys", []) or []
                    if pgp_keys:
                        fingerprint = pgp_keys[0].get("key_fingerprint")

                    return {
                        "platform": "Keybase Identity & Cryptographic Registry",
                        "full_name": profile.get("full_name"),
                        "bio": profile.get("bio"),
                        "location": profile.get("location"),
                        "pgp_fingerprint": fingerprint,
                        "verified_proofs": proofs,
                        "keybase_url": f"https://keybase.io/{clean_user}"
                    }
    except Exception as e:
        logger.debug(f"Keybase check error: {e}")
    return None


async def search_opensanctions_pep(query: str) -> list[dict]:
    """Queries OpenSanctions public search API.

    Searches for Politically Exposed Persons (PEP), international sanctions, and regulatory actions.
    """
    clean_q = query.strip()
    if len(clean_q) < 3:
        return []

    url = f"https://api.opensanctions.org/search/default?q={clean_q}&limit=5"
    results = []
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            res = await client.get(url)
            if res.status_code == 200:
                data = res.json()
                for item in data.get("results", []):
                    schema = item.get("schema", "Entity")
                    caption = item.get("caption", "Unknown")
                    properties = item.get("properties", {})
                    datasets = item.get("datasets", [])
                    topics = properties.get("topics", [])
                    birth_dates = properties.get("birthDate", [])
                    countries = properties.get("country", [])

                    results.append({
                        "id": item.get("id"),
                        "caption": caption,
                        "schema": schema,
                        "topics": topics,
                        "datasets": datasets,
                        "countries": countries,
                        "birth_date": birth_dates[0] if birth_dates else None,
                        "source_url": f"https://www.opensanctions.org/entities/{item.get('id')}/"
                    })
    except Exception as e:
        logger.debug(f"OpenSanctions search error: {e}")
    return results


async def search_wikidata_entities(query: str) -> list[dict]:
    """Queries Wikidata Public Knowledge Graph for public records, notable figures, and entity links."""
    clean_q = query.strip()
    if len(clean_q) < 3:
        return []

    url = "https://www.wikidata.org/w/api.php"
    params = {
        "action": "wbsearchentities",
        "search": clean_q,
        "language": "en",
        "format": "json",
        "limit": 3
    }
    entities = []
    try:
        async with httpx.AsyncClient(timeout=8.0, headers={"User-Agent": "KeryxOSINT/2.0"}) as client:
            res = await client.get(url, params=params)
            if res.status_code == 200:
                data = res.json()
                for item in data.get("search", []):
                    entities.append({
                        "id": item.get("id"),
                        "label": item.get("label"),
                        "description": item.get("description"),
                        "url": f"https://www.wikidata.org/wiki/{item.get('id')}"
                    })
    except Exception as e:
        logger.debug(f"Wikidata query error: {e}")
    return entities


async def search_github_developer_profile(username: str) -> dict | None:
    """Queries GitHub public API for real name, company, email, blog, and public GPG keys."""
    clean_user = username.strip().lstrip("@")
    if not clean_user or "@" in clean_user:
        return None

    url = f"https://api.github.com/users/{clean_user}"
    try:
        async with httpx.AsyncClient(timeout=8.0, headers={"User-Agent": "KeryxOSINT/2.0"}) as client:
            res = await client.get(url)
            if res.status_code == 200:
                data = res.json()
                if data.get("id"):
                    return {
                        "name": data.get("name"),
                        "company": data.get("company"),
                        "blog": data.get("blog"),
                        "location": data.get("location"),
                        "email": data.get("email"),
                        "bio": data.get("bio"),
                        "public_repos": data.get("public_repos"),
                        "created_at": data.get("created_at"),
                        "avatar_url": data.get("avatar_url"),
                        "profile_url": data.get("html_url")
                    }
    except Exception as e:
        logger.debug(f"GitHub public check error: {e}")
    return None


async def search_freelancer_profile(username: str) -> dict | None:
    """Queries Freelancer.com public API for verified profile, location, timezone, currency, and role."""
    clean_user = username.strip().lstrip("@")
    if not clean_user or "@" in clean_user:
        return None

    url = f"https://www.freelancer.com/api/users/0.1/users?usernames[]={clean_user}&compact=false&avatar=true&country_details=true&display_info=true"
    try:
        async with httpx.AsyncClient(timeout=10.0, headers={"User-Agent": "KeryxOSINT/2.0"}) as client:
            res = await client.get(url)
            if res.status_code == 200:
                data = res.json()
                users = data.get("result", {}).get("users", {})
                for uid, u in users.items():
                    u_name = str(u.get("username", "")).lower()
                    if u_name == clean_user.lower() or str(u.get("id")) == clean_user:
                        flat = flatten_dict(u)
                        ids_data = dict(flat)

                        # Extract location
                        loc = u.get("location") or {}
                        city = loc.get("city")
                        country_obj = loc.get("country") or {}
                        c_name = country_obj.get("name") if isinstance(country_obj, dict) else str(country_obj)
                        if city and c_name:
                            loc_str = f"{city}, {c_name}"
                        else:
                            loc_str = city or c_name or ""
                        if loc_str:
                            ids_data["location"] = loc_str

                        # Extract timezone
                        tz = u.get("timezone") or {}
                        tz_name = tz.get("timezone")
                        offset = tz.get("offset")
                        if tz_name and offset is not None:
                            ids_data["timezone"] = f"{tz_name} (UTC {offset:+g})"
                        elif tz_name:
                            ids_data["timezone"] = str(tz_name)

                        # Extract currency
                        curr = u.get("primary_currency") or {}
                        c_code = curr.get("code")
                        c_sign = curr.get("sign")
                        if c_code and c_sign:
                            ids_data["currency"] = f"{c_code} ({c_sign})"
                        elif c_code:
                            ids_data["currency"] = str(c_code)

                        # Extract registration date
                        reg_ts = u.get("registration_date")
                        if reg_ts and isinstance(reg_ts, (int, float)):
                            ids_data["joined"] = datetime.datetime.fromtimestamp(
                                reg_ts, tz=datetime.timezone.utc
                            ).strftime("%b %d, %Y")

                        # Email verification status
                        if u.get("status", {}).get("email_verified") is True:
                            ids_data["verification"] = "Email Verified"

                        # Display name & Role
                        disp = u.get("display_name") or u.get("public_name") or clean_user
                        ids_data["display_name"] = disp
                        ids_data["role"] = u.get("role") or u.get("chosen_role") or "Freelancer"

                        # Avatar (only if real custom image, ignore unknown.png default)
                        cdn_avatar = u.get("avatar_large_cdn") or u.get("avatar_cdn") or ""
                        if cdn_avatar.startswith("//"):
                            cdn_avatar = "https:" + cdn_avatar
                        is_placeholder = any(p in cdn_avatar for p in ("unknown.png", "default", "placeholder"))
                        real_avatar = cdn_avatar if (cdn_avatar and not is_placeholder) else None

                        return {
                            "platform": "Freelancer",
                            "category": "Freelance & Professional",
                            "url": f"https://www.freelancer.com/u/{u.get('username', clean_user)}",
                            "http_status": 200,
                            "avatar": real_avatar,
                            "avatars": [real_avatar] if real_avatar else [],
                            "banner": None,
                            "banners": [],
                            "ids_data": ids_data,
                            "pivots": [{"label": f"Freelancer User ID: {uid}", "value": str(uid), "type": "username"}]
                        }
    except Exception as e:
        logger.debug(f"Freelancer check error: {e}")
    return None
