"""50 zero-API-key OSINT modules (271-320): Social, Web3, Gaming, PGP Keyservers, Geo & Forensics."""

from __future__ import annotations

import hashlib
import html
import io
import json
import re
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import quote, unquote, urlparse

from modules.email_harvester import extract_emails_from_text
from modules.free_batch_01 import (
    DEFAULT_TIMEOUT,
    make_result,
    resolve_dns_records,
    safe_get,
    safe_json,
    safe_post,
    safe_xml,
)
from modules.free_batch_61_90 import _check_rss_feed, _extract_meta_tags, _extract_outbound_links
from modules.free_batch_151_185 import _check_html_profile

try:
    import dns.query
    import dns.zone
    HAS_DNS_ZONE = True
except ImportError:
    HAS_DNS_ZONE = False

try:
    from PIL import Image, ImageChops, ImageStat
    HAS_PILLOW = True
except ImportError:
    HAS_PILLOW = False


def _clean_user(username: str) -> str:
    return (username or "").strip().lstrip("@")


def _clean_domain(domain: str) -> str:
    raw = (domain or "").strip().lower()
    if not raw:
        return ""
    if "://" in raw:
        parsed = urlparse(raw)
        raw = parsed.netloc or parsed.path
    else:
        raw = raw.split("/", 1)[0]
    return raw.split(":", 1)[0].strip(".")


def _clean_asn_num(asn: str) -> str:
    raw = (asn or "").strip().upper()
    if raw.startswith("AS"):
        raw = raw[2:].strip()
    return raw if raw.isdigit() else ""


def _parse_lat_lon_date(raw: str) -> tuple[float, float, str] | None:
    parts = [p.strip() for p in (raw or "").split(",")]
    if len(parts) < 2:
        return None
    try:
        lat = float(parts[0])
        lon = float(parts[1])
    except ValueError:
        return None
    if not (-90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0):
        return None
    date_str = parts[2] if len(parts) >= 3 and re.fullmatch(r"\d{4}-\d{2}-\d{2}", parts[2]) else datetime.now(timezone.utc).strftime("%Y-%m-%d")
    return lat, lon, date_str


# =============================================================================
# [Modules 271-320]
# =============================================================================

def check_bluesky_follows_graph(handle: str) -> dict[str, Any]:
    """271. Fetch Bluesky follows graph for a handle."""
    module, category = "bluesky_follows_graph", "Social"
    clean_handle = _clean_user(handle)
    if not clean_handle:
        return make_result(module, category, clean_handle, error="Empty handle")
    actor = clean_handle if "." in clean_handle else f"{clean_handle}.bsky.social"

    resp, err, meta = safe_get("https://public.api.bsky.app/xrpc/app.bsky.graph.getFollows", params={"actor": actor, "limit": 20})
    if err or resp is None:
        return make_result(module, category, actor, data=meta, error=err)
    if resp.status_code in (400, 404):
        return make_result(module, category, actor, found=False)
    if resp.status_code != 200:
        return make_result(module, category, actor, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, actor, error=j_err or "Unexpected response")

    follows = [
        {"handle": f.get("handle"), "displayName": f.get("displayName"), "did": f.get("did")}
        for f in (payload.get("follows") or [])[:20] if isinstance(f, dict) and f.get("handle")
    ]
    return make_result(
        module,
        category,
        actor,
        found=bool(follows),
        url=f"https://bsky.app/profile/{actor}/follows" if follows else None,
        data={"follow_count": len(follows), "follows": follows},
    )


def check_mastodon_statuses_rss(username: str) -> dict[str, Any]:
    """272. Fetch Mastodon user's public RSS status feed."""
    user_clean = _clean_user(username).split("@")[0]
    return _check_rss_feed(
        "mastodon_statuses_rss",
        "Social",
        user_clean,
        f"https://mastodon.social/@{quote(user_clean, safe='')}.rss",
        f"https://mastodon.social/@{quote(user_clean, safe='')}",
    )


def check_lemmy_user(username: str) -> dict[str, Any]:
    """273. Look up Lemmy.world user profile via Lemmy v3 API."""
    module, category = "lemmy_user", "Social"
    uname = _clean_user(username)
    if not uname:
        return make_result(module, category, uname, error="Empty username")

    resp, err, meta = safe_get("https://lemmy.world/api/v3/user", params={"username": uname})
    if err or resp is None:
        return make_result(module, category, uname, data=meta, error=err)
    if resp.status_code in (400, 404):
        return make_result(module, category, uname, found=False)
    if resp.status_code != 200:
        return make_result(module, category, uname, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, uname, error=j_err or "Unexpected response")

    pv = payload.get("person_view") or {}
    person = pv.get("person") or {}
    counts = pv.get("counts") or {}
    if not person.get("name"):
        return make_result(module, category, uname, found=False)

    return make_result(
        module,
        category,
        uname,
        found=True,
        url=person.get("actor_id") or f"https://lemmy.world/u/{quote(person['name'], safe='')}",
        data={
            "name": person.get("name"),
            "display_name": person.get("display_name"),
            "bio": person.get("bio"),
            "avatar_url": person.get("avatar"),
            "post_count": counts.get("post_count"),
            "comment_count": counts.get("comment_count"),
        },
    )


def check_lobsters_user(username: str) -> dict[str, Any]:
    """274. Look up Lobste.rs developer user JSON."""
    module, category = "lobsters_user", "Dev"
    uname = _clean_user(username)
    if not uname:
        return make_result(module, category, uname, error="Empty username")

    endpoint = f"https://lobste.rs/u/{quote(uname, safe='')}.json"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, uname, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, uname, found=False)
    if resp.status_code != 200:
        return make_result(module, category, uname, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not payload.get("username"):
        return make_result(module, category, uname, found=False)

    return make_result(
        module,
        category,
        uname,
        found=True,
        url=f"https://lobste.rs/u/{quote(payload['username'], safe='')}",
        data={
            "username": payload.get("username"),
            "karma": payload.get("karma"),
            "created_at": payload.get("created_at"),
            "about": payload.get("about"),
            "github_username": payload.get("github_username"),
            "twitter_username": payload.get("twitter_username"),
            "avatar_url": f"https://lobste.rs{payload['avatar_url']}" if str(payload.get("avatar_url") or "").startswith("/") else payload.get("avatar_url"),
        },
    )


def check_gitea_codeberg_user(username: str) -> dict[str, Any]:
    """275. Look up Codeberg (Gitea) user profile."""
    module, category = "gitea_codeberg_user", "Dev"
    uname = _clean_user(username)
    if not uname:
        return make_result(module, category, uname, error="Empty username")

    endpoint = f"https://codeberg.org/api/v1/users/{quote(uname, safe='')}"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, uname, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, uname, found=False)
    if resp.status_code != 200:
        return make_result(module, category, uname, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not payload.get("username"):
        return make_result(module, category, uname, found=False)

    return make_result(
        module,
        category,
        uname,
        found=True,
        url=payload.get("html_url") or f"https://codeberg.org/{quote(payload['username'], safe='')}",
        data={
            "id": payload.get("id"),
            "username": payload.get("username"),
            "full_name": payload.get("full_name"),
            "email": payload.get("email"),
            "location": payload.get("location"),
            "website": payload.get("website"),
            "description": payload.get("description"),
            "avatar_url": payload.get("avatar_url"),
            "created": payload.get("created"),
        },
    )


def check_srht_sourcehut_user(username: str) -> dict[str, Any]:
    """276. Check SourceHut public user profile page."""
    uname = _clean_user(username)
    return _check_html_profile(
        "srht_sourcehut_user",
        "Dev",
        uname,
        f"https://meta.sr.ht/~{quote(uname, safe='')}",
        ("sr.ht",),
        generic_titles=("sourcehut", "meta.sr.ht"),
    )


def check_gumroad_creator(username: str) -> dict[str, Any]:
    """277. Scrape Gumroad creator storefront."""
    uname = _clean_user(username)
    return _check_html_profile(
        "gumroad_creator",
        "Creator",
        uname,
        f"https://{quote(uname, safe='')}.gumroad.com",
        ("gumroad.com",),
        generic_titles=("gumroad",),
    )


def check_buymeacoffee_creator(username: str) -> dict[str, Any]:
    """278. Scrape Buy Me a Coffee creator page."""
    uname = _clean_user(username)
    return _check_html_profile(
        "buymeacoffee_creator",
        "Creator",
        uname,
        f"https://www.buymeacoffee.com/{quote(uname, safe='')}",
        ("buymeacoffee.com",),
        generic_titles=("buy me a coffee",),
    )


def check_kofi_creator(username: str) -> dict[str, Any]:
    """279. Scrape Ko-fi creator page."""
    uname = _clean_user(username)
    return _check_html_profile(
        "kofi_creator",
        "Creator",
        uname,
        f"https://ko-fi.com/{quote(uname, safe='')}",
        ("ko-fi.com",),
        generic_titles=("ko-fi", "buy a coffee on ko-fi"),
    )


def check_opensea_profile_meta(username_or_eth: str) -> dict[str, Any]:
    """280. Scrape OpenSea NFT profile metadata."""
    ident = _clean_user(username_or_eth)
    return _check_html_profile(
        "opensea_profile_meta",
        "Crypto & Web3",
        ident,
        f"https://opensea.io/{quote(ident, safe='')}",
        ("opensea.io",),
        generic_titles=("opensea", "opensea, the largest nft marketplace"),
    )


def check_rarible_user(eth_address: str) -> dict[str, Any]:
    """281. Query Rarible API for Ethereum NFT items owned by address."""
    module, category = "rarible_user", "Crypto & Web3"
    addr = (eth_address or "").strip()
    if not re.fullmatch(r"0x[a-fA-F0-9]{40}", addr):
        return make_result(module, category, addr, found=False)

    endpoint = "https://api.rarible.org/v0.1/items/byOwner"
    resp, err, meta = safe_get(endpoint, params={"owner": f"ETHEREUM:{addr}", "size": 5})
    if err or resp is None:
        return make_result(module, category, addr, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, addr, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, addr, error=j_err or "Unexpected response")

    items = [
        {"id": it.get("id"), "name": (it.get("meta") or {}).get("name"), "blockchain": it.get("blockchain")}
        for it in (payload.get("items") or [])[:5] if isinstance(it, dict)
    ]
    return make_result(
        module,
        category,
        addr,
        found=bool(items),
        url=f"https://rarible.com/user/{addr}" if items else None,
        data={"item_count": len(items), "items": items},
    )


def check_farcaster_warpcast_user(username: str) -> dict[str, Any]:
    """282. Look up Farcaster/Warpcast user profile via Warpcast v2 API."""
    module, category = "farcaster_warpcast_user", "Crypto & Web3"
    uname = _clean_user(username)
    if not uname:
        return make_result(module, category, uname, error="Empty username")

    resp, err, meta = safe_get("https://api.warpcast.com/v2/user-by-username", params={"username": uname})
    if err or resp is None:
        return make_result(module, category, uname, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, uname, found=False)
    if resp.status_code != 200:
        return make_result(module, category, uname, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, uname, error=j_err or "Unexpected response")

    user = ((payload.get("result") or {}).get("user")) or {}
    if not isinstance(user, dict) or not user.get("fid"):
        return make_result(module, category, uname, found=False)

    bio = ((user.get("profile") or {}).get("bio") or {}).get("text")
    return make_result(
        module,
        category,
        uname,
        found=True,
        url=f"https://warpcast.com/{quote(user.get('username', uname), safe='')}",
        data={
            "fid": user.get("fid"),
            "username": user.get("username"),
            "displayName": user.get("displayName"),
            "bio": bio,
            "followerCount": user.get("followerCount"),
            "followingCount": user.get("followingCount"),
            "avatar_url": (user.get("pfp") or {}).get("url"),
        },
    )


def check_lens_protocol_profile(handle: str) -> dict[str, Any]:
    """283. Look up Lens Protocol Web3 social profile via GraphQL v2."""
    module, category = "lens_protocol_profile", "Crypto & Web3"
    h = _clean_user(handle).removesuffix(".lens")
    if not h:
        return make_result(module, category, h, error="Empty Lens handle")

    gql = "query ($handle: Handle!) { profile(request: { forHandle: $handle }) { id ownedBy { address } metadata { displayName bio } stats { followers following posts } } }"
    resp, err, meta = safe_post("https://api-v2.lens.dev", json_body={"query": gql, "variables": {"handle": f"lens/{h}"}})
    if err or resp is None:
        return make_result(module, category, h, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, h, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, h, error=j_err or "Unexpected response")

    prof = ((payload.get("data") or {}).get("profile")) or None
    if not isinstance(prof, dict) or not prof.get("id"):
        return make_result(module, category, h, found=False)

    md = prof.get("metadata") or {}
    return make_result(
        module,
        category,
        h,
        found=True,
        url=f"https://hey.xyz/u/{quote(h, safe='')}",
        data={
            "id": prof.get("id"),
            "owner_address": (prof.get("ownedBy") or {}).get("address"),
            "displayName": md.get("displayName"),
            "bio": md.get("bio"),
            "stats": prof.get("stats") or {},
        },
    )


def check_lichess_recent_games(username: str) -> dict[str, Any]:
    """284. Fetch latest 5 Lichess games and extract timestamps for timezone profiling."""
    module, category = "lichess_recent_games", "Gaming"
    uname = _clean_user(username)
    if not uname:
        return make_result(module, category, uname, error="Empty username")

    endpoint = f"https://lichess.org/api/games/user/{quote(uname, safe='')}"
    resp, err, meta = safe_get(endpoint, params={"max": 5}, headers={"Accept": "application/x-ndjson"})
    if err or resp is None:
        return make_result(module, category, uname, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, uname, found=False)
    if resp.status_code != 200:
        return make_result(module, category, uname, data=meta, error=f"HTTP {resp.status_code}")

    games = []
    for ln in (resp.text or "").splitlines():
        ln = ln.strip()
        if not ln:
            continue
        try:
            g = json.loads(ln)
            if isinstance(g, dict) and g.get("id"):
                games.append({
                    "id": g.get("id"),
                    "speed": g.get("speed"),
                    "createdAt": g.get("createdAt"),
                    "lastMoveAt": g.get("lastMoveAt"),
                    "status": g.get("status"),
                })
        except Exception:
            continue

    return make_result(
        module,
        category,
        uname,
        found=bool(games),
        url=f"https://lichess.org/@/{quote(uname, safe='')}/all" if games else None,
        data={"game_count": len(games), "games": games},
    )


def check_chesscom_clubs(username: str) -> dict[str, Any]:
    """285. Fetch Chess.com clubs a player belongs to."""
    module, category = "chesscom_clubs", "Gaming"
    uname = _clean_user(username).lower()
    if not uname:
        return make_result(module, category, uname, error="Empty username")

    endpoint = f"https://api.chess.com/pub/player/{quote(uname, safe='')}/clubs"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, uname, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, uname, found=False)
    if resp.status_code != 200:
        return make_result(module, category, uname, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, uname, error=j_err or "Unexpected response")

    clubs = [{"name": c.get("name"), "url": c.get("url"), "joined": c.get("joined")} for c in (payload.get("clubs") or [])[:15] if isinstance(c, dict)]
    return make_result(
        module,
        category,
        uname,
        found=bool(clubs),
        url=f"https://www.chess.com/member/{quote(uname, safe='')}" if clubs else None,
        data={"club_count": len(clubs), "clubs": clubs},
    )


def check_steam_friends_xml(steamid64: str) -> dict[str, Any]:
    """286. Fetch public Steam friends list XML for a 17-digit SteamID64."""
    module, category = "steam_friends_xml", "Gaming"
    sid = (steamid64 or "").strip()
    if not re.fullmatch(r"7656\d{13}", sid):
        return make_result(module, category, sid, found=False)

    endpoint = f"https://steamcommunity.com/profiles/{sid}/friends/?xml=1"
    resp, err, meta = safe_get(endpoint, headers={"Accept": "application/xml, text/xml"})
    if err or resp is None:
        return make_result(module, category, sid, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, sid, data=meta, error=f"HTTP {resp.status_code}")

    root, xml_err = safe_xml(resp.content)
    if xml_err or root is None:
        return make_result(module, category, sid, found=False)

    friends = [el.text.strip() for el in root.findall(".//friend/steamID64") if el.text and el.text.strip()]
    return make_result(
        module,
        category,
        sid,
        found=bool(friends),
        url=f"https://steamcommunity.com/profiles/{sid}/friends/" if friends else None,
        data={"friend_count": len(friends), "friend_steamid64s": friends[:50]},
    )


def _check_playerdb(module: str, platform_slug: str, ident: str, profile_url_fn: Callable[[dict[str, Any]], str | None]) -> dict[str, Any]:
    category = "Gaming"
    val = (ident or "").strip()
    if not val:
        return make_result(module, category, val, error="Empty identifier")

    endpoint = f"https://playerdb.co/api/player/{platform_slug}/{quote(val, safe='')}"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, val, data=meta, error=err)
    if resp.status_code in (400, 404):
        return make_result(module, category, val, found=False)
    if resp.status_code != 200:
        return make_result(module, category, val, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not payload.get("success"):
        return make_result(module, category, val, found=False)

    player = ((payload.get("data") or {}).get("player")) or {}
    if not isinstance(player, dict) or not player.get("id"):
        return make_result(module, category, val, found=False)

    return make_result(
        module,
        category,
        val,
        found=True,
        url=profile_url_fn(player),
        data={
            "id": player.get("id"),
            "username": player.get("username"),
            "avatar_url": player.get("avatar"),
            "meta": player.get("meta") or {},
        },
    )


def check_playerdb_xbox(gamertag: str) -> dict[str, Any]:
    """287. Query PlayerDB Xbox Live API."""
    return _check_playerdb("playerdb_xbox", "xbox", gamertag, lambda p: f"https://account.xbox.com/en-us/profile?gamertag={quote(str(p.get('username', gamertag)), safe='')}")


def check_playerdb_minecraft(username: str) -> dict[str, Any]:
    """288. Query PlayerDB Minecraft API."""
    return _check_playerdb("playerdb_minecraft", "minecraft", username, lambda p: f"https://namemc.com/profile/{p.get('id')}")


def check_playerdb_steam(identifier: str) -> dict[str, Any]:
    """289. Query PlayerDB Steam API."""
    return _check_playerdb("playerdb_steam", "steam", identifier, lambda p: (p.get("meta") or {}).get("profileurl") or f"https://steamcommunity.com/profiles/{p.get('id')}")


def check_huggingface_spaces_datasets(username: str) -> dict[str, Any]:
    """290. List public Hugging Face Spaces and Datasets authored by username."""
    module, category = "huggingface_spaces_datasets", "Dev"
    uname = _clean_user(username)
    if not uname:
        return make_result(module, category, uname, error="Empty username")

    r_sp, err_sp, meta = safe_get("https://huggingface.co/api/spaces", params={"author": uname, "limit": 10})
    r_ds, err_ds, _ = safe_get("https://huggingface.co/api/datasets", params={"author": uname, "limit": 10})
    spaces = []
    datasets = []
    if not err_sp and r_sp is not None and r_sp.status_code == 200:
        sp_json, je = safe_json(r_sp)
        if not je and isinstance(sp_json, list):
            spaces = [{"id": s.get("id"), "sdk": s.get("sdk"), "likes": s.get("likes")} for s in sp_json[:10] if isinstance(s, dict)]
    if not err_ds and r_ds is not None and r_ds.status_code == 200:
        ds_json, je = safe_json(r_ds)
        if not je and isinstance(ds_json, list):
            datasets = [{"id": d.get("id"), "downloads": d.get("downloads"), "likes": d.get("likes")} for d in ds_json[:10] if isinstance(d, dict)]

    found = bool(spaces or datasets)
    return make_result(
        module,
        category,
        uname,
        found=found,
        url=f"https://huggingface.co/{quote(uname, safe='')}" if found else None,
        data={"space_count": len(spaces), "dataset_count": len(datasets), "spaces": spaces, "datasets": datasets},
        error=(err_sp or err_ds) if not found and (err_sp and err_ds) else None,
    )


def check_ubuntu_pgp_keyserver(query: str) -> dict[str, Any]:
    """291. Query Ubuntu HKP PGP keyserver machine-readable index for keys and emails."""
    module, category = "ubuntu_pgp_keyserver", "Identity"
    q = (query or "").strip()
    if not q:
        return make_result(module, category, q, error="Empty query")

    endpoint = "https://keyserver.ubuntu.com/pks/lookup"
    resp, err, meta = safe_get(endpoint, params={"search": q, "op": "index", "options": "mr"})
    if err or resp is None:
        return make_result(module, category, q, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, q, found=False)
    if resp.status_code != 200:
        return make_result(module, category, q, data=meta, error=f"HTTP {resp.status_code}")

    text = resp.text or ""
    keys = []
    emails: list[str] = []
    for ln in text.splitlines():
        if ln.startswith("pub:"):
            parts = ln.split(":")
            keys.append({"fingerprint": parts[1] if len(parts) > 1 else None, "created": parts[4] if len(parts) > 4 else None})
        elif ln.startswith("uid:"):
            uid_str = unquote(ln.split(":", 2)[1] if ":" in ln else "")
            for em in extract_emails_from_text(uid_str):
                if em not in emails:
                    emails.append(em)

    return make_result(
        module,
        category,
        q,
        found=bool(keys or emails),
        url=f"https://keyserver.ubuntu.com/pks/lookup?search={quote(q, safe='')}&op=index" if (keys or emails) else None,
        data={"key_count": len(keys), "keys": keys[:15], "emails": emails[:20]},
    )


def check_openpgp_vks_email(email: str) -> dict[str, Any]:
    """292. Query keys.openpgp.org VKS endpoint for a published PGP key by email."""
    module, category = "openpgp_vks_email", "Identity"
    em = (email or "").strip().lower()
    if not em or "@" not in em:
        return make_result(module, category, em, error="Invalid email")

    endpoint = f"https://keys.openpgp.org/vks/v1/by-email/{quote(em, safe='')}"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, em, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, em, found=False)
    if resp.status_code != 200:
        return make_result(module, category, em, data=meta, error=f"HTTP {resp.status_code}")

    armored = (resp.text or "").strip()
    found = "BEGIN PGP PUBLIC KEY BLOCK" in armored
    return make_result(
        module,
        category,
        em,
        found=found,
        url=endpoint if found else None,
        data={"pgp_block_present": found, "byte_length": len(armored)},
    )


def check_gravatar_vcard(email: str) -> dict[str, Any]:
    """293. Fetch Gravatar vCard (.vcf) using MD5 of lowercase trimmed email."""
    module, category = "gravatar_vcard", "Identity"
    em = (email or "").strip().lower()
    if not em or "@" not in em:
        return make_result(module, category, em, error="Invalid email")

    md5_hex = hashlib.md5(em.encode("utf-8")).hexdigest()
    endpoint = f"https://en.gravatar.com/{md5_hex}.vcf"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, em, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, em, found=False)
    if resp.status_code != 200:
        return make_result(module, category, em, data=meta, error=f"HTTP {resp.status_code}")

    body = resp.text or ""
    if "BEGIN:VCARD" not in body:
        return make_result(module, category, em, found=False)
    fn_m = re.search(r"^FN:(.*)$", body, re.MULTILINE)
    return make_result(
        module,
        category,
        em,
        found=True,
        url=endpoint,
        data={"md5": md5_hex, "full_name": fn_m.group(1).strip() if fn_m else None, "vcard": body[:1000]},
    )


def check_emailrep_lite(email: str) -> dict[str, Any]:
    """294. Query EmailRep.io unauthenticated lite reputation endpoint."""
    module, category = "emailrep_lite", "Email Infrastructure"
    em = (email or "").strip().lower()
    if not em or "@" not in em:
        return make_result(module, category, em, error="Invalid email")

    endpoint = f"https://emailrep.io/{quote(em, safe='')}"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, em, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, em, found=False)
    if resp.status_code != 200:
        return make_result(module, category, em, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or payload.get("status") == "fail":
        return make_result(module, category, em, found=False)

    return make_result(
        module,
        category,
        em,
        found=True,
        url=f"https://emailrep.io/{quote(em, safe='')}",
        data={
            "reputation": payload.get("reputation"),
            "suspicious": payload.get("suspicious"),
            "references": payload.get("references"),
            "details": payload.get("details") or {},
        },
    )


def check_zippopotam_postal(country_postal: str) -> dict[str, Any]:
    """295. Resolve 'CC/POSTAL' postal code via Zippopotam.us."""
    module, category = "zippopotam_postal", "Geolocation"
    raw = (country_postal or "").strip()
    if "/" not in raw:
        return make_result(module, category, raw, found=False)
    cc, postal = raw.split("/", 1)
    cc, postal = cc.strip().lower(), postal.strip()
    if len(cc) != 2 or not postal:
        return make_result(module, category, raw, found=False)

    endpoint = f"https://api.zippopotam.us/{quote(cc, safe='')}/{quote(postal, safe='')}"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, raw, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, raw, found=False)
    if resp.status_code != 200:
        return make_result(module, category, raw, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not payload.get("places"):
        return make_result(module, category, raw, found=False)

    return make_result(module, category, raw, found=True, url=endpoint, data=payload)


def check_open_elevation_gps(lat_lon: str) -> dict[str, Any]:
    """296. Query Open-Elevation API for terrain elevation at 'lat,lon'."""
    module, category = "open_elevation_gps", "Geolocation"
    parsed = _parse_lat_lon_date(lat_lon)
    if parsed is None:
        return make_result(module, category, (lat_lon or "").strip(), found=False)
    lat, lon, _ = parsed
    ident = f"{lat},{lon}"

    resp, err, meta = safe_get("https://api.open-elevation.com/api/v1/lookup", params={"locations": ident})
    if err or resp is None:
        return make_result(module, category, ident, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, ident, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not payload.get("results"):
        return make_result(module, category, ident, found=False)

    return make_result(module, category, ident, found=True, data={"results": payload["results"]})


def check_sun_chronolocation(lat_lon_date: str) -> dict[str, Any]:
    """297. Query sunrise-sunset.org for solar chronolocation ('lat,lon[,YYYY-MM-DD]')."""
    module, category = "sun_chronolocation", "Geolocation"
    parsed = _parse_lat_lon_date(lat_lon_date)
    if parsed is None:
        return make_result(module, category, (lat_lon_date or "").strip(), found=False)
    lat, lon, date_str = parsed
    ident = f"{lat},{lon},{date_str}"

    resp, err, meta = safe_get("https://api.sunrise-sunset.org/json", params={"lat": lat, "lng": lon, "date": date_str, "formatted": 0})
    if err or resp is None:
        return make_result(module, category, ident, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, ident, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or payload.get("status") != "OK":
        return make_result(module, category, ident, found=False)

    return make_result(module, category, ident, found=True, data=payload.get("results") or {})


def check_historical_weather_verify(lat_lon_date: str) -> dict[str, Any]:
    """298. Verify historical weather for chronolocation ('lat,lon[,YYYY-MM-DD]') via Open-Meteo Archive."""
    module, category = "historical_weather_verify", "Geolocation"
    parsed = _parse_lat_lon_date(lat_lon_date)
    if parsed is None:
        return make_result(module, category, (lat_lon_date or "").strip(), found=False)
    lat, lon, date_str = parsed
    ident = f"{lat},{lon},{date_str}"

    resp, err, meta = safe_get(
        "https://archive-api.open-meteo.com/v1/archive",
        params={"latitude": lat, "longitude": lon, "start_date": date_str, "end_date": date_str, "daily": "weathercode,temperature_2m_max"},
    )
    if err or resp is None:
        return make_result(module, category, ident, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, ident, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not payload.get("daily"):
        return make_result(module, category, ident, found=False)

    return make_result(module, category, ident, found=True, data=payload["daily"])


def check_adsbdb_aircraft_hex(hex_code: str) -> dict[str, Any]:
    """299. Look up aircraft registration & owner via adsbdb.com by ICAO24 hex."""
    module, category = "adsbdb_aircraft_hex", "Aviation"
    hx = (hex_code or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{6}", hx):
        return make_result(module, category, hx, found=False)

    endpoint = f"https://api.adsbdb.com/v0/aircraft/{hx}"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, hx, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, hx, found=False)
    if resp.status_code != 200:
        return make_result(module, category, hx, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not (payload.get("response") or {}).get("aircraft"):
        return make_result(module, category, hx, found=False)

    return make_result(module, category, hx, found=True, url=endpoint, data=payload["response"]["aircraft"])


def check_adsbdb_callsign(callsign: str) -> dict[str, Any]:
    """300. Look up flight route via adsbdb.com by callsign."""
    module, category = "adsbdb_callsign", "Aviation"
    cs = (callsign or "").strip().upper()
    if not cs or not re.fullmatch(r"[A-Z0-9]{3,10}", cs):
        return make_result(module, category, cs, found=False)

    endpoint = f"https://api.adsbdb.com/v0/callsign/{cs}"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, cs, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, cs, found=False)
    if resp.status_code != 200:
        return make_result(module, category, cs, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not (payload.get("response") or {}).get("flightroute"):
        return make_result(module, category, cs, found=False)

    return make_result(module, category, cs, found=True, url=endpoint, data=payload["response"]["flightroute"])


def check_ham_radio_callsign(callsign: str) -> dict[str, Any]:
    """301. Look up US FCC amateur radio callsign via callook.info."""
    module, category = "ham_radio_callsign", "Telecom"
    cs = (callsign or "").strip().upper()
    if not cs or not re.fullmatch(r"[A-Z0-9]{3,8}", cs):
        return make_result(module, category, cs, found=False)

    endpoint = f"https://callook.info/{quote(cs, safe='')}/json"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, cs, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, cs, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or payload.get("status") != "VALID":
        return make_result(module, category, cs, found=False)

    return make_result(
        module,
        category,
        cs,
        found=True,
        url=payload.get("otherInfo", {}).get("ulsUrl") or f"https://callook.info/{cs}",
        data={
            "name": payload.get("name"),
            "current": payload.get("current") or {},
            "location": payload.get("location") or {},
            "address": payload.get("address") or {},
        },
    )


def check_peeringdb_ixp(city: str) -> dict[str, Any]:
    """302. Search PeeringDB Internet Exchange Points by city."""
    module, category = "peeringdb_ixp", "IP & Threat Intel"
    q = (city or "").strip()
    if not q:
        return make_result(module, category, q, error="Empty city")

    resp, err, meta = safe_get("https://www.peeringdb.com/api/ix", params={"city": q})
    if err or resp is None:
        return make_result(module, category, q, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, q, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, q, error=j_err or "Unexpected response")

    ixps = [{"id": ix.get("id"), "name": ix.get("name"), "country": ix.get("country"), "website": ix.get("website")} for ix in (payload.get("data") or [])[:10] if isinstance(ix, dict)]
    return make_result(
        module,
        category,
        q,
        found=bool(ixps),
        url=f"https://www.peeringdb.com/ix/{ixps[0]['id']}" if ixps else None,
        data={"ixp_count": len(ixps), "ixps": ixps},
    )


def check_ripe_atlas_probes(asn: str) -> dict[str, Any]:
    """303. Query RIPE Atlas measurement probes hosted inside an ASN."""
    module, category = "ripe_atlas_probes", "IP & Threat Intel"
    asn_num = _clean_asn_num(asn)
    if not asn_num:
        return make_result(module, category, (asn or "").strip(), found=False)

    resp, err, meta = safe_get("https://atlas.ripe.net/api/v2/probes/", params={"asn_v4": asn_num, "page_size": 10})
    if err or resp is None:
        return make_result(module, category, f"AS{asn_num}", data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, f"AS{asn_num}", data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, f"AS{asn_num}", error=j_err or "Unexpected response")

    probes = [{"id": p.get("id"), "country_code": p.get("country_code"), "status": (p.get("status") or {}).get("name")} for p in (payload.get("results") or [])[:10] if isinstance(p, dict)]
    return make_result(
        module,
        category,
        f"AS{asn_num}",
        found=bool(probes),
        url=f"https://atlas.ripe.net/probes/?search=AS{asn_num}" if probes else None,
        data={"total_count": payload.get("count", len(probes)), "probes": probes},
    )


def check_itunes_podcast_mentions(query: str) -> dict[str, Any]:
    """304. Search Apple iTunes Podcast directory for mentions/hosts."""
    module, category = "itunes_podcast_mentions", "Media & News"
    q = (query or "").strip()
    if not q:
        return make_result(module, category, q, error="Empty query")

    resp, err, meta = safe_get("https://itunes.apple.com/search", params={"term": q, "media": "podcast", "limit": 5})
    if err or resp is None:
        return make_result(module, category, q, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, q, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, q, error=j_err or "Unexpected response")

    podcasts = [
        {"collectionName": r.get("collectionName"), "artistName": r.get("artistName"), "feedUrl": r.get("feedUrl"), "collectionViewUrl": r.get("collectionViewUrl")}
        for r in (payload.get("results") or [])[:5] if isinstance(r, dict)
    ]
    return make_result(
        module,
        category,
        q,
        found=bool(podcasts),
        url=podcasts[0].get("collectionViewUrl") if podcasts else None,
        data={"result_count": len(podcasts), "podcasts": podcasts},
    )


def check_youtube_oembed_video(video_url: str) -> dict[str, Any]:
    """305. Resolve YouTube video author and title via oEmbed."""
    module, category = "youtube_oembed_video", "Media"
    u = (video_url or "").strip()
    if "youtube.com" not in u.lower() and "youtu.be" not in u.lower():
        return make_result(module, category, u, found=False)

    resp, err, meta = safe_get("https://www.youtube.com/oembed", params={"url": u, "format": "json"})
    if err or resp is None:
        return make_result(module, category, u, data=meta, error=err)
    if resp.status_code in (400, 404):
        return make_result(module, category, u, found=False)
    if resp.status_code != 200:
        return make_result(module, category, u, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not payload.get("title"):
        return make_result(module, category, u, found=False)

    return make_result(
        module,
        category,
        u,
        found=True,
        url=payload.get("author_url") or u,
        data={"title": payload.get("title"), "author_name": payload.get("author_name"), "author_url": payload.get("author_url"), "thumbnail_url": payload.get("thumbnail_url")},
    )


def _wayback_cdx_filtered(module: str, domain: str, flt: str, limit: int) -> dict[str, Any]:
    category = "Web Recon"
    dom = _clean_domain(domain)
    if not dom or "." not in dom:
        return make_result(module, category, dom, error="Invalid domain")

    resp, err, meta = safe_get(
        "http://web.archive.org/cdx/search/cdx",
        params={"url": f"{dom}/*", "filter": flt, "output": "json", "limit": limit},
    )
    if err or resp is None:
        return make_result(module, category, dom, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, dom, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, list) or len(payload) <= 1:
        return make_result(module, category, dom, found=False)

    hdr = payload[0]
    rows = [dict(zip(hdr, r)) for r in payload[1:] if isinstance(r, list) and len(r) == len(hdr)]
    urls = [{"original": r.get("original"), "timestamp": r.get("timestamp")} for r in rows]
    return make_result(
        module,
        category,
        dom,
        found=bool(urls),
        url=f"https://web.archive.org/web/*/{dom}/*" if urls else None,
        data={"match_count": len(urls), "snapshots": urls},
    )


def check_wayback_leaked_pdfs(domain: str) -> dict[str, Any]:
    """306. Find archived PDF documents on a domain via Wayback CDX."""
    return _wayback_cdx_filtered("wayback_leaked_pdfs", domain, "mimetype:application/pdf", 30)


def check_wayback_exposed_env_git(domain: str) -> dict[str, Any]:
    """307. Find archived .env/.git/config.json/backup.sql paths via Wayback CDX."""
    return _wayback_cdx_filtered("wayback_exposed_env_git", domain, r"original:.*(\.env|\.git|config\.json|backup\.sql).*", 20)


def check_subresource_integrity_js(domain: str) -> dict[str, Any]:
    """308. Extract external <script src> domains and CDNs from homepage HTML."""
    module, category = "subresource_integrity_js", "Web Recon"
    dom = _clean_domain(domain)
    if not dom or "." not in dom:
        return make_result(module, category, dom, error="Invalid domain")

    resp, err, meta = safe_get(f"https://{dom}", headers={"Accept": "text/html"})
    if err or resp is None:
        return make_result(module, category, dom, data=meta, error=err)

    srcs = re.findall(r'<script[^>]+src=["\'](https?://[^"\']+)["\']', (resp.text or "")[:131072], re.IGNORECASE)
    hosts = sorted({(urlparse(s).netloc or "").lower() for s in srcs if urlparse(s).netloc and (urlparse(s).netloc or "").lower() != dom})
    return make_result(
        module,
        category,
        dom,
        found=bool(hosts),
        url=resp.url or f"https://{dom}" if hosts else None,
        data={"external_script_domains": hosts, "script_urls": srcs[:30]},
    )


def check_dns_wildcard_detection(domain: str) -> dict[str, Any]:
    """309. Test for wildcard DNS resolution on a random nonexistent subdomain."""
    module, category = "dns_wildcard_detection", "Domains & DNS"
    dom = _clean_domain(domain)
    if not dom or "." not in dom:
        return make_result(module, category, dom, error="Invalid domain")

    probe = f"keryx-nonexistent-982374.{dom}"
    a_raw, err_a = resolve_dns_records(probe, "A")
    aaaa_raw, _ = resolve_dns_records(probe, "AAAA")
    ips = [str(r) for r in (*a_raw, *aaaa_raw)]
    return make_result(
        module,
        category,
        dom,
        found=bool(ips),
        url=f"https://{dom}" if ips else None,
        data={"wildcard_detected": bool(ips), "probe_host": probe, "resolved_ips": ips},
        error=err_a if not ips else None,
    )


def check_dns_zone_transfer_axfr(domain: str) -> dict[str, Any]:
    """310. Perform safe read-only AXFR zone transfer check against authoritative NS."""
    module, category = "dns_zone_transfer_axfr", "Domains & DNS"
    dom = _clean_domain(domain)
    if not dom or "." not in dom:
        return make_result(module, category, dom, error="Invalid domain")
    if not HAS_DNS_ZONE:
        return make_result(module, category, dom, error="dnspython zone module unavailable")

    ns_raw, err = resolve_dns_records(dom, "NS")
    ns_hosts = [str(r.target).rstrip(".") for r in ns_raw][:4]
    if not ns_hosts:
        return make_result(module, category, dom, found=False, error=err)

    vulnerable_ns: list[dict[str, Any]] = []
    for ns in ns_hosts:
        try:
            a_ns, _ = resolve_dns_records(ns, "A")
            ns_ip = str(a_ns[0]) if a_ns else ns
            z = dns.zone.from_xfr(dns.query.xfr(ns_ip, dom, timeout=4.0, lifetime=6.0))
            if z and z.nodes:
                vulnerable_ns.append({"nameserver": ns, "node_count": len(z.nodes)})
        except Exception:
            continue

    return make_result(
        module,
        category,
        dom,
        found=bool(vulnerable_ns),
        url=f"https://{dom}" if vulnerable_ns else None,
        data={"axfr_exposed": bool(vulnerable_ns), "tested_ns": ns_hosts, "exposed_ns": vulnerable_ns},
    )


def check_tls_cipher_protocol(domain: str) -> dict[str, Any]:
    """311. Inspect negotiated TLS protocol version and cipher suite on port 443."""
    module, category = "tls_cipher_protocol", "Domains & DNS"
    dom = _clean_domain(domain)
    if not dom or "." not in dom:
        return make_result(module, category, dom, error="Invalid domain")

    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((dom, 443), timeout=DEFAULT_TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=dom) as ssock:
                tls_ver = ssock.version()
                cipher = ssock.cipher()
    except Exception as exc:
        return make_result(module, category, dom, error=f"TLS error: {exc}")

    return make_result(
        module,
        category,
        dom,
        found=bool(tls_ver),
        url=f"https://{dom}",
        data={
            "tls_version": tls_ver,
            "cipher_name": cipher[0] if cipher else None,
            "cipher_protocol": cipher[1] if cipher else None,
            "cipher_bits": cipher[2] if cipher else None,
        },
    )


def check_github_readme_links(username: str) -> dict[str, Any]:
    """312. Fetch GitHub profile README.md and extract outbound links and emails."""
    module, category = "github_readme_links", "Dev"
    uname = _clean_user(username)
    if not uname:
        return make_result(module, category, uname, error="Empty username")

    for branch in ("main", "master"):
        endpoint = f"https://raw.githubusercontent.com/{quote(uname, safe='')}/{quote(uname, safe='')}/{branch}/README.md"
        resp, err, _ = safe_get(endpoint)
        if not err and resp is not None and resp.status_code == 200 and (resp.text or "").strip():
            txt = resp.text[:65536]
            emails = extract_emails_from_text(txt)
            links = list(dict.fromkeys(re.findall(r'https?://[^\s"\'<>)]+', txt)))[:40]
            return make_result(
                module,
                category,
                uname,
                found=True,
                url=f"https://github.com/{quote(uname, safe='')}",
                data={"branch": branch, "emails": emails, "links": links},
            )
    return make_result(module, category, uname, found=False)


def check_gitlab_snippets_public(username: str) -> dict[str, Any]:
    """313. List public GitLab projects for a username."""
    module, category = "gitlab_snippets_public", "Dev"
    uname = _clean_user(username)
    if not uname:
        return make_result(module, category, uname, error="Empty username")

    endpoint = f"https://gitlab.com/api/v4/users/{quote(uname, safe='')}/projects"
    resp, err, meta = safe_get(endpoint, params={"visibility": "public", "per_page": 15})
    if err or resp is None:
        return make_result(module, category, uname, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, uname, found=False)
    if resp.status_code != 200:
        return make_result(module, category, uname, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, list):
        return make_result(module, category, uname, found=False)

    projects = [{"name": p.get("name"), "web_url": p.get("web_url"), "star_count": p.get("star_count")} for p in payload[:15] if isinstance(p, dict)]
    return make_result(
        module,
        category,
        uname,
        found=bool(projects),
        url=f"https://gitlab.com/{quote(uname, safe='')}" if projects else None,
        data={"project_count": len(projects), "projects": projects},
    )


def check_npm_author_email_search(email: str) -> dict[str, Any]:
    """314. Search npm registry packages matching an author/maintainer email."""
    module, category = "npm_author_email_search", "Supply Chain"
    em = (email or "").strip().lower()
    if not em or "@" not in em:
        return make_result(module, category, em, found=False)

    resp, err, meta = safe_get("https://registry.npmjs.org/-/v1/search", params={"text": em, "size": 10})
    if err or resp is None:
        return make_result(module, category, em, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, em, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, em, error=j_err or "Unexpected response")

    matched_pkgs = []
    for obj in (payload.get("objects") or [])[:10]:
        pkg = (obj.get("package") or {}) if isinstance(obj, dict) else {}
        maint_emails = [str(m.get("email") or "").lower() for m in (pkg.get("maintainers") or []) if isinstance(m, dict)]
        pub_email = str((pkg.get("publisher") or {}).get("email") or "").lower()
        if em in maint_emails or em == pub_email:
            matched_pkgs.append({"name": pkg.get("name"), "version": pkg.get("version"), "npm_url": (pkg.get("links") or {}).get("npm")})

    return make_result(
        module,
        category,
        em,
        found=bool(matched_pkgs),
        url=matched_pkgs[0].get("npm_url") if matched_pkgs else None,
        data={"package_count": len(matched_pkgs), "packages": matched_pkgs},
    )


def check_pypi_author_email_search(query: str) -> dict[str, Any]:
    """315. Search PyPI package metadata for matching maintainer handles/emails."""
    module, category = "pypi_author_email_search", "Supply Chain"
    q = (query or "").strip()
    if not q:
        return make_result(module, category, q, error="Empty query")

    resp, err, meta = safe_get("https://pypi.org/search/", params={"q": q}, headers={"Accept": "text/html"})
    if err or resp is None:
        return make_result(module, category, q, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, q, data=meta, error=f"HTTP {resp.status_code}")

    pkgs = list(dict.fromkeys(re.findall(r'href="/project/([^/"]+)/"', resp.text or "")))[:5]
    hits = []
    for pkg in pkgs:
        pr, pe, _ = safe_get(f"https://pypi.org/pypi/{quote(pkg, safe='')}/json")
        if not pe and pr is not None and pr.status_code == 200:
            pj, je = safe_json(pr)
            if not je and isinstance(pj, dict):
                info = pj.get("info") or {}
                blob = f"{info.get('author','')} {info.get('author_email','')} {info.get('maintainer','')} {info.get('maintainer_email','')}".lower()
                if q.lower() in blob:
                    hits.append({"package": pkg, "author": info.get("author"), "author_email": info.get("author_email"), "maintainer_email": info.get("maintainer_email")})

    return make_result(
        module,
        category,
        q,
        found=bool(hits),
        url=f"https://pypi.org/project/{hits[0]['package']}/" if hits else None,
        data={"match_count": len(hits), "matches": hits},
    )


def check_wikidata_sparql_person(name: str) -> dict[str, Any]:
    """316. Query Wikidata SPARQL endpoint for notable person/org official websites."""
    module, category = "wikidata_sparql_person", "Knowledge Graph"
    q = (name or "").strip().replace('"', "")
    if not q:
        return make_result(module, category, q, error="Empty name")

    sparql = (
        'SELECT ?item ?itemLabel ?website WHERE { '
        f'?item rdfs:label "{q}"@en . '
        'OPTIONAL { ?item wdt:P856 ?website . } '
        'SERVICE wikibase:label { bd:serviceParam wikibase:language "en". } '
        '} LIMIT 5'
    )
    resp, err, meta = safe_get(
        "https://query.wikidata.org/sparql",
        params={"query": sparql, "format": "json"},
        headers={"Accept": "application/sparql-results+json"},
    )
    if err or resp is None:
        return make_result(module, category, q, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, q, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, q, error=j_err or "Unexpected response")

    bindings = ((payload.get("results") or {}).get("bindings")) or []
    items = [
        {"entity_url": (b.get("item") or {}).get("value"), "label": (b.get("itemLabel") or {}).get("value"), "website": (b.get("website") or {}).get("value")}
        for b in bindings if isinstance(b, dict)
    ]
    return make_result(
        module,
        category,
        q,
        found=bool(items),
        url=items[0].get("entity_url") if items else None,
        data={"result_count": len(items), "results": items},
    )


def check_open_meteo_geocoding(city: str) -> dict[str, Any]:
    """317. Resolve city coordinates and timezone via Open-Meteo Geocoding API."""
    module, category = "open_meteo_geocoding", "Geolocation"
    q = (city or "").strip()
    if not q:
        return make_result(module, category, q, error="Empty city")

    resp, err, meta = safe_get("https://geocoding-api.open-meteo.com/v1/search", params={"name": q, "count": 5})
    if err or resp is None:
        return make_result(module, category, q, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, q, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not payload.get("results"):
        return make_result(module, category, q, found=False)

    return make_result(module, category, q, found=True, data={"results": payload["results"][:5]})


def check_restcountries_info(country: str) -> dict[str, Any]:
    """318. Fetch country metadata (ISO codes, timezones, calling codes) via REST Countries."""
    module, category = "restcountries_info", "Geolocation"
    q = (country or "").strip()
    if not q:
        return make_result(module, category, q, error="Empty country")

    endpoint = f"https://restcountries.com/v3.1/name/{quote(q, safe='')}"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, q, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, q, found=False)
    if resp.status_code != 200:
        return make_result(module, category, q, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, list) or not payload:
        return make_result(module, category, q, found=False)

    c = payload[0] if isinstance(payload[0], dict) else {}
    return make_result(
        module,
        category,
        q,
        found=bool(c),
        data={
            "common_name": (c.get("name") or {}).get("common"),
            "cca2": c.get("cca2"),
            "region": c.get("region"),
            "timezones": c.get("timezones") or [],
            "idd": c.get("idd") or {},
        },
    )


def check_image_ela_tamper_check(image_url: str) -> dict[str, Any]:
    """319. Download image (max 5MB) and compute Pillow Error Level Analysis (ELA) + EXIF check."""
    module, category = "image_ela_tamper_check", "Forensics"
    u = (image_url or "").strip()
    if not u.startswith(("http://", "https://")):
        return make_result(module, category, u, error="Invalid image URL")
    if not HAS_PILLOW:
        return make_result(module, category, u, error="Pillow is not installed")

    resp, err, meta = safe_get(u)
    if err or resp is None:
        return make_result(module, category, u, data=meta, error=err)
    if resp.status_code != 200 or not resp.content:
        return make_result(module, category, u, found=False)
    if len(resp.content) > 5 * 1024 * 1024:
        return make_result(module, category, u, error="Image exceeds 5MB limit")

    try:
        orig = Image.open(io.BytesIO(resp.content))
        exif_present = bool(orig.getexif())
        rgb = orig.convert("RGB")
        buf = io.BytesIO()
        rgb.save(buf, "JPEG", quality=90)
        buf.seek(0)
        recompressed = Image.open(buf)
        diff = ImageChops.difference(rgb, recompressed)
        stat = ImageStat.Stat(diff)
        ela_mean = round(sum(stat.mean) / len(stat.mean), 3)
        ela_stddev = round(sum(stat.stddev) / len(stat.stddev), 3)
    except Exception as exc:
        return make_result(module, category, u, error=f"ELA error: {exc}")

    return make_result(
        module,
        category,
        u,
        found=True,
        url=u,
        data={
            "ela_mean_diff": ela_mean,
            "ela_stddev": ela_stddev,
            "exif_stripped": not exif_present,
            "format": orig.format,
            "size": list(orig.size),
        },
    )


def check_supabase_auth_health(project_ref: str) -> dict[str, Any]:
    """320. Probe Supabase project GoTrue /auth/v1/health endpoint."""
    module, category = "supabase_auth_health", "Cloud Recon"
    ref = re.sub(r"[^a-z0-9-]", "", (project_ref or "").strip().lower())
    if len(ref) < 3:
        return make_result(module, category, ref, found=False)

    endpoint = f"https://{ref}.supabase.co/auth/v1/health"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, ref, found=False, data=meta)
    if resp.status_code not in (200, 401):
        return make_result(module, category, ref, found=False)

    payload, j_err = safe_json(resp)
    return make_result(
        module,
        category,
        ref,
        found=True,
        url=f"https://{ref}.supabase.co",
        data=payload if not j_err and isinstance(payload, dict) else {"http_status": resp.status_code},
    )


# =============================================================================
# Orchestrator
# =============================================================================

_ROUTES_271_320: dict[str, tuple[Callable[[str], dict[str, Any]], ...]] = {
    "username": (
        check_bluesky_follows_graph,
        check_mastodon_statuses_rss,
        check_lemmy_user,
        check_lobsters_user,
        check_gitea_codeberg_user,
        check_srht_sourcehut_user,
        check_gumroad_creator,
        check_buymeacoffee_creator,
        check_kofi_creator,
        check_opensea_profile_meta,
        check_farcaster_warpcast_user,
        check_lens_protocol_profile,
        check_lichess_recent_games,
        check_chesscom_clubs,
        check_playerdb_xbox,
        check_playerdb_minecraft,
        check_playerdb_steam,
        check_huggingface_spaces_datasets,
        check_ubuntu_pgp_keyserver,
        check_github_readme_links,
        check_gitlab_snippets_public,
        check_pypi_author_email_search,
        check_supabase_auth_health,
    ),
    "email": (
        check_ubuntu_pgp_keyserver,
        check_openpgp_vks_email,
        check_gravatar_vcard,
        check_emailrep_lite,
        check_npm_author_email_search,
        check_pypi_author_email_search,
    ),
    "crypto": (
        check_opensea_profile_meta,
        check_rarible_user,
    ),
    "steam_id": (
        check_steam_friends_xml,
        check_playerdb_steam,
    ),
    "domain": (
        check_wayback_leaked_pdfs,
        check_wayback_exposed_env_git,
        check_subresource_integrity_js,
        check_dns_wildcard_detection,
        check_dns_zone_transfer_axfr,
        check_tls_cipher_protocol,
    ),
    "asn": (
        check_ripe_atlas_probes,
    ),
    "person": (
        check_ubuntu_pgp_keyserver,
        check_itunes_podcast_mentions,
        check_wikidata_sparql_person,
    ),
    "company": (
        check_itunes_podcast_mentions,
        check_wikidata_sparql_person,
        check_supabase_auth_health,
    ),
    "location": (
        check_open_elevation_gps,
        check_sun_chronolocation,
        check_historical_weather_verify,
        check_peeringdb_ixp,
        check_open_meteo_geocoding,
        check_restcountries_info,
    ),
    "postal": (
        check_zippopotam_postal,
    ),
    "icao24": (
        check_adsbdb_aircraft_hex,
    ),
    "callsign": (
        check_adsbdb_callsign,
        check_ham_radio_callsign,
    ),
    "url": (
        check_youtube_oembed_video,
    ),
    "image_url": (
        check_image_ela_tamper_check,
    ),
    "keyword": (
        check_itunes_podcast_mentions,
        check_pypi_author_email_search,
        check_supabase_auth_health,
    ),
}


def run_batch_271_320(target_type: str, target_value: str) -> list[dict[str, Any]]:
    """Run all Batch 271-320 checks matching target_type via ThreadPoolExecutor(max_workers=6)."""
    t_type = (target_type or "").strip().lower()
    t_val = (target_value or "").strip()
    checks = _ROUTES_271_320.get(t_type)
    if not t_val or not checks:
        return []

    results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=6) as executor:
        future_map = {executor.submit(fn, t_val): fn.__name__ for fn in checks}
        for fut in as_completed(future_map):
            fn_name = future_map[fut]
            try:
                results.append(fut.result())
            except Exception as exc:
                results.append(make_result(fn_name, "Error", t_val, error=str(exc)))
    return results
