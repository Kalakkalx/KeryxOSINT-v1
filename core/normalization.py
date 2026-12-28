import re
import logging
from urllib.parse import urlparse
from storage.database import add_visited_entity, is_entity_visited

logger = logging.getLogger("KeryxOSINT_normalization")

# Thread-safe in-memory cache for fast local checks
_local_visited_results = {}


def extract_handle_from_url(url: str) -> str:
    """URL-to-Handle Auto-Cleaner: Extracts the target handle/username from full social/profile URLs,

    stripping tracking parameters (e.g., 'https://www.instagram.com/someuser/?igsh=123' -> 'someuser').
    """
    if not url or not isinstance(url, str):
        return ""
    clean = url.strip()
    if not clean.startswith(("http://", "https://")):
        if any(dom in clean.lower() for dom in (
            "instagram.com/", "twitter.com/", "x.com/", "github.com/",
            "linkedin.com/in/", "t.me/", "youtube.com/@", "tiktok.com/@",
            "reddit.com/user/", "pinterest.com/"
        )):
            clean = "https://" + clean
        else:
            return clean

    try:
        parsed = urlparse(clean)
        host = parsed.netloc.lower()
        if host.startswith("www."):
            host = host[4:]

        path_segments = [p for p in parsed.path.strip("/").split("/") if p]
        if not path_segments:
            return clean

        first_seg = path_segments[0]

        if "instagram.com" in host:
            if first_seg not in ("p", "reel", "stories", "explore"):
                return first_seg.lstrip("@")
            elif len(path_segments) > 1 and first_seg == "stories":
                return path_segments[1].lstrip("@")
        elif "linkedin.com" in host:
            if first_seg == "in" and len(path_segments) > 1:
                return path_segments[1].lstrip("@")
            return first_seg.lstrip("@")
        elif "twitter.com" in host or "x.com" in host:
            if first_seg not in ("home", "explore", "search", "intent"):
                return first_seg.lstrip("@")
        elif "github.com" in host:
            if first_seg not in ("orgs", "topics", "features", "pricing"):
                return first_seg.lstrip("@")
        elif "reddit.com" in host:
            if first_seg in ("user", "u") and len(path_segments) > 1:
                return path_segments[1].lstrip("@")
            return first_seg.lstrip("@")
        elif "youtube.com" in host:
            if first_seg.startswith("@"):
                return first_seg[1:]
            if first_seg in ("c", "channel", "user") and len(path_segments) > 1:
                return path_segments[1].lstrip("@")
        elif "tiktok.com" in host:
            return first_seg.lstrip("@")
        elif "t.me" in host:
            return first_seg.lstrip("@")
        elif "facebook.com" in host:
            if first_seg not in ("groups", "pages", "watch", "photo"):
                return first_seg.lstrip("@")
        elif "pinterest.com" in host:
            if first_seg not in ("pin", "ideas", "today"):
                return first_seg.lstrip("@")
        else:
            cand = first_seg.lstrip("@")
            if re.match(r"^[a-zA-Z0-9_.-]{2,40}$", cand):
                return cand
    except Exception:
        pass
    return clean


def normalize_profile_url(url: str) -> str:
    """Canonicalizes a profile URL by stripping protocol, 'www.', query params,

    and trailing slashes (e.g. 'https://www.instagram.com/user/?igsh=123' -> 'instagram.com/user').
    """
    if not url or not isinstance(url, str):
        return ""
    clean = url.strip()
    if not clean.startswith(("http://", "https://")):
        clean = "https://" + clean
    try:
        parsed = urlparse(clean)
        netloc = parsed.netloc.lower()
        if netloc.startswith("www."):
            netloc = netloc[4:]
        path = parsed.path.rstrip("/").lower()
        return f"{netloc}{path}"
    except Exception:
        return clean.lower().rstrip("/")


def check_and_add_result(scan_id: str, normalized_url: str) -> bool:
    """Checks if a normalized profile URL has already been recorded for this scan.

    Returns True if newly added, False if duplicate. Backed by SQLite visited_entities.
    """
    if not scan_id or not normalized_url:
        return True
    return add_visited_entity(scan_id, "result_url", normalized_url)


def merge_result_metadata(existing_card: dict, new_card: dict) -> dict:
    """Merges secondary intelligence from new_card into existing_card without duplicating cards."""
    if not existing_card or not new_card:
        return existing_card

    # Merge source engine citations
    existing_engine = existing_card.get("source_engine", "")
    new_engine = new_card.get("source_engine", "")
    if new_engine and new_engine not in existing_engine:
        existing_card["source_engine"] = f"{existing_engine} + {new_engine}".strip(" +")

    # Prefer verified avatar if existing is missing
    if not existing_card.get("avatar") and new_card.get("avatar"):
        existing_card["avatar"] = new_card["avatar"]
    if new_card.get("avatars"):
        cur_avs = existing_card.setdefault("avatars", [])
        for av in new_card["avatars"]:
            if av and av not in cur_avs:
                cur_avs.append(av)

    # Merge banner
    if not existing_card.get("banner") and new_card.get("banner"):
        existing_card["banner"] = new_card["banner"]

    # Merge ids_data attributes
    existing_ids = existing_card.setdefault("ids_data", {})
    new_ids = new_card.get("ids_data", {})
    for k, v in new_ids.items():
        if v and not existing_ids.get(k):
            existing_ids[k] = v

    # Merge pivots
    existing_pivots = existing_card.setdefault("pivots", [])
    new_pivots = new_card.get("pivots", [])
    seen_pivot_vals = {p.get("value") for p in existing_pivots if isinstance(p, dict)}
    for p in new_pivots:
        if isinstance(p, dict) and p.get("value") not in seen_pivot_vals:
            existing_pivots.append(p)
            seen_pivot_vals.add(p.get("value"))

    return existing_card


def add_visited(scan_id: str, scan_type: str, target: str) -> bool:
    """Registers target in visited tracking to prevent circular loops during recursive sweeps."""
    return add_visited_entity(scan_id, f"target_{scan_type}", target)


def is_visited(scan_id: str, scan_type: str, target: str) -> bool:
    return is_entity_visited(scan_id, f"target_{scan_type}", target)
