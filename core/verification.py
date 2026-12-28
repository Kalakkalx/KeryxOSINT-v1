import re
import logging
from typing import Any

logger = logging.getLogger("KeryxOSINT_verification")

# Normalized location mappings for conflict detection
KNOWN_REGION_CLUSTERS = {
    "india": {"india", "in", "chennai", "bangalore", "bengaluru", "mumbai", "delhi", "hyderabad", "tamil nadu", "karnataka", "maharashtra"},
    "united_states": {"united states", "usa", "us", "california", "new york", "texas", "washington", "maryland", "olney", "seattle", "sf", "san francisco"},
    "russia": {"russia", "ru", "moscow", "saint petersburg", "novosibirsk"},
    "united_kingdom": {"united kingdom", "uk", "london", "england", "scotland", "manchester"},
    "germany": {"germany", "de", "berlin", "munich", "hamburg", "frankfurt"}
}


def detect_location_conflict(loc1: str, loc2: str) -> tuple[bool, str]:
    """Detects if two locations represent contradictory geographic regions

    (e.g., 'Chennai, India' vs 'Olney, MD' or 'Russia').
    Returns (has_conflict, description).
    """
    if not loc1 or not loc2:
        return False, ""

    l1 = loc1.lower().strip()
    l2 = loc2.lower().strip()

    # Exact or substring match is not a conflict
    if l1 in l2 or l2 in l1:
        return False, ""

    # Check distinct country/region clusters using word boundaries
    clusters_found_1 = set()
    clusters_found_2 = set()

    for cluster_name, tokens in KNOWN_REGION_CLUSTERS.items():
        for t in tokens:
            if re.search(rf"\b{re.escape(t)}\b", l1):
                clusters_found_1.add(cluster_name)
            if re.search(rf"\b{re.escape(t)}\b", l2):
                clusters_found_2.add(cluster_name)

    if clusters_found_1 and clusters_found_2 and clusters_found_1.isdisjoint(clusters_found_2):
        r1 = list(clusters_found_1)[0].replace("_", " ").title()
        r2 = list(clusters_found_2)[0].replace("_", " ").title()
        return True, f"Geographic discrepancy: '{loc1}' ({r1}) vs '{loc2}' ({r2})"

    return False, ""


def evaluate_factors(
    match: dict,
    primary_query: str,
    all_matches: list[dict] = None,
    about_briefing: dict = None
) -> dict[str, Any]:
    """Computes explainable supporting, weak, and conflict factors for an entity profile."""
    supporting_factors = []
    weak_factors = []
    conflict_factors = []

    score = 0
    q_norm = primary_query.strip().lower().lstrip("@")
    q_stripped = re.sub(r"[\s._-]+", "", q_norm)

    url = (match.get("url") or "").lower()
    platform = match.get("platform", "Unknown")
    ids = match.get("ids_data") or {}

    clean_url = url.split("?")[0].rstrip("/")
    url_stripped = re.sub(r"[\s._-]+", "", clean_url)

    # 1. Canonical Handle Match
    if q_norm and (q_norm in clean_url or (len(q_stripped) >= 4 and q_stripped in url_stripped)):
        score += 65
        supporting_factors.append(f"Target '{primary_query}' present in canonical URL path on {platform}")
    else:
        weak_factors.append(f"URL does not contain exact handle '{primary_query}'")

    # 2. Display Name / Real Name Alignment
    disp_name = (ids.get("name") or ids.get("fullname") or ids.get("display_name") or "").strip()
    if disp_name:
        d_lower = disp_name.lower()
        if q_norm in d_lower or (len(q_stripped) >= 4 and q_stripped in re.sub(r"[\s._-]+", "", d_lower)):
            score += 25
            supporting_factors.append(f"Display name '{disp_name}' directly matches target")
        else:
            weak_factors.append(f"Display name '{disp_name}' differs from handle")

    # 3. Avatar presence & visual dHash cross-matching
    my_avatar = match.get("avatar") or match.get("local_artifact_path")
    my_dhash = match.get("dhash") or match.get("ids_data", {}).get("dhash")
    if my_avatar:
        score += 10
        supporting_factors.append("Profile features custom visual avatar")

    # 4. Multi-attribute fullness
    rich_fields = [k for k in ("bio", "location", "company", "email", "blog") if ids.get(k)]
    if len(rich_fields) >= 2:
        score += 15
        supporting_factors.append(f"Rich profile metadata populated ({', '.join(rich_fields)})")

    # 5. Cross-Profile Corroboration & Contradiction Detection
    if all_matches and len(all_matches) > 1:
        my_loc = str(ids.get("location") or ids.get("region") or "").strip()
        my_comp = str(ids.get("company") or ids.get("organization") or "").strip()
        my_bio = str(ids.get("bio") or ids.get("headline") or ids.get("about") or "").lower()

        for other in all_matches:
            if other is match:
                continue
            o_ids = other.get("ids_data") or {}
            o_loc = str(o_ids.get("location") or o_ids.get("region") or "").strip()
            o_comp = str(o_ids.get("company") or o_ids.get("organization") or "").strip()
            o_bio = str(o_ids.get("bio") or o_ids.get("headline") or o_ids.get("about") or "").lower()
            o_dhash = other.get("dhash") or o_ids.get("dhash")

            # Location contradiction check
            if my_loc and o_loc:
                is_conflict, desc = detect_location_conflict(my_loc, o_loc)
                if is_conflict and desc not in conflict_factors:
                    conflict_factors.append(desc)

            # Attribute & Company support
            if my_comp and o_comp and my_comp.lower() == o_comp.lower():
                score += 15
                supporting_factors.append(f"Company '{my_comp}' corroborated on {other.get('platform')}")

            # Bio text corroboration
            if my_bio and o_bio and len(my_bio) > 15:
                # Check for shared distinctive tokens
                my_tokens = {t for t in re.findall(r"\w{5,}", my_bio) if t not in ("profile", "developer", "engineer", "account")}
                o_tokens = {t for t in re.findall(r"\w{5,}", o_bio) if t not in ("profile", "developer", "engineer", "account")}
                shared_bio_tokens = my_tokens.intersection(o_tokens)
                if len(shared_bio_tokens) >= 2:
                    score += 15
                    supporting_factors.append(f"Bio keywords corroborate identity on {other.get('platform')}")

            # Visual avatar dHash corroboration
            if my_dhash and o_dhash:
                try:
                    v1 = int(str(my_dhash), 16)
                    v2 = int(str(o_dhash), 16)
                    dist = bin(v1 ^ v2).count("1")
                    if dist <= 12:
                        score += 20
                        supporting_factors.append(f"Visual avatar dHash match with {other.get('platform')} (dist={dist})")
                except Exception:
                    pass

    # 6. >90% Ground-Truth ABOUT Intelligence Boost
    if about_briefing and isinstance(about_briefing, dict) and about_briefing.get("confidence", 0) > 90:
        v_ent = about_briefing.get("verified_entities") or {}
        aligned = False
        for v_list in (v_ent.get("names", []), v_ent.get("companies", []), v_ent.get("handles", [])):
            for val in v_list:
                if val and (val.lower() in clean_url or val.lower() in disp_name.lower()):
                    aligned = True
                    break
            if aligned:
                break
        if aligned:
            score += 15
            supporting_factors.append("Corroborated by >90% Verified ABOUT Intelligence")

    # Keep strictly in range [15, 100]
    score = max(15, min(score, 100))

    # Contradiction Penalty
    has_conflict = len(conflict_factors) > 0
    if has_conflict:
        score = max(15, score - 25)

    # Assign level
    if has_conflict:
        level = "NEEDS REVIEW / CONFLICT"
        badge_color = "rose"
    elif score >= 85:
        level = "VERIFIED IDENTITY"
        badge_color = "emerald"
    elif score >= 65:
        level = "HIGH CONFIDENCE"
        badge_color = "emerald"
    elif score >= 40:
        level = "PROBABLE MATCH"
        badge_color = "amber"
    else:
        level = "LOW / UNVERIFIED LEAD"
        badge_color = "slate"

    return {
        "score": score,
        "level": level,
        "badge_color": badge_color,
        "has_conflict": has_conflict,
        "supporting_factors": supporting_factors,
        "weak_factors": weak_factors,
        "conflict_factors": conflict_factors,
        "factors": supporting_factors + ([f"⚠️ {c}" for c in conflict_factors])
    }
