import logging
from core.verification import evaluate_factors, detect_location_conflict

logger = logging.getLogger("KeryxOSINT_entity_resolution")


def calculate_confidence_score(
    match: dict,
    primary_query: str,
    all_matches: list[dict] = None,
    about_briefing: dict = None
) -> dict:
    """Calculates granular confidence score with dynamic cross-profile re-scoring,

    contradiction detection, and explainable supporting vs conflict factors.
    """
    return evaluate_factors(match, primary_query, all_matches, about_briefing)


def resolve_entities(
    matches: list[dict],
    primary_query: str,
    scan_type: str,
    extra_names: list[str] = None,
    extra_emails: list[str] = None,
    about_briefing: dict = None,
    min_confidence: int = 15
) -> dict:
    """Four-Layer Entity Resolution Engine (Observation -> Entity -> Relationship -> Assessment).

    Separates distinct accounts, people, organizations, and domains instead of unioning into flat sets.
    Explicitly flags contradictions (conflicting locations, etc.) as Conflict edges.
    """
    real_names = set(extra_names or [])
    linked_emails = set(extra_emails or [])
    linked_usernames = set([primary_query.strip().lstrip("@")])
    locations = set()
    organizations = set()
    domains = set()
    categories_breakdown = {}
    conflicts_detected = []
    relationships = []

    total_score = 0
    verified_matches = []

    # Filter matches meeting min_confidence threshold
    for m in matches:
        conf = calculate_confidence_score(m, primary_query, matches, about_briefing=about_briefing)
        m["confidence"] = conf
        if conf["score"] < min_confidence:
            continue

        verified_matches.append(m)
        total_score += conf["score"]

        cat = m.get("category", "General")
        categories_breakdown[cat] = categories_breakdown.get(cat, 0) + 1

        ids = m.get("ids_data") or {}
        platform = m.get("platform", "Unknown")

        # Collect attributes
        for name_key in ("name", "fullname", "display_name", "full_name"):
            val = ids.get(name_key)
            if val and isinstance(val, str) and len(val.strip()) > 2:
                real_names.add(val.strip())

        for email_key in ("email", "recovery_email", "linked_email", "author_email"):
            val = ids.get(email_key)
            if val and isinstance(val, str) and "@" in val:
                linked_emails.add(val.strip().lower())

        for loc_key in ("location", "region", "city"):
            val = ids.get(loc_key)
            if val and isinstance(val, str) and len(val.strip()) > 2:
                locations.add(val.strip().title())

        for comp_key in ("company", "organization"):
            val = ids.get(comp_key)
            if val and isinstance(val, str) and len(val.strip()) > 2:
                organizations.add(val.strip())

        for dom_key in ("blog", "website", "domain"):
            val = ids.get(dom_key)
            if val and isinstance(val, str) and val.startswith("http"):
                domains.add(val.strip())

        # Track conflicts
        for c in conf.get("conflict_factors", []):
            if c not in conflicts_detected:
                conflicts_detected.append(c)

    # Cross-compare locations for contradictory edges
    loc_list = list(locations)
    for i in range(len(loc_list)):
        for j in range(i + 1, len(loc_list)):
            is_conf, desc = detect_location_conflict(loc_list[i], loc_list[j])
            if is_conf and desc not in conflicts_detected:
                conflicts_detected.append(desc)
                relationships.append({
                    "source": loc_list[i],
                    "target": loc_list[j],
                    "type": "conflict",
                    "reason": desc
                })

    avg_score = int(total_score / len(verified_matches)) if verified_matches else 0

    # Cluster Assessment
    has_conflicts = len(conflicts_detected) > 0
    if has_conflicts:
        status = "NEEDS REVIEW / LOCATION CONFLICT"
        badge = "rose"
    elif avg_score >= 80 and len(verified_matches) >= 3:
        status = "CONFIRMED SINGLE-SUBJECT IDENTITY"
        badge = "emerald"
    elif avg_score >= 60 and len(verified_matches) >= 2:
        status = "STRONG MULTI-PLATFORM CLUSTER"
        badge = "emerald"
    elif verified_matches:
        status = "CORRELATED ENTITY LEAD"
        badge = "amber"
    else:
        status = "UNRESOLVED / NO DATA"
        badge = "slate"

    return {
        "status": status,
        "badge": badge,
        "average_confidence": avg_score,
        "has_conflicts": has_conflicts,
        "conflicts": conflicts_detected,
        "relationships": relationships,
        "associated_names": sorted(list(real_names)),
        "associated_emails": sorted(list(linked_emails)),
        "associated_handles": sorted(list(linked_usernames)),
        "associated_locations": sorted(list(locations)),
        "associated_organizations": sorted(list(organizations)),
        "associated_domains": sorted(list(domains)),
        "categories_breakdown": categories_breakdown,
        "verified_profiles_count": len(verified_matches),
        "matches_count": len(verified_matches)
    }
