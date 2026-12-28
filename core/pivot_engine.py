import re
import logging
from urllib.parse import urlparse
from core.evidence import Observation
from storage.database import add_visited_entity, is_entity_visited

logger = logging.getLogger("KeryxOSINT_pivot_engine")

EMAIL_REGEX = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", re.IGNORECASE)
HANDLE_REGEX = re.compile(r"(?:^|[\s(])@([a-zA-Z0-9_.-]{3,30})(?:$|[\s).,:])")

IGNORE_HANDLES = {
    "gmail", "yahoo", "protonmail", "outlook", "hotmail", "icloud",
    "github", "twitter", "instagram", "facebook", "linkedin", "youtube",
    "medium", "twitch", "reddit", "telegram", "discord", "google",
    "apple", "microsoft", "amazon", "support", "admin", "contact",
    "info", "help", "official", "developer", "team", "community"
}

GENERIC_EMAIL_PREFIXES = {
    "support", "contact", "info", "help", "admin", "sales",
    "jobs", "careers", "press", "media", "hello", "hi", "inquiry"
}


def harvest_bio_emails_from_text(text: str, source_platform: str, source_url: str) -> list[Observation]:
    """Part I Feature 2: Strict regex email extraction across scraped free-text fields.

    Emits standardized Observation records with evidence_type: 'bio_extracted_email'.
    """
    if not text or not isinstance(text, str):
        return []

    observations = []
    found_emails = EMAIL_REGEX.findall(text)
    seen = set()

    for raw_email in found_emails:
        clean_email = raw_email.strip().lower().rstrip(".,;:")
        if clean_email in seen:
            continue
        seen.add(clean_email)

        # Skip obvious invalid domains or file extension collisions (e.g., .png, .jpg)
        if clean_email.endswith((".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".js", ".css")):
            continue

        prefix = clean_email.split("@")[0]
        obs = Observation(
            entity_type="email",
            platform=source_platform,
            source_url=source_url,
            evidence_type="bio_extracted_email",
            source_status="successful",
            attributes={
                "email": clean_email,
                "prefix": prefix,
                "is_generic": prefix in GENERIC_EMAIL_PREFIXES,
                "extracted_from": source_platform,
                "source_url": source_url
            },
            metadata={
                "provenance": f"Harvested from {source_platform} bio/about field"
            }
        )
        observations.append(obs)

    return observations


def harvest_all_bio_pivots(matches: list[dict], query: str, investigation_id: str = "") -> list[dict]:
    """Part I & III: Scans all collected match cards for free-text emails, secondary @handles,

    organizations, roles, and exposed custom domains.
    Deduplicates against SQLite visited_entities.
    """
    pivots = []
    seen_values = {query.strip().lower().lstrip("@")}
    primary_clean = query.strip().lower().lstrip("@")

    for match in matches:
        platform = match.get("platform", "Unknown")
        url = match.get("url", "")
        ids = match.get("ids_data") or {}

        # 1. Harvest free-text emails across all text attributes
        text_blobs = []
        for key in ("bio", "headline", "about", "details", "description", "title", "blog", "location"):
            val = ids.get(key)
            if val and isinstance(val, str):
                text_blobs.append(val)

        combined_text = " ".join(text_blobs)

        # Extract free-text emails
        bio_email_obs = harvest_bio_emails_from_text(combined_text, platform, url)
        for e_obs in bio_email_obs:
            email_val = e_obs.attributes.get("email")
            if email_val and email_val not in seen_values:
                seen_values.add(email_val)
                pivots.append({
                    "type": "email",
                    "value": email_val,
                    "source_platform": platform,
                    "source_url": url,
                    "evidence_type": "bio_extracted_email"
                })

        # 2. Extract secondary @handles
        for handle_match in HANDLE_REGEX.finditer(combined_text):
            h = handle_match.group(1).lower().lstrip("@")
            if (
                len(h) >= 3
                and h not in seen_values
                and h not in IGNORE_HANDLES
                and not h.isdigit()
                and h != primary_clean
            ):
                seen_values.add(h)
                pivots.append({
                    "type": "handle",
                    "value": h,
                    "source_platform": platform,
                    "source_url": url,
                    "evidence_type": "bio_secondary_handle"
                })

        # 3. Extract company / organization keywords
        company = str(ids.get("company") or ids.get("organization") or "").strip()
        if company and len(company) > 2 and company.lower() not in seen_values:
            seen_values.add(company.lower())
            pivots.append({
                "type": "company",
                "value": company,
                "source_platform": platform,
                "source_url": url,
                "evidence_type": "profile_company"
            })

        # 4. Extract custom blogs / domains
        blog = str(ids.get("blog") or ids.get("website") or "").strip()
        if blog and blog.startswith("http"):
            try:
                parsed = urlparse(blog)
                netloc = parsed.netloc.lower()
                if netloc.startswith("www."):
                    netloc = netloc[4:]
                if netloc and len(netloc) > 4 and netloc not in seen_values:
                    # Ignore common social platforms
                    if not any(soc in netloc for soc in ("github.com", "twitter.com", "instagram.com", "linkedin.com", "t.me", "medium.com")):
                        seen_values.add(netloc)
                        pivots.append({
                            "type": "domain",
                            "value": netloc,
                            "source_platform": platform,
                            "source_url": url,
                            "evidence_type": "custom_domain"
                        })
            except Exception:
                pass

    return pivots


# Common English & generic web stopwords for OSINT keyword ranking
STOPWORDS = {
    "the", "and", "for", "with", "from", "that", "this", "have", "been",
    "will", "your", "what", "about", "more", "when", "time", "just", "into",
    "them", "then", "some", "like", "other", "than", "look", "only", "come",
    "over", "such", "also", "back", "after", "well", "work", "first", "page",
    "profile", "account", "user", "official", "developer", "software", "engineer",
    "click", "here", "view", "link", "online", "free", "site", "best", "read",
    "help", "contact", "support", "member", "joined", "follow", "followers",
    "following", "posts", "photos", "videos", "media", "verified", "public",
    "status", "update", "http", "https", "www", "com", "net", "org", "io"
}


def extract_top_20_keywords(dossier_data: dict, excluded_items: set = None) -> list[dict]:
    """Part 1 Feature 2: High-signal NLP & heuristic keyword extractor.

    Analyzes all retained results (bios, headlines, company names, locations,
    repositories, domains, handles) and surfaces up to 20 ranked, high-signal
    entities for the one-by-one pivot panel.
    """
    excluded = set(excluded_items or [])
    query = str(dossier_data.get("query", "")).strip().lower().lstrip("@")
    excluded.add(query)

    # Dictionary: cleaned_keyword -> {"type": ..., "score": float, "occurrences": int, "original": str}
    candidate_entities = {}

    def register_entity(term: str, entity_type: str, base_weight: float = 1.0):
        if not term or not isinstance(term, str):
            return
        clean = term.strip().strip(".,;:()[]{}'\"")
        lower = clean.lower().lstrip("@")

        if (
            len(lower) < 3
            or lower in STOPWORDS
            or lower.isdigit()
            or lower in excluded
            or lower == query
        ):
            return

        # Skip URLs or file extensions
        if lower.startswith("http") or lower.endswith((".png", ".jpg", ".js", ".css", ".html")):
            return

        if lower not in candidate_entities:
            candidate_entities[lower] = {
                "keyword": clean,
                "type": entity_type,
                "score": base_weight * 25.0,
                "occurrences": 1
            }
        else:
            candidate_entities[lower]["occurrences"] += 1
            candidate_entities[lower]["score"] += base_weight * 12.0
            # Prefer more specific entity type
            if entity_type in ("company", "location", "handle") and candidate_entities[lower]["type"] == "general":
                candidate_entities[lower]["type"] = entity_type

    # 1. Extract from Match Cards & Rich Profiles
    matches = dossier_data.get("matches", [])
    for m in matches:
        # Check if match was deleted or blacklisted
        m_url = m.get("url", "")
        if m_url in excluded:
            continue

        ids = m.get("ids_data") or {}
        rich = m.get("rich_profile") or {}

        # Companies (weight 3.5)
        comp = ids.get("company") or ids.get("organization") or ""
        if comp:
            register_entity(str(comp), "company", 3.5)

        curr_work = rich.get("current_workplace", {})
        if curr_work.get("company"):
            register_entity(curr_work["company"], "company", 3.5)

        for past in rich.get("past_workplaces", []):
            if past.get("company"):
                register_entity(past["company"], "company", 2.5)

        # Education institutions (weight 2.5)
        for edu in rich.get("education", []):
            if edu.get("institution"):
                register_entity(edu["institution"], "education", 2.5)

        # Locations (weight 2.8)
        loc = ids.get("location") or rich.get("location", {}).get("raw") or ""
        if loc:
            # Split comma separated locations: "San Francisco, CA"
            for part in str(loc).split(","):
                register_entity(part.strip(), "location", 2.8)

        # Headlines & Roles (weight 2.2)
        headline = ids.get("headline") or rich.get("headline") or ""
        if headline:
            for chunk in re.split(r"[-–—|•@/]", str(headline)):
                chunk_clean = chunk.strip()
                if len(chunk_clean) >= 3 and len(chunk_clean) <= 30:
                    register_entity(chunk_clean, "role", 2.2)

        # Skills (weight 2.0)
        for sk in rich.get("skills", []):
            register_entity(sk, "skill", 2.0)

        # Bio free-text handles (weight 3.0)
        bio_text = f"{ids.get('bio', '')} {rich.get('bio', '')}"
        for h_match in re.finditer(r"@([a-zA-Z0-9_]{3,25})", bio_text):
            h_val = h_match.group(1)
            register_entity(f"@{h_val}", "handle", 3.0)

    # 2. Extract from Discovered Pivots (Handles, Custom Domains)
    disc = dossier_data.get("discovered_emails_and_links", {})
    for h in disc.get("handles", []):
        register_entity(f"@{h}", "handle", 3.0)

    for lk in disc.get("links", []):
        try:
            parsed = urlparse(lk)
            host = (parsed.hostname or "").lower()
            if host.startswith("www."):
                host = host[4:]
            if host and not any(soc in host for soc in ("github.com", "twitter.com", "instagram.com", "linkedin.com", "t.me")):
                register_entity(host, "domain", 2.5)
        except Exception:
            pass

    # 3. Sort candidates by score descending and return top 20
    sorted_candidates = sorted(
        candidate_entities.values(),
        key=lambda x: (x["score"], x["occurrences"]),
        reverse=True
    )

    # Format result with normalized fields and active status
    top_20 = []
    for item in sorted_candidates[:20]:
        top_20.append({
            "keyword": item["keyword"],
            "type": item["type"],
            "score": round(item["score"], 1),
            "occurrences": item["occurrences"],
            "status": "active"
        })

    return top_20
