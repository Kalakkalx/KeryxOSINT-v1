import os
import re
import logging
from urllib.parse import quote_plus
from bs4 import BeautifulSoup
from curl_cffi.requests import AsyncSession
import httpx

logger = logging.getLogger("KeryxOSINT_ai_briefing")


def is_relevant_wikipedia_match(query: str, wiki_title: str) -> bool:
    """Verifies that a Wikipedia article title genuinely matches the queried entity."""
    q_norm = re.sub(r"[^a-zA-Z0-9]", "", query).lower()
    t_norm = re.sub(r"[^a-zA-Z0-9]", "", wiki_title).lower()
    if q_norm == t_norm or (len(q_norm) >= 4 and q_norm in t_norm) or (len(t_norm) >= 4 and t_norm in q_norm):
        return True
    q_words = [w for w in re.findall(r"[a-zA-Z0-9]+", query.lower()) if len(w) > 2]
    t_words = [w for w in re.findall(r"[a-zA-Z0-9]+", wiki_title.lower()) if len(w) > 2]
    if q_words and all(w in t_words for w in q_words):
        return True
    return False


async def fetch_wikipedia_summary(query: str, session: AsyncSession) -> dict | None:
    """Queries Wikipedia official REST API for an authoritative biographical summary without API keys."""
    clean_q = query.strip()
    variations = [
        clean_q.replace(" ", "_"),
        re.sub(r"([a-z])([A-Z])", r"\1 \2", clean_q).title().replace(" ", "_"),
        clean_q.title().replace(" ", "_")
    ]

    for title_cand in set(variations):
        try:
            url = f"https://en.wikipedia.org/api/rest_v1/page/summary/{quote_plus(title_cand)}"
            res = await session.get(url, timeout=5.0)
            if res.status_code == 200:
                data = res.json()
                if data.get("type") == "standard" and data.get("extract"):
                    w_title = data.get("title", "")
                    if is_relevant_wikipedia_match(clean_q, w_title):
                        w_desc = data.get("description", "")
                        w_extract = data.get("extract", "")
                        w_url = (
                            data.get("content_urls", {}).get("desktop", {}).get("page")
                            or f"https://en.wikipedia.org/wiki/{quote_plus(title_cand)}"
                        )
                        return {
                            "title": w_title,
                            "description": w_desc,
                            "extract": w_extract,
                            "url": w_url
                        }
        except Exception:
            pass

    # Fallback to Wikipedia opensearch API
    try:
        search_url = f"https://en.wikipedia.org/w/api.php?action=opensearch&search={quote_plus(clean_q)}&limit=3&namespace=0&format=json"
        res = await session.get(search_url, timeout=5.0)
        if res.status_code == 200:
            data = res.json()
            titles = data[1] if len(data) > 1 else []
            links = data[3] if len(data) > 3 else []
            if titles:
                for idx, first_title in enumerate(titles):
                    if is_relevant_wikipedia_match(clean_q, first_title):
                        first_link = links[idx] if idx < len(links) else f"https://en.wikipedia.org/wiki/{quote_plus(first_title)}"
                        sum_url = f"https://en.wikipedia.org/api/rest_v1/page/summary/{quote_plus(first_title.replace(' ', '_'))}"
                        sum_res = await session.get(sum_url, timeout=5.0)
                        if sum_res.status_code == 200:
                            sum_data = sum_res.json()
                            if sum_data.get("extract"):
                                return {
                                    "title": sum_data.get("title", first_title),
                                    "description": sum_data.get("description", ""),
                                    "extract": sum_data.get("extract", ""),
                                    "url": first_link
                                }
    except Exception:
        pass

    return None


def extract_verified_tokens(query: str, ids_samples: list[dict] = None, extra_keywords: list[str] = None) -> set[str]:
    """Extracts confirmed entity tokens (names, companies, locations, professions)

    to strictly filter out unrelated web search noise (e.g. movie/song name collisions).
    """
    tokens = set()

    # Query tokens
    for w in re.findall(r"[a-zA-Z0-9]{3,}", query.lower()):
        tokens.add(w)

    if extra_keywords:
        for kw in extra_keywords:
            for w in re.findall(r"[a-zA-Z0-9]{3,}", str(kw).lower()):
                tokens.add(w)

    if ids_samples:
        for item in ids_samples:
            if not isinstance(item, dict):
                continue
            for k in ("name", "fullname", "display_name", "company", "role", "location", "city", "country"):
                val = item.get(k)
                if val and isinstance(val, str):
                    for w in re.findall(r"[a-zA-Z0-9]{3,}", val.lower()):
                        tokens.add(w)

    # Common verified tech/professional tokens
    common_professions = {"developer", "engineer", "founder", "programmer", "software", "coder", "creator", "technologist"}
    all_text = " ".join([str(v) for item in (ids_samples or []) if isinstance(item, dict) for v in item.values()]).lower()
    for prof in common_professions:
        if prof in all_text:
            tokens.add(prof)

    return tokens


def evaluate_snippet_relevance(
    snippet: str, title: str, query: str, verified_tokens: set[str]
) -> tuple[bool, str, int]:
    """Strict relevance scorer to eliminate unrelated garbage/partial-word collisions.

    Rules:
    1. Exact full handle / email / phone whole-word match -> PASS (Confidence 98%)
    2. Exact multi-word full name match -> PASS (Confidence 95%)
    3. At least 2 distinct verified context tokens -> PASS (Confidence 85%)
    4. Substring / partial collisions (e.g. 'kalakal' on IMDb) -> REJECT (False)
    """
    combined = f"{title} {snippet}".lower()
    q_clean = query.strip().lower().lstrip("@")

    # 1. Exact full handle match with word boundary
    pattern = r"(?<![a-zA-Z0-9_])" + re.escape(q_clean) + r"(?![a-zA-Z0-9_])"
    if re.search(pattern, combined):
        return True, "EXACT IDENTIFIER MATCH", 98

    # 2. Multi-word name match (all words present)
    q_words = [w for w in re.findall(r"[a-zA-Z0-9]+", q_clean) if len(w) > 2]
    if len(q_words) >= 2 and all(w in combined for w in q_words):
        return True, "VERIFIED FULL NAME MATCH", 95

    # 3. Verified context tokens correlation (requires at least 2 distinct tokens)
    matched_tokens = [t for t in verified_tokens if t in combined]
    if len(matched_tokens) >= 2:
        return True, f"CORRELATED CONTEXT ({len(matched_tokens)} tokens)", 85

    return False, "UNVERIFIED NOISE", 0


async def fetch_web_search_intelligence(
    query: str,
    extra_keywords: list[str] = None,
    verified_tokens: set[str] = None,
    proxy: str | None = None
) -> tuple[list[dict], list[dict], list[dict]]:
    """Performs live web reconnaissance across Wikipedia and DuckDuckGo search queries with strict filtering.

    Returns:
      - verified_snippets: list of dicts [{'title': ..., 'text': ..., 'badge': ..., 'confidence': ...}]
      - citations: list of citation links
      - discovered_profiles: list of discovered profiles
    """
    verified_snippets = []
    citations = []
    discovered_profiles = []
    seen_urls = set()

    clean_q = query.strip()
    search_queries = [f"who is {clean_q}"]
    if extra_keywords:
        kw_str = " ".join(extra_keywords[:2])
        search_queries.append(f"{clean_q} {kw_str}")
    elif " " not in clean_q:
        search_queries.append(clean_q)
    else:
        search_queries.append(clean_q)

    proxy_arg = proxy or os.getenv("KERYXOSINT_PROXY_URL") or None

    try:
        async with AsyncSession(impersonate="chrome120", proxy=proxy_arg) as session:
            # 1. Wikipedia Authoritative Knowledge Check (Free, authoritative)
            wiki_info = await fetch_wikipedia_summary(clean_q, session)
            if wiki_info:
                verified_snippets.append({
                    "title": f"Wikipedia - {wiki_info['title']}",
                    "text": wiki_info["extract"],
                    "badge": "OFFICIAL KNOWLEDGE GRAPH",
                    "confidence": 99,
                    "url": wiki_info["url"]
                })
                citations.append({
                    "label": f"Wikipedia: {wiki_info['title']}",
                    "url": wiki_info["url"]
                })
                seen_urls.add(wiki_info["url"])

            # 2. Live Web Search via DuckDuckGo
            for sq in search_queries:
                try:
                    url = f"https://html.duckduckgo.com/html/?q={quote_plus(sq)}"
                    res = await session.get(url, timeout=9.0)
                    if res.status_code == 200:
                        soup = BeautifulSoup(res.text, "html.parser")
                        for r in soup.select(".result")[:6]:
                            title_el = r.select_one(".result__title")
                            snip_el = r.select_one(".result__snippet")
                            link_el = r.select_one(".result__url")

                            title = title_el.get_text().strip() if title_el else ""
                            text = snip_el.get_text().strip() if snip_el else ""
                            raw_href = link_el.get_text().strip() if link_el else ""

                            if not raw_href or len(text) < 15:
                                continue

                            clean_href = "https://" + raw_href.replace("http://", "").replace("https://", "").strip()
                            if clean_href in seen_urls:
                                continue

                            is_rel, badge_desc, conf = evaluate_snippet_relevance(
                                text, title, clean_q, verified_tokens or set()
                            )
                            if not is_rel:
                                continue

                            seen_urls.add(clean_href)
                            verified_snippets.append({
                                "title": title,
                                "text": text,
                                "badge": badge_desc,
                                "confidence": conf,
                                "url": clean_href
                            })
                            citations.append({
                                "label": title[:45] if title else clean_href[:40],
                                "url": clean_href
                            })

                            if any(d in clean_href for d in ("linkedin.com", "instagram.com", "youtube.com", "github.com", "github.io", "twitter.com", "x.com", "freelancer.com")):
                                if "linkedin.com" in clean_href:
                                    platform = "LinkedIn"
                                    category = "Professional"
                                elif "instagram.com" in clean_href:
                                    platform = "Instagram"
                                    category = "Social"
                                elif "youtube.com" in clean_href:
                                    platform = "YouTube"
                                    category = "Video Content"
                                elif "github.com" in clean_href or "github.io" in clean_href:
                                    platform = "GitHub"
                                    category = "Developer Identity"
                                elif "twitter.com" in clean_href or "x.com" in clean_href:
                                    platform = "Twitter"
                                    category = "Social"
                                elif "freelancer.com" in clean_href:
                                    platform = "Freelancer"
                                    category = "Freelance & Professional"
                                else:
                                    platform = "Public Profile"
                                    category = "Web"

                                discovered_profiles.append({
                                    "platform": platform,
                                    "category": category,
                                    "title": title,
                                    "url": clean_href,
                                    "snippet": text
                                })
                except Exception as e:
                    logger.debug(f"Search iteration error for '{sq}': {e}")
    except Exception as e:
        logger.debug(f"AsyncSession initialization error: {e}")

    return verified_snippets, citations, discovered_profiles


async def generate_about_briefing(
    query: str,
    ids_data_samples: list[dict] = None,
    extra_keywords: list[str] = None,
    proxy: str | None = None
) -> dict:
    """Generates an authoritative, cited 'ABOUT' intelligence briefing.

    Synthesizes from verified profile bios, locations, and confirmed accounts,
    calculates an analytical briefing confidence score (0-100), and outputs
    structured verified entities for dynamic cross-profile re-scoring.
    """
    clean_q = query.strip()

    names_set = set()
    companies_set = set()
    locations_set = set()
    handles_set = set()
    emails_set = set()

    if "@" in clean_q:
        emails_set.add(clean_q.lower())
    else:
        clean_handle = clean_q.lstrip("@").strip()
        if clean_handle:
            handles_set.add(clean_handle.lower())
            if " " in clean_handle:
                names_set.add(clean_handle.title())

    if ids_data_samples:
        for item in ids_data_samples:
            if not isinstance(item, dict):
                continue
            for k in ("name", "fullname", "display_name", "first_name"):
                v = item.get(k)
                if isinstance(v, str) and 1 < len(v.strip()) < 50:
                    names_set.add(v.strip().title())
            for k in ("company", "organization", "project"):
                v = item.get(k)
                if isinstance(v, str) and 1 < len(v.strip()) < 50:
                    companies_set.add(v.strip().lstrip("@"))
            for k in ("location", "region", "city"):
                v = item.get(k)
                if isinstance(v, str) and 1 < len(v.strip()) < 50:
                    locations_set.add(v.strip())
            for k in ("username", "preferred_username", "handle", "twitter", "github", "instagram"):
                v = item.get(k)
                if isinstance(v, str) and 1 < len(v.strip()) < 40:
                    handles_set.add(v.strip().lstrip("@").lower())
            for k in ("email", "recovery_email", "linked_email", "emailrecovery"):
                v = item.get(k)
                if isinstance(v, str) and "@" in v:
                    emails_set.add(v.strip().lower())

    # 1. Extract verified context tokens from confirmed profiles
    tokens = extract_verified_tokens(clean_q, ids_data_samples, extra_keywords)

    # 2. Fetch live web reconnaissance (Wikipedia + DuckDuckGo with strict filtering)
    verified_snippets, citations, discovered_profiles = await fetch_web_search_intelligence(
        clean_q, extra_keywords, verified_tokens=tokens, proxy=proxy
    )

    # 3. Primary Synthesis: Priority 1 is VERIFIED PROFILE BIOS already confirmed
    sections = []
    seen_texts = set()

    # Confirmed profiles bio synthesis
    if ids_data_samples:
        for item in ids_data_samples:
            if not isinstance(item, dict):
                continue
            platform = item.get("platform", "Confirmed Account")
            bio = item.get("bio") or item.get("headline") or item.get("about") or ""
            company = item.get("company")
            loc = item.get("location")
            role = item.get("role")

            parts = []
            if bio and len(bio.strip()) > 10:
                parts.append(bio.strip())
            if company and f"Company: {company}" not in parts:
                parts.append(f"Organization/Project: {company}")
            if role and f"Role: {role}" not in parts:
                parts.append(f"Role: {role}")
            if loc and f"Location: {loc}" not in parts:
                parts.append(f"Location: {loc}")

            if parts:
                body = " · ".join(parts)
                sig = body[:40].lower()
                if sig not in seen_texts:
                    seen_texts.add(sig)
                    sections.append({
                        "header": f"{platform}",
                        "text": body,
                        "badge": "VERIFIED PROFILE RECORD",
                        "confidence": 100
                    })

    # Priority 2 & 3: Verified Wikipedia & Highly-correlated search snippets
    for snip in verified_snippets:
        sig = snip["text"][:40].lower()
        if sig not in seen_texts:
            seen_texts.add(sig)
            sections.append({
                "header": snip["title"],
                "text": snip["text"],
                "badge": snip.get("badge", "CORRELATED CONTEXT"),
                "confidence": snip.get("confidence", 85)
            })

    # Calculate Briefing Confidence Score according to KeryxOSINT v3.0 Specification:
    # - Wikipedia Knowledge Graph match = 99
    # - Exact identifier/handle match in grounded snippets = 95
    # - Confirmed profile bio records + multi-token correlation = 92
    # - Unverified fallback = 40
    has_wiki = any(
        snip.get("confidence") == 99 or "OFFICIAL KNOWLEDGE GRAPH" in snip.get("badge", "")
        for snip in verified_snippets
    )
    has_exact = any(
        snip.get("confidence") == 98 or "EXACT IDENTIFIER MATCH" in snip.get("badge", "")
        for snip in verified_snippets
    )
    has_bio_confirmed = bool(
        ids_data_samples and any(
            isinstance(it, dict) and (it.get("bio") or it.get("headline") or it.get("company"))
            for it in ids_data_samples
        )
    )

    if has_wiki:
        briefing_confidence = 99
    elif has_exact:
        briefing_confidence = 95
    elif has_bio_confirmed:
        briefing_confidence = 92
    elif sections:
        briefing_confidence = max([sec.get("confidence", 70) for sec in sections], default=70)
    else:
        briefing_confidence = 40

    verified_entities = {
        "names": sorted(list(names_set)),
        "companies": sorted(list(companies_set)),
        "locations": sorted(list(locations_set)),
        "handles": sorted(list(handles_set)),
        "emails": sorted(list(emails_set))
    }

    # 4. Format clean markdown summary with badges
    if sections:
        formatted_blocks = []
        for sec in sections[:5]:
            badge_html = f"`[{sec['badge']} · {sec['confidence']}%]`"
            clean_text = sec["text"].replace("&amp;#39;", "'").replace("&#39;", "'").replace("&amp;", "&")
            formatted_blocks.append(f"**{sec['header']}** {badge_html}\n{clean_text}")

        formatted_summary = "\n\n".join(formatted_blocks)
        return {
            "has_briefing": True,
            "title": f"About {clean_q.title()}",
            "summary": formatted_summary,
            "source": "KeryxOSINT Verified Grounded Intelligence",
            "citations": citations[:6],
            "discovered_profiles": discovered_profiles,
            "confidence": briefing_confidence,
            "verified_entities": verified_entities
        }

    # Fallback only if no public records exist at all
    return {
        "has_briefing": True,
        "title": f"About {clean_q.title()}",
        "summary": (
            f"Public records and platform sweeps for **{clean_q}** are indexed below. "
            f"Review discovered accounts, communication handles, and verified digital footprint vectors in the dossier."
        ),
        "source": "KeryxOSINT Automated Synthesis",
        "citations": [],
        "discovered_profiles": [],
        "confidence": 40,
        "verified_entities": verified_entities
    }
