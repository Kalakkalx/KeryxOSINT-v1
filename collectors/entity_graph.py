"""Collector #22: Interactive Entity Relationship Graph & Executive PDF Export Helper.

Renders a visual node-link graph structure connecting the root target
to pivoted keywords, discovered emails, custom domains, and dHash-matched profiles.
"""

import logging

logger = logging.getLogger("KeryxOSINT_entity_graph")


def build_entity_graph(dossier_data: dict) -> dict:
    """Builds node-link JSON data for visual graph rendering.

    Node groups:
    - 0: Root Target (Obsidian / Emerald border)
    - 1: Pivots & Handles (Purple)
    - 2: Discovered Emails (Emerald)
    - 3: Domains & Websites (Cyan)
    - 4: Verified Profiles (Blue)
    - 5: Visually Verified dHash Clusters (Amber)
    """
    root_query = dossier_data.get("query", "Target")
    nodes = [{
        "id": "root",
        "label": root_query,
        "group": 0,
        "size": 32,
        "color": "#10b981",
        "title": f"Root Target: {root_query}"
    }]
    edges = []
    seen_nodes = {"root"}

    # 1. Add Discovered Handles / Pivots
    pivots = dossier_data.get("discovered_emails_and_links", {})
    for h in pivots.get("handles", [])[:15]:
        h_id = f"handle_{h.lower()}"
        if h_id not in seen_nodes:
            seen_nodes.add(h_id)
            nodes.append({
                "id": h_id,
                "label": f"@{h}",
                "group": 1,
                "size": 18,
                "color": "#a855f7",
                "title": f"Pivoted Handle: @{h}"
            })
            edges.append({"source": "root", "target": h_id, "label": "pivoted_handle"})

    # 2. Add Discovered Emails
    for em in pivots.get("emails", [])[:15]:
        em_id = f"email_{em.lower()}"
        if em_id not in seen_nodes:
            seen_nodes.add(em_id)
            nodes.append({
                "id": em_id,
                "label": em,
                "group": 2,
                "size": 18,
                "color": "#34d399",
                "title": f"Email: {em}"
            })
            edges.append({"source": "root", "target": em_id, "label": "associated_email"})

    # 3. Add Domains
    for lk in pivots.get("links", [])[:15]:
        try:
            from urllib.parse import urlparse
            dom = urlparse(lk).netloc or lk
        except Exception:
            dom = lk
        dom_id = f"dom_{dom.lower()}"
        if dom_id not in seen_nodes:
            seen_nodes.add(dom_id)
            nodes.append({
                "id": dom_id,
                "label": dom,
                "group": 3,
                "size": 16,
                "color": "#06b6d4",
                "title": f"Domain / Link: {dom}"
            })
            edges.append({"source": "root", "target": dom_id, "label": "linked_domain"})

    # 4. Add Top Verified Matches
    for m in (dossier_data.get("matches") or [])[:30]:
        plat = m.get("platform", "Platform")
        u = m.get("url", "")
        m_id = f"match_{u}"
        if m_id not in seen_nodes:
            seen_nodes.add(m_id)
            nodes.append({
                "id": m_id,
                "label": plat,
                "group": 4,
                "size": 14,
                "color": "#3b82f6",
                "title": f"{plat}: {u}",
                "url": u
            })
            edges.append({"source": "root", "target": m_id, "label": "verified_match"})

    return {
        "nodes": nodes,
        "edges": edges,
        "total_nodes": len(nodes),
        "total_edges": len(edges)
    }


async def run(dossier_data: dict) -> dict:
    graph = build_entity_graph(dossier_data)
    return {
        "status": "success",
        "graph": graph
    }
