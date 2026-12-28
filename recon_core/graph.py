"""Directed network graph analyzer with NetworkX + pure-stdlib fallback."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any, Iterable

from recon_core.base import BaseCollector, BaseReport

try:
    import networkx as nx  # type: ignore[import-not-found]
    HAS_NETWORKX = True
except ImportError:
    nx = None  # type: ignore[assignment]
    HAS_NETWORKX = False


@dataclass
class GraphSummary(BaseReport):
    """Typed report produced by :class:`NetworkGraphAnalyzer`."""

    backend: str = "stdlib"
    node_count: int = 0
    edge_count: int = 0
    mutual_connections: list[tuple[str, str]] = field(default_factory=list)
    high_centrality_hubs: list[dict[str, Any]] = field(default_factory=list)


def _analyze_edges_sync(
    edges: Iterable[tuple[str, str]],
    *,
    top_n: int = 5,
) -> tuple[str, int, int, list[tuple[str, str]], list[dict[str, Any]]]:
    clean_edges = [
        (str(u).strip(), str(v).strip())
        for u, v in edges
        if str(u).strip() and str(v).strip()
    ]

    if HAS_NETWORKX and nx is not None:
        graph = nx.DiGraph()
        graph.add_edges_from(clean_edges)
        mutual = sorted(
            {
                tuple(sorted((u, v)))
                for u, v in graph.edges()
                if graph.has_edge(v, u) and u != v
            }
        )
        centrality = nx.degree_centrality(graph) if graph.number_of_nodes() else {}
        ranked = sorted(centrality.items(), key=lambda kv: (-kv[1], kv[0]))[:top_n]
        hubs = [
            {
                "node": node,
                "degree_centrality": round(score, 4),
                "in_degree": graph.in_degree(node),
                "out_degree": graph.out_degree(node),
            }
            for node, score in ranked
        ]
        return "networkx", graph.number_of_nodes(), graph.number_of_edges(), mutual, hubs

    # Pure-stdlib adjacency dict fallback
    out_adj: dict[str, set[str]] = {}
    in_adj: dict[str, set[str]] = {}
    nodes: set[str] = set()
    edge_set: set[tuple[str, str]] = set()
    for u, v in clean_edges:
        nodes.add(u)
        nodes.add(v)
        edge_set.add((u, v))
        out_adj.setdefault(u, set()).add(v)
        in_adj.setdefault(v, set()).add(u)

    mutual = sorted(
        {
            tuple(sorted((u, v)))
            for u, v in edge_set
            if (v, u) in edge_set and u != v
        }
    )
    denom = max(1, len(nodes) - 1)
    hubs = sorted(
        [
            {
                "node": node,
                "degree_centrality": round((len(out_adj.get(node, ())) + len(in_adj.get(node, ()))) / denom, 4),
                "in_degree": len(in_adj.get(node, ())),
                "out_degree": len(out_adj.get(node, ())),
            }
            for node in nodes
        ],
        key=lambda item: (-item["degree_centrality"], item["node"]),
    )[:top_n]
    return "stdlib", len(nodes), len(edge_set), mutual, hubs


class NetworkGraphAnalyzer(BaseCollector):
    """Analyzes directed entity relationship edges to find mutual links and hubs."""

    name = "network_graph_analyzer"

    async def collect(
        self,
        target: Iterable[tuple[str, str]],
        *,
        top_n: int = 5,
        **kwargs: Any,
    ) -> GraphSummary:
        edge_list = list(target)
        backend, n_count, e_count, mutual, hubs = await asyncio.to_thread(
            _analyze_edges_sync, edge_list, top_n=top_n
        )
        return GraphSummary(
            collector=self.name,
            target=f"{n_count}_nodes/{e_count}_edges",
            ok=True,
            backend=backend,
            node_count=n_count,
            edge_count=e_count,
            mutual_connections=mutual,
            high_centrality_hubs=hubs,
        )
