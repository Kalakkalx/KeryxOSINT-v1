import re
import difflib
from urllib.parse import urlparse
from core.entity_resolution import (
    calculate_confidence_score,
    resolve_entities
)
from modules.images.dhash import hamming_distance

__all__ = [
    "calculate_confidence_score",
    "resolve_entities",
    "hamming_distance",
    "calculate_handle_similarity"
]


def calculate_handle_similarity(query: str, target: str) -> float:
    """Calculates normalized string similarity between handles/usernames."""
    q = query.lower().strip().lstrip("@")
    t = target.lower().strip().lstrip("@")
    if not q or not t:
        return 0.0
    if q == t:
        return 1.0
    if q in t or t in q:
        return 0.85
    return difflib.SequenceMatcher(None, q, t).ratio()
