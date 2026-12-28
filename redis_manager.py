import logging
from core.normalization import (
    extract_handle_from_url,
    normalize_profile_url,
    check_and_add_result,
    merge_result_metadata,
    add_visited,
    is_visited
)

logger = logging.getLogger("KeryxOSINT_redis_compat")


def get_redis_client():
    """Compatibility shim: returns None in local-first SQLite mode."""
    return None
