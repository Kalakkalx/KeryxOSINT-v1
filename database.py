import os
import logging
from storage.database import (
    get_db_connection,
    init_db,
    save_investigation,
    list_investigations,
    get_investigation_dossier,
    update_investigation_notes,
    delete_investigation,
    clear_all_investigations,
    insert_evidence_log,
    get_evidence_logs,
    create_job,
    update_job,
    get_job,
    add_visited_entity,
    is_entity_visited,
    set_match_action,
    get_match_actions,
    exclude_item,
    get_excluded_items,
    is_item_excluded,
    save_keyword_pivots,
    get_keyword_pivots,
    update_keyword_pivot_status,
    merge_child_into_parent,
    pin_or_unpin_card,
    get_pinned_cards,
    search_vault_fts,
    DB_PATH
)

logger = logging.getLogger("KeryxOSINT_db")

# Run init on import safely
init_db()
