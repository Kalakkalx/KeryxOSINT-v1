import os
import logging
from celery_app import celery_app
from scanner import _run_scan_job, task_store, task_store_lock
from redis_manager import is_visited, add_visited

logger = logging.getLogger("KeryxOSINT_celery_tasks")


@celery_app.task(name="tasks.execute_scan_task", bind=True)
def execute_scan_task(self, task_id: str, query: str, scan_type: str, depth: int = 0, parent_id: str = None, discovered_via: str = None):
    """Celery background worker task for KeryxOSINT scanning.

    Enforces recursion depth cap (max_depth=2, hard cap 3) and 24h Redis visited deduplication.
    Supports parent_id for unified parent-child scan merging.
    """
    logger.info(f"[Celery Worker] Starting task {task_id} for {scan_type}:'{query}' at depth={depth} (parent={parent_id})")

    # Enforce recursion depth limit
    if depth > 2:
        logger.warning(f"Recursion depth {depth} exceeds max_depth=2 limit for query '{query}'. Aborting.")
        with task_store_lock:
            if task_id in task_store:
                task_store[task_id]["state"] = "FAILURE"
                task_store[task_id]["status"] = "Aborted: recursion depth exceeded maximum limit (2)."
                task_store[task_id]["error"] = "Max recursion depth exceeded"
        return {"status": "depth_limit_exceeded", "task_id": task_id}

    # Visited-set deduplication across Redis / memory (using full task_id matching scanner.py)
    if not add_visited(task_id, scan_type, query):
        logger.info(f"Target {scan_type}:'{query}' was already visited in task {task_id}. Skipping.")
        with task_store_lock:
            if task_id in task_store:
                task_store[task_id]["state"] = "SUCCESS"
                task_store[task_id]["status"] = f"Skipped: target '{query}' already analyzed in this session."
        return {"status": "already_visited", "task_id": task_id}

    try:
        _run_scan_job(task_id, query, scan_type, parent_id=parent_id, discovered_via=discovered_via)
        return {"status": "success", "task_id": task_id, "parent_id": parent_id}
    except Exception as e:
        logger.exception(f"Celery scan error for {task_id}: {e}")
        return {"status": "error", "error": str(e), "task_id": task_id}
