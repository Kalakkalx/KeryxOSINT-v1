import time
import threading
import logging
from concurrent.futures import ThreadPoolExecutor, Future
from datetime import datetime
from storage.database import create_job, update_job, get_job

logger = logging.getLogger("KeryxOSINT_job_manager")

MAX_WORKERS = 4


class LocalJobManager:
    """SQLite-backed Local Job Manager replacing Celery/Redis overhead (ERR-01).

    Uses a bounded ThreadPoolExecutor(max_workers=4) and persists progress,
    current_stage, and cancel flags to SQLite with full UUIDs.
    """

    def __init__(self, max_workers: int = MAX_WORKERS):
        self.executor = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="KeryxOSINT-worker")
        self._futures: dict[str, Future] = {}
        self._lock = threading.Lock()

    def submit_job(self, task_id: str, query: str, scan_type: str, fn, *args, **kwargs) -> str:
        """Enqueues a new background investigation job in SQLite and dispatches it to the local pool."""
        create_job(task_id, query, scan_type, current_stage="scan", next_stage="deep")

        def _wrapped():
            started_monotonic = time.monotonic()
            started_iso = datetime.utcnow().isoformat() + "Z"
            update_job(
                task_id,
                state="STARTED",
                status="Executing reconnaissance...",
                started_at=started_iso
            )
            try:
                fn(*args, **kwargs)
                finished_monotonic = time.monotonic()
                finished_iso = datetime.utcnow().isoformat() + "Z"
                duration_ms = int((finished_monotonic - started_monotonic) * 1000)

                # Only mark SUCCESS if not canceled
                job_record = get_job(task_id)
                if job_record and job_record.get("state") != "REVOKED":
                    update_job(
                        task_id,
                        state="SUCCESS",
                        finished_at=finished_iso,
                        duration_ms=duration_ms
                    )
            except Exception as e:
                logger.exception(f"Job execution failed for {task_id}: {e}")
                finished_monotonic = time.monotonic()
                duration_ms = int((finished_monotonic - started_monotonic) * 1000)
                update_job(
                    task_id,
                    state="FAILURE",
                    status="Execution failed",
                    error=str(e),
                    finished_at=datetime.utcnow().isoformat() + "Z",
                    duration_ms=duration_ms
                )
            finally:
                with self._lock:
                    self._futures.pop(task_id, None)

        with self._lock:
            fut = self.executor.submit(_wrapped)
            self._futures[task_id] = fut

        return task_id

    def cancel_job(self, task_id: str) -> bool:
        """Requests cancellation of a running or pending job."""
        update_job(task_id, cancel_requested=1, state="REVOKED", status="Job canceled by user")
        with self._lock:
            fut = self._futures.get(task_id)
            if fut and not fut.done():
                fut.cancel()
                return True
        return False

    def is_cancelled(self, task_id: str) -> bool:
        job = get_job(task_id)
        return bool(job and (job.get("cancel_requested") or job.get("state") == "REVOKED"))

    def update_progress(self, task_id: str, status: str, progress: float = None, current_stage: str = None, next_stage: str = None):
        kwargs = {"status": status}
        if progress is not None:
            kwargs["progress"] = progress
        if current_stage:
            kwargs["current_stage"] = current_stage
        if next_stage:
            kwargs["next_stage"] = next_stage
        update_job(task_id, **kwargs)

    def get_job_status(self, task_id: str) -> dict | None:
        return get_job(task_id)


# Global singleton instance
job_manager = LocalJobManager()
