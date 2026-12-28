import os
from celery import Celery
from dotenv import load_dotenv

load_dotenv()

redis_url = os.getenv("REDIS_URL", "redis://127.0.0.1:6379/0")
broker_url = os.getenv("CELERY_BROKER_URL", redis_url)
backend_url = os.getenv("CELERY_RESULT_BACKEND", redis_url)
concurrency = int(os.getenv("CELERY_CONCURRENCY", "4"))

celery_app = Celery(
    "KeryxOSINT_workers",
    broker=broker_url,
    backend=backend_url,
    include=["tasks"]
)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    task_time_limit=1800,           # 30 minute maximum per scan
    task_soft_time_limit=1500,
    worker_concurrency=concurrency,
    worker_prefetch_multiplier=1,   # Fair scheduling across tasks
    result_expires=86400,           # 24 hours
)

if __name__ == "__main__":
    celery_app.start()
