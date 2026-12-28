import os
import hashlib
import json
import logging
from datetime import datetime

logger = logging.getLogger("KeryxOSINT_evidence_store")

BASE_STORAGE_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "storage",
    "evidence_store"
)


def get_evidence_dir(investigation_id: str, subfolder: str = "avatars") -> str:
    """Returns absolute path to local evidence directory for an investigation."""
    clean_id = str(investigation_id).replace("..", "").replace("/", "").replace("\\", "")
    target_dir = os.path.join(BASE_STORAGE_DIR, clean_id, subfolder)
    os.makedirs(target_dir, exist_ok=True)
    return target_dir


def save_evidence_artifact(
    investigation_id: str,
    subfolder: str,
    image_bytes: bytes,
    source_platform: str,
    source_url: str,
    mime_type: str = "image/jpeg",
    exif_data: dict = None
) -> tuple[str, str, int]:
    """Saves evidence file locally with a deterministic SHA-256 filename and

    logs it into SQLite evidence_log table.
    Returns: (local_file_path, sha256_hex, file_size)
    """
    if not image_bytes:
        return "", "", 0

    sha256 = hashlib.sha256(image_bytes).hexdigest()

    # Determine extension
    ext = "jpg"
    if "png" in mime_type.lower() or image_bytes.startswith(b"\x89PNG"):
        ext = "png"
    elif "webp" in mime_type.lower() or image_bytes.startswith(b"RIFF"):
        ext = "webp"
    elif "gif" in mime_type.lower() or image_bytes.startswith(b"GIF"):
        ext = "gif"

    filename = f"{sha256}.{ext}"
    evidence_dir = get_evidence_dir(investigation_id, subfolder)
    file_path = os.path.join(evidence_dir, filename)

    try:
        with open(file_path, "wb") as f:
            f.write(image_bytes)
    except Exception as e:
        logger.warning(f"Could not write evidence file {file_path}: {e}")
        return "", "", 0

    file_size = len(image_bytes)

    # Insert into evidence_log table
    try:
        from storage.database import insert_evidence_log
        insert_evidence_log(
            investigation_id=investigation_id,
            source_platform=source_platform,
            evidence_url=source_url,
            sha256_hash=sha256,
            local_path=file_path,
            file_size=file_size,
            exif_json=json.dumps(exif_data or {})
        )
    except Exception as e:
        logger.debug(f"Could not log evidence entry to database: {e}")

    return file_path, sha256, file_size
