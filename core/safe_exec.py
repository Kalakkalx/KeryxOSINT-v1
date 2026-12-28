"""Parser Safety & Subprocess Safety utilities (Sections 023 & 024).

Provides bounded byte/JSON parsing, non-extracting ZIP safety inspection
(zip-bomb and path-traversal checks), and constrained subprocess execution.
"""

from __future__ import annotations

import io
import json
import os
import subprocess
import zipfile
from pathlib import PureWindowsPath
from typing import Any

DEFAULT_MAX_BYTES = 5_242_880  # 5 MiB
DEFAULT_MAX_ZIP_FILES = 100
DEFAULT_MAX_ZIP_UNCOMPRESSED_BYTES = 10_485_760  # 10 MiB


def bounded_read_bytes(
    data: bytes | bytearray,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> bytes:
    """Validate that a byte payload does not exceed ``max_bytes`` and return ``bytes``."""
    if max_bytes < 0:
        raise ValueError("max_bytes must be non-negative")
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data must be bytes or bytearray")
    if len(data) > max_bytes:
        raise ValueError("Payload exceeds max_bytes limit")
    return bytes(data)


def safe_json_loads(
    raw: str | bytes,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> Any:
    """Enforce a byte-size limit before decoding JSON."""
    if max_bytes < 0:
        raise ValueError("max_bytes must be non-negative")
    if isinstance(raw, (bytes, bytearray)):
        bounded = bounded_read_bytes(raw, max_bytes=max_bytes)
        return json.loads(bounded)
    if isinstance(raw, str):
        if len(raw.encode("utf-8")) > max_bytes:
            raise ValueError("Payload exceeds max_bytes limit")
        return json.loads(raw)
    raise TypeError("raw must be str, bytes, or bytearray")


def _is_unsafe_zip_path(member_name: str) -> bool:
    """Return True if a ZIP member path is absolute, contains null bytes, or traverses."""
    if not member_name or "\x00" in member_name:
        return True
    normalized = member_name.replace("\\", "/")
    if normalized.startswith("/"):
        return True
    if PureWindowsPath(member_name).is_absolute():
        return True
    if len(member_name) >= 2 and member_name[1] == ":":
        return True
    parts = [part for part in normalized.split("/") if part not in ("", ".")]
    return ".." in parts


def inspect_zip_safety(
    zip_bytes: bytes,
    max_files: int = DEFAULT_MAX_ZIP_FILES,
    max_uncompressed_bytes: int = DEFAULT_MAX_ZIP_UNCOMPRESSED_BYTES,
) -> tuple[bool, str]:
    """Inspect ZIP headers without extracting to detect bombs, excess files, or traversal."""
    if not isinstance(zip_bytes, (bytes, bytearray)):
        return False, "zip_bytes must be bytes or bytearray"
    if max_files < 0 or max_uncompressed_bytes < 0:
        return False, "ZIP limits must be non-negative"

    try:
        with zipfile.ZipFile(io.BytesIO(zip_bytes), mode="r") as zf:
            infos = zf.infolist()
            if len(infos) > max_files:
                return (
                    False,
                    f"ZIP file count exceeds limit ({len(infos)} > {max_files})",
                )

            total_uncompressed = 0
            for info in infos:
                if _is_unsafe_zip_path(info.filename):
                    return (
                        False,
                        f"Unsafe ZIP member path detected: {info.filename!r}",
                    )
                if info.file_size < 0:
                    return (
                        False,
                        f"Invalid negative file size for {info.filename!r}",
                    )
                total_uncompressed += info.file_size
                if total_uncompressed > max_uncompressed_bytes:
                    return (
                        False,
                        "ZIP uncompressed size exceeds limit "
                        f"({total_uncompressed} > {max_uncompressed_bytes})",
                    )
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        return False, f"Invalid ZIP archive: {exc}"

    return True, "OK"


def safe_run_subprocess(
    args: list[str],
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Execute a subprocess safely with shell disabled, minimal env, and timeout."""
    if not isinstance(args, list) or not args:
        raise ValueError("args must be a non-empty list of strings")
    if not all(isinstance(arg, str) and arg != "" for arg in args):
        raise ValueError("all elements in args must be non-empty strings")
    if timeout <= 0:
        raise ValueError("timeout must be positive")

    minimal_env = {
        "PATH": os.environ.get("PATH", ""),
        "LC_ALL": "C",
    }

    try:
        proc = subprocess.run(
            args,
            shell=False,
            timeout=timeout,
            capture_output=True,
            text=True,
            env=minimal_env,
        )
        return {
            "returncode": proc.returncode,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
            "timed_out": False,
        }
    except subprocess.TimeoutExpired as exc:
        stdout = (
            exc.stdout
            if isinstance(exc.stdout, str)
            else (exc.stdout.decode("utf-8", errors="replace") if exc.stdout else "")
        )
        stderr = (
            exc.stderr
            if isinstance(exc.stderr, str)
            else (exc.stderr.decode("utf-8", errors="replace") if exc.stderr else "")
        )
        return {
            "returncode": -1,
            "stdout": stdout,
            "stderr": stderr,
            "timed_out": True,
        }
