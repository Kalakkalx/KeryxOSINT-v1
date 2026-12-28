"""Audio extraction, pluggable transcription backend, and entity extraction."""

from __future__ import annotations

import asyncio
import re
import shutil
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from recon_core.base import BaseCollector, BaseReport

try:
    import whisper  # type: ignore[import-not-found]
    HAS_WHISPER = True
except ImportError:
    whisper = None  # type: ignore[assignment]
    HAS_WHISPER = False

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_URL_RE = re.compile(r"https?://[^\s<>'\"`]+")
_HANDLE_RE = re.compile(r"(?<!\S)@([A-Za-z0-9_]{2,32})")
_PHONE_RE = re.compile(r"(?<!\w)\+?\d[\d\s().-]{7,16}\d(?!\w)")


@dataclass
class TranscriptReport(BaseReport):
    """Typed report produced by :class:`AudioTranscriptModule`."""

    media_path: str = ""
    backend: str = "mock"
    transcript_text: str = ""
    entities: dict[str, list[str]] = field(default_factory=dict)


class TranscriberBackend(ABC):
    """Abstract transcription backend interface."""

    name: str = "transcriber"

    @abstractmethod
    async def transcribe(self, audio_path: Path) -> str:
        """Return transcribed text for *audio_path*."""


class MockTranscriberBackend(TranscriberBackend):
    """Deterministic fallback transcriber when Whisper/audio input is absent."""

    name = "mock_transcriber"

    def __init__(self, sample_text: str | None = None) -> None:
        self.sample_text = sample_text or (
            "Contact security@example.org or @osint_analyst via https://example.org/briefing."
        )

    async def transcribe(self, audio_path: Path) -> str:
        return self.sample_text


class WhisperTranscriberBackend(TranscriberBackend):
    """Optional ``openai-whisper`` backend isolated behind ``ImportError`` guard."""

    name = "whisper"

    def __init__(self, model_name: str = "base") -> None:
        self.model_name = model_name

    async def transcribe(self, audio_path: Path) -> str:
        if not HAS_WHISPER or whisper is None:
            raise RuntimeError("Optional package 'whisper' is not installed.")
        if not audio_path.exists():
            raise FileNotFoundError(f"Audio file not found: {audio_path}")

        def _run() -> str:
            model = whisper.load_model(self.model_name)
            result = model.transcribe(str(audio_path))
            return str(result.get("text", "")).strip()

        return await asyncio.to_thread(_run)


def extract_entities(text: str) -> dict[str, list[str]]:
    """Extract basic OSINT indicators (emails, URLs, handles, phones) from transcript text."""
    return {
        "emails": sorted(set(_EMAIL_RE.findall(text))),
        "urls": sorted(set(_URL_RE.findall(text))),
        "handles": sorted(set(_HANDLE_RE.findall(text))),
        "phones": sorted({p.strip() for p in _PHONE_RE.findall(text)}),
    }


async def _prepare_audio_input(source_path: Path) -> tuple[Path, bool]:
    """Extract WAV audio via ffmpeg if *source_path* is a video file and ffmpeg exists."""
    video_exts = {".mp4", ".mov", ".mkv", ".webm", ".avi"}
    if source_path.suffix.lower() not in video_exts or not source_path.exists():
        return source_path, False

    ffmpeg_bin = shutil.which("ffmpeg")
    if not ffmpeg_bin:
        return source_path, False

    wav_path = source_path.with_suffix(".extracted.wav")
    proc = await asyncio.create_subprocess_exec(
        ffmpeg_bin,
        "-y",
        "-i",
        str(source_path),
        "-vn",
        "-acodec",
        "pcm_s16le",
        "-ar",
        "16000",
        str(wav_path),
        stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.DEVNULL,
    )
    await proc.wait()
    if proc.returncode == 0 and wav_path.exists():
        return wav_path, True
    return source_path, False


class AudioTranscriptModule(BaseCollector):
    """Wraps audio extraction, pluggable transcription, and entity extraction."""

    name = "audio_transcript"

    def __init__(
        self,
        proxy_pool,
        http_client=None,
        transcriber: TranscriberBackend | None = None,
    ) -> None:
        super().__init__(proxy_pool, http_client)
        self.transcriber = transcriber or (
            WhisperTranscriberBackend() if HAS_WHISPER else MockTranscriberBackend()
        )

    async def collect(self, target: str | Path, **kwargs: Any) -> TranscriptReport:
        media_path = Path(str(target))
        extracted_path = media_path
        cleanup_extracted = False

        try:
            extracted_path, cleanup_extracted = await _prepare_audio_input(media_path)
            backend_used = self.transcriber.name
            try:
                text = await self.transcriber.transcribe(extracted_path)
            except (FileNotFoundError, RuntimeError):
                # Graceful fallback to mock stub if local file or whisper is unavailable.
                fallback = MockTranscriberBackend()
                backend_used = f"{fallback.name}_fallback"
                text = await fallback.transcribe(extracted_path)

            return TranscriptReport(
                collector=self.name,
                target=str(media_path),
                ok=True,
                media_path=str(media_path),
                backend=backend_used,
                transcript_text=text,
                entities=extract_entities(text),
                metadata={"has_whisper": HAS_WHISPER},
            )
        except Exception as exc:
            return TranscriptReport(
                collector=self.name,
                target=str(media_path),
                ok=False,
                error=f"{type(exc).__name__}: {exc}",
                media_path=str(media_path),
            )
        finally:
            if cleanup_extracted and extracted_path.exists():
                try:
                    extracted_path.unlink()
                except OSError:
                    pass
