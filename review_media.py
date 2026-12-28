"""Review a local MP4, MOV, WebM, MKV or saved HTML page without crawling."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import wave
from tempfile import TemporaryDirectory
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup

from core.net_safety import validate_outbound_url
from core.safe_exec import safe_run_subprocess
from modules.images.dhash import compute_dhash


def page_references(html: bytes, source_url: str) -> dict:
    if not validate_outbound_url(source_url)[0]:
        raise ValueError("Supply the original public page URL with --source-url")
    page = BeautifulSoup(html, "html.parser")
    icons, links = [], []
    for tag in page.find_all(["a", "link"], href=True):
        try:
            url = urljoin(source_url, tag["href"]).split("#", 1)[0]
            if not validate_outbound_url(url)[0]:
                continue
            path = urlsplit(url).path
        except ValueError:
            continue
        if tag.name == "link":
            rel = {word.lower() for word in tag.get("rel", [])}
            if rel & {"icon", "apple-touch-icon", "mask-icon"} and url not in icons:
                icons.append(url)
        elif re.search(r"/(?:p|notes|gq|q)/[^/]+", path, re.I) and url not in links:
            links.append(url)
    return {"page": source_url, "declared_site_icons": icons, "unverified_links": links}


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def audio_summary(wav: Path, metadata: str) -> dict:
    """Find quiet intervals in a mono WAV. Audio activity alone cannot identify speech."""
    with wave.open(str(wav), "rb") as stream:
        duration = stream.getnframes() / stream.getframerate()
    intervals = []
    start = None
    for kind, seconds in re.findall(r"lavfi\.silence_(start|end)=([0-9.eE+-]+)", metadata):
        value = min(duration, max(0.0, float(seconds)))
        if kind == "start":
            start = value
        elif start is not None:
            intervals.append((start, value))
            start = None
    if start is not None:
        intervals.append((start, duration))
    return {
        "duration_seconds": round(duration, 4),
        "threshold_db": -40,
        "minimum_silence_seconds": 0.5,
        "quiet_intervals_seconds": intervals,
        "active_seconds": round(max(0, duration - sum(b - a for a, b in intervals)), 4),
    }


def review_video(source: Path, destination: Path, audio: bool = False) -> dict:
    import imageio_ffmpeg

    formats = {".mov": "mov", ".mp4": "mov", ".webm": "matroska", ".mkv": "matroska"}
    demuxer = formats.get(source.suffix.lower())
    if not demuxer or not source.is_file():
        raise ValueError("Expected a local MP4, MOV, WebM or MKV video")
    if destination.exists():
        raise FileExistsError("Choose a new output directory")
    before = digest(source)
    with TemporaryDirectory(dir=destination.parent) as staging:
        folder = Path(staging) / "review"
        folder.mkdir()
        thumb = folder / "thumbnail.png"
        args = [
            imageio_ffmpeg.get_ffmpeg_exe(), "-nostdin", "-v", "error", "-n",
            "-protocol_whitelist", "file", "-threads", "2", "-f", demuxer, "-i", str(source.resolve()),
            "-map", "0:v:0", "-frames:v", "1", "-vf", "scale=640:640:force_original_aspect_ratio=decrease",
            "-map_metadata", "-1", str(thumb),
        ]
        if audio:
            args.extend([
                "-map", "0:a:0", "-vn", "-map_metadata", "-1",
                "-af", "aformat=sample_rates=16000:channel_layouts=mono,asetpts=N/SR/TB,"
                       "silencedetect=noise=-40dB:d=0.5,ametadata=print:file=-",
                "-c:a", "pcm_s16le", str(folder / "audio.wav"),
            ])
        result = safe_run_subprocess(args, timeout=120)
        if result["timed_out"]:
            raise ValueError("Video processing timed out")
        if result["returncode"] or not thumb.is_file():
            raise ValueError(result["stderr"][:500] or "No video frame available")
        if digest(source) != before:
            raise ValueError("Source changed during processing")
        frame_hash = compute_dhash(thumb.read_bytes())
        if not frame_hash:
            raise ValueError("Could not hash thumbnail")
        report = {
            "source": source.name, "source_sha256": before,
            "thumbnail_dhash": frame_hash,
            "outputs_sha256": {p.name: digest(p) for p in folder.iterdir()},
        }
        if audio:
            report["audio"] = audio_summary(folder / "audio.wav", result["stdout"])
        (folder / "manifest.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
        folder.rename(destination)
    return report


def verify_review(source: Path, folder: Path) -> dict:
    """Verify known derivative filenames only, without opening paths supplied by the manifest."""
    manifest = folder / "manifest.json"
    if manifest.is_symlink() or manifest.stat().st_size > 8 * 1024 * 1024:
        raise ValueError("Invalid media manifest")
    report = json.loads(manifest.read_text(encoding="utf-8"))
    if not isinstance(report, dict) or digest(source) != report.get("source_sha256"):
        raise ValueError("Source checksum mismatch")
    outputs = report.get("outputs_sha256")
    if not isinstance(outputs, dict) or set(outputs) not in ({"thumbnail.png"}, {"thumbnail.png", "audio.wav"}):
        raise ValueError("Unexpected media manifest entries")
    if "audio" in report and "audio.wav" not in outputs:
        raise ValueError("Missing audio checksum")
    for name, expected in outputs.items():
        path = folder / name
        if path.is_symlink() or not path.is_file() or digest(path) != expected:
            raise ValueError(f"Missing or changed derivative {name}")
    if compute_dhash((folder / "thumbnail.png").read_bytes()) != report.get("thumbnail_dhash"):
        raise ValueError("Thumbnail perceptual hash mismatch")
    return {"source": source.name, "verified_files": sorted(outputs), "checksums_match": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--output", type=Path, help="New folder for video derivatives")
    parser.add_argument("--verify", type=Path, help="Check a previously generated media folder")
    parser.add_argument("--audio", action="store_true", help="Also extract the first audio track to WAV")
    parser.add_argument("--source-url", help="Original URL for resolving links in saved HTML")
    args = parser.parse_args()
    try:
        if args.verify:
            if args.audio or args.output or args.source_url:
                parser.error("Use --verify with only the original video and review directory")
            report = verify_review(args.source, args.verify)
        elif args.source.suffix.lower() in {".htm", ".html"}:
            if args.audio or args.output or not args.source_url:
                parser.error("Saved pages require --source-url and print JSON to stdout")
            if args.source.stat().st_size > 5 * 1024 * 1024:
                parser.error("Saved HTML exceeds 5 MiB")
            html = args.source.read_bytes()
            report = page_references(html, args.source_url)
            report["source_sha256"] = hashlib.sha256(html).hexdigest()
        else:
            if not args.output or args.source_url:
                parser.error("Video requires --output and a local input file")
            report = review_video(args.source, args.output, args.audio)
    except (OSError, ValueError, ImportError, RuntimeError) as error:
        parser.error(str(error))
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
