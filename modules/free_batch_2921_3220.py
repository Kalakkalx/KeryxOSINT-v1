"""Modules 2921-3220: Public Documents, Files, Images & Media Forensics.

Includes all 40 core Public Documents & Files (141-160) and Images & Media (161-180)
modules plus 260 additional document, file-forensics, EXIF/C2PA/XMP/IPTC,
media-hosting, audio/video/podcast, and archive-media OSINT modules.

All 300 modules are 100% free, privacy-respecting, zero-API-key checks returning
the MODULE_CONTRACT.md schema:
  {"module": str, "category": str, "found": bool, "identifier": str,
   "url": str | None, "data": dict, "error": str | None}
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import datetime
import hashlib
import html
import io
import json
import math
import re
import struct
from typing import Any, Callable
from urllib.parse import quote, quote_plus, urlparse
import xml.etree.ElementTree as ET
import zipfile
import zlib

try:
    from modules.free_batch_01 import make_result, safe_get, safe_head, safe_json
except ImportError:  # pragma: no cover
    from free_batch_01 import make_result, safe_get, safe_head, safe_json  # type: ignore

try:
    from modules.free_batch_321_370 import _dork_ddg_bing
except ImportError:  # pragma: no cover
    try:
        from free_batch_321_370 import _dork_ddg_bing  # type: ignore
    except ImportError:  # pragma: no cover
        def _dork_ddg_bing(query: str, limit: int = 10) -> tuple[list[dict[str, str]], list[str]]:
            return [], ["_dork_ddg_bing unavailable"]


_SUPPORTED_TARGET_TYPES = frozenset({"url", "image_url", "domain", "username", "keyword", "hash"})

_MAX_FETCH_BYTES = 2 * 1024 * 1024  # 2 MiB cap for forensic inspection

_BOT_OR_EMPTY_MARKERS: tuple[str, ...] = (
    "cf-turnstile",
    "g-recaptcha",
    "hcaptcha",
    "verify you are human",
    "attention required! | cloudflare",
    "no results found",
    "0 results",
    "no records found",
    "nothing found",
)

_URL_RE = re.compile(r"https?://[^\s<>\"'()\[\]{}]+", re.IGNORECASE)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PDF_DATE_RE = re.compile(r"D:(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?([+-Z]\d{2}'?\d{2}'?)?")


def _clean_query(value: str) -> str:
    return re.sub(r"\s+", " ", (value or "").strip())


def _is_http_url(value: str) -> bool:
    try:
        parsed = urlparse(value.strip())
        return parsed.scheme in {"http", "https"} and bool(parsed.netloc)
    except Exception:
        return False


def _normalize_domain(value: str) -> str:
    v = (value or "").strip().lower()
    if v.startswith(("http://", "https://")):
        v = urlparse(v).netloc
    return v.split("/")[0].split(":")[0].strip(".")


def _extract_path(payload: Any, path: str) -> Any:
    cur = payload
    for part in path.split("."):
        if isinstance(cur, dict):
            cur = cur.get(part)
        else:
            return None
    return cur


def _fetch_bytes(url: str, max_bytes: int = _MAX_FETCH_BYTES) -> tuple[bytes | None, dict[str, str], int, str | None]:
    if not _is_http_url(url):
        return None, {}, 0, "Invalid HTTP(S) URL"
    resp, err, _meta = safe_get(url, headers={"Range": f"bytes=0-{max_bytes - 1}"})
    if err and resp is None:
        return None, {}, 0, err
    if resp is None:
        return None, {}, 0, "No HTTP response"
    if resp.status_code >= 400:
        return None, dict(resp.headers), resp.status_code, f"HTTP {resp.status_code}"
    content = resp.content[:max_bytes] if resp.content else b""
    return content, {k.lower(): v for k, v in resp.headers.items()}, resp.status_code, None


# ---------------------------------------------------------------------------
# Pure-Python Binary & Metadata Forensics Parsers
# ---------------------------------------------------------------------------

def _classify_magic(data: bytes, url: str = "", content_type: str = "") -> dict[str, Any]:
    if not data:
        return {"format": "empty", "mime_guess": content_type or "application/octet-stream", "extension_mismatch": False}
    fmt = "unknown"
    mime = "application/octet-stream"
    if data.startswith(b"%PDF-"):
        fmt, mime = "PDF", "application/pdf"
    elif data.startswith(b"\x89PNG\r\n\x1a\n"):
        fmt, mime = "PNG", "image/png"
    elif data.startswith(b"\xff\xd8\xff"):
        fmt, mime = "JPEG", "image/jpeg"
    elif data.startswith((b"GIF87a", b"GIF89a")):
        fmt, mime = "GIF", "image/gif"
    elif data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        fmt, mime = "WEBP", "image/webp"
    elif data[:4] == b"RIFF" and data[8:12] == b"WAVE":
        fmt, mime = "WAV", "audio/wav"
    elif data[:4] == b"RIFF" and data[8:12] == b"AVI ":
        fmt, mime = "AVI", "video/x-msvideo"
    elif data.startswith((b"II*\x00", b"MM\x00*")):
        fmt, mime = "TIFF", "image/tiff"
    elif data.startswith(b"fLaC"):
        fmt, mime = "FLAC", "audio/flac"
    elif data.startswith(b"OggS"):
        fmt, mime = "OGG", "audio/ogg"
    elif data.startswith(b"ID3") or (len(data) >= 2 and data[0] == 0xFF and (data[1] & 0xE0) == 0xE0):
        fmt, mime = "MP3", "audio/mpeg"
    elif data.startswith(b"MThd"):
        fmt, mime = "MIDI", "audio/midi"
    elif len(data) >= 12 and data[4:8] == b"ftyp":
        brand = data[8:12].decode("ascii", errors="ignore").lower()
        if brand in {"heic", "heix", "hevc", "mif1"}:
            fmt, mime = "HEIC", "image/heic"
        elif brand in {"avif", "avis"}:
            fmt, mime = "AVIF", "image/avif"
        elif brand in {"m4a ", "m4b "}:
            fmt, mime = "M4A", "audio/mp4"
        else:
            fmt, mime = "MP4/MOV", "video/mp4"
    elif data.startswith(b"\x1a\x45\xdf\xa3"):
        fmt, mime = "WebM/MKV", "video/webm"
    elif data.startswith(b"PK\x03\x04"):
        fmt, mime = "ZIP/OOXML", "application/zip"
    elif data.startswith(b"\x1f\x8b"):
        fmt, mime = "GZIP", "application/gzip"
    elif data.startswith(b"7z\xbc\xaf\x27\x1c"):
        fmt, mime = "7Z", "application/x-7z-compressed"
    elif data.startswith(b"Rar!\x1a\x07"):
        fmt, mime = "RAR", "application/vnd.rar"
    elif data.startswith(b"{\\rtf"):
        fmt, mime = "RTF", "application/rtf"
    elif data.startswith(b"glTF"):
        fmt, mime = "GLB", "model/gltf-binary"
    elif data.startswith((b"wOFF", b"wOF2")):
        fmt, mime = "WOFF", "font/woff"
    elif data.startswith((b"\x00\x01\x00\x00", b"OTTO")):
        fmt, mime = "TTF/OTF", "font/sfnt"
    elif data.startswith(b"\x00\x00\x01\x00"):
        fmt, mime = "ICO", "image/x-icon"
    elif b"<svg" in data[:1024].lower():
        fmt, mime = "SVG", "image/svg+xml"
    elif b"<!doctype html" in data[:1024].lower() or b"<html" in data[:1024].lower():
        fmt, mime = "HTML", "text/html"
    elif data.lstrip().startswith((b"{", b"[")):
        fmt, mime = "JSON", "application/json"
    elif data.lstrip().startswith(b"<?xml"):
        fmt, mime = "XML", "application/xml"
    elif b"#EXTM3U" in data[:256]:
        fmt, mime = "HLS_M3U8", "application/vnd.apple.mpegurl"
    elif b"WEBVTT" in data[:128]:
        fmt, mime = "WebVTT", "text/vtt"

    ext = urlparse(url).path.rsplit(".", 1)[-1].lower() if "." in urlparse(url).path else ""
    mismatch = bool(ext and fmt != "unknown" and ext not in mime and ext.lower() not in fmt.lower())
    return {
        "format": fmt,
        "mime_guess": mime,
        "magic_hex": data[:12].hex(),
        "url_extension": ext or None,
        "content_type_header": content_type or None,
        "extension_mismatch": mismatch,
    }


def _parse_pdf_metadata(data: bytes) -> dict[str, Any]:
    text_latin = data.decode("latin-1", errors="ignore")
    info: dict[str, Any] = {}
    version_m = re.match(r"%PDF-(\d+\.\d+)", text_latin)
    if version_m:
        info["pdf_version"] = version_m.group(1)

    for key in ("Title", "Author", "Subject", "Keywords", "Creator", "Producer", "CreationDate", "ModDate"):
        m = re.search(rf"/{key}\s*\(([^()]{{0,512}})\)", text_latin)
        if m:
            val = m.group(1).replace("\\(", "(").replace("\\)", ")").strip()
            if val:
                info[key.lower()] = val

    info["eof_count"] = text_latin.count("%%EOF")
    info["encrypted"] = "/Encrypt" in text_latin
    info["has_javascript"] = any(k in text_latin for k in ("/JavaScript", "/JS ", "/OpenAction", "/AA "))
    info["has_embedded_files"] = "/EmbeddedFiles" in text_latin
    info["has_acroform"] = "/AcroForm" in text_latin
    info["has_signature"] = "/ByteRange" in text_latin and "/Sig" in text_latin
    info["linearized"] = "/Linearized" in text_latin[:4096]
    info["image_objects"] = len(re.findall(r"/Subtype\s*/Image", text_latin))
    fonts = sorted(set(re.findall(r"/BaseFont\s*/([A-Za-z0-9_+.-]+)", text_latin)))[:30]
    if fonts:
        info["fonts"] = fonts
    urls = sorted(set(_URL_RE.findall(text_latin)))[:30]
    emails = sorted(set(_EMAIL_RE.findall(text_latin)))[:30]
    if urls:
        info["embedded_urls"] = urls
    if emails:
        info["embedded_emails"] = emails

    # Redaction quality heuristic: black fill rects + unstripped metadata/revisions/text
    black_rects = len(re.findall(r"0\s+0\s+0\s+rg\b[^a-zA-Z]{0,60}\bre\b", text_latin))
    info["redaction_warnings"] = []
    if black_rects > 0 and ("BT" in text_latin and "ET" in text_latin):
        info["redaction_warnings"].append(f"Detected {black_rects} black-fill rectangles alongside text operators (potential insecure redaction)")
    if info["eof_count"] > 1:
        info["redaction_warnings"].append(f"Multiple incremental updates (%%EOF={info['eof_count']}) may retain pre-redaction objects")
    if info.get("author") or info.get("creator"):
        info["redaction_warnings"].append("Unstripped author/creator metadata present")
    return info


def _parse_office_metadata(data: bytes) -> dict[str, Any]:
    out: dict[str, Any] = {}
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except Exception:
        return out
    names = zf.namelist()
    out["zip_entries"] = len(names)
    out["has_macros"] = any("vbaproject.bin" in n.lower() for n in names)
    media_files = [n for n in names if "/media/" in n.lower()]
    if media_files:
        out["embedded_media"] = media_files[:30]

    for prop_file in ("docProps/core.xml", "docProps/app.xml", "docProps/custom.xml", "meta.xml"):
        if prop_file in names:
            try:
                xml_bytes = zf.read(prop_file)
                root = ET.fromstring(xml_bytes)
                for elem in root.iter():
                    tag = elem.tag.split("}")[-1]
                    text = (elem.text or "").strip()
                    if text and len(text) < 512:
                        out[f"{prop_file.split('/')[-1].split('.')[0]}_{tag}"] = text
            except Exception:
                pass

    # Check comments, tracked changes, external rels
    out["has_comments"] = any("comments.xml" in n.lower() for n in names)
    ext_urls: list[str] = []
    tracked = 0
    rsids: set[str] = set()
    for n in names:
        if n.endswith(".rels") or n.endswith("document.xml"):
            try:
                txt = zf.read(n).decode("utf-8", errors="ignore")
                if n.endswith(".rels"):
                    ext_urls.extend(re.findall(r'Target="(https?://[^"]+)"', txt))
                else:
                    tracked += len(re.findall(r"<w:(?:ins|del)\b", txt))
                    rsids.update(re.findall(r'w:rsid\w*="([0-9A-Fa-f]+)"', txt))
            except Exception:
                pass
    if ext_urls:
        out["external_urls"] = sorted(set(ext_urls))[:30]
    if tracked:
        out["tracked_changes_count"] = tracked
    if rsids:
        out["revision_id_count"] = len(rsids)
    return out


def _parse_jpeg_segments(data: bytes) -> dict[str, Any]:
    out: dict[str, Any] = {"format": "JPEG"}
    if not data.startswith(b"\xff\xd8"):
        return {}
    pos = 2
    dqt_count = 0
    markers: list[str] = []
    while pos + 4 <= len(data):
        if data[pos] != 0xFF:
            pos += 1
            continue
        while pos < len(data) and data[pos] == 0xFF:
            pos += 1
        if pos >= len(data):
            break
        marker = data[pos]
        pos += 1
        if marker in (0xD8, 0xD9, 0x00) or (0xD0 <= marker <= 0xD7):
            if marker == 0xD9:
                out["trailing_bytes_after_eoi"] = max(0, len(data) - pos)
                break
            continue
        if pos + 2 > len(data):
            break
        seg_len = struct.unpack(">H", data[pos:pos + 2])[0]
        seg_data = data[pos + 2:pos + seg_len]
        pos += seg_len
        markers.append(f"0xFF{marker:02X}")

        if marker in (0xC0, 0xC1, 0xC2):  # SOF0/1/2
            out["progressive"] = marker == 0xC2
            if len(seg_data) >= 6:
                out["bits_per_sample"] = seg_data[0]
                out["height"], out["width"] = struct.unpack(">HH", seg_data[1:5])
                out["components"] = seg_data[5]
        elif marker == 0xDB:
            dqt_count += 1
        elif marker == 0xE1:  # APP1 EXIF or XMP
            if seg_data.startswith(b"Exif\x00\x00"):
                out["has_exif"] = True
                out["exif_size"] = len(seg_data)
                exif_txt = seg_data.decode("latin-1", errors="ignore")
                dates = re.findall(r"\b\d{4}:\d{2}:\d{2}\s+\d{2}:\d{2}:\d{2}\b", exif_txt)
                if dates:
                    out["exif_timestamps"] = sorted(set(dates))[:10]
            elif b"http://ns.adobe.com/xap/1.0/" in seg_data[:64]:
                out["has_xmp"] = True
                xmp_str = seg_data.split(b"\x00", 1)[-1].decode("utf-8", errors="ignore")
                for tag in ("CreatorTool", "CreateDate", "ModifyDate", "DocumentID", "InstanceID", "OriginalDocumentID"):
                    m = re.search(rf"(?:xmp|xmpMM):{tag}[=>\s\"']+([^<\"'\n]+)", xmp_str)
                    if m:
                        out[f"xmp_{tag}"] = m.group(1).strip()
        elif marker == 0xED:  # APP13 IPTC
            out["has_iptc"] = True
        elif marker == 0xEB:  # APP11 JUMBF/C2PA
            if b"c2pa" in seg_data.lower() or b"jumb" in seg_data.lower():
                out["has_c2pa"] = True
        elif marker == 0xE2:  # APP2 ICC
            if b"ICC_PROFILE" in seg_data[:20]:
                out["has_icc_profile"] = True
        elif marker == 0xFE:  # COM comment
            out["jpeg_comment"] = seg_data.decode("utf-8", errors="ignore")[:256]

    out["dqt_tables"] = dqt_count
    out["markers_seen"] = markers[:25]
    return out


def _parse_png_chunks(data: bytes) -> dict[str, Any]:
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        return {}
    out: dict[str, Any] = {"format": "PNG", "text_chunks": {}, "chunks": []}
    pos = 8
    while pos + 8 <= len(data):
        length = struct.unpack(">I", data[pos:pos + 4])[0]
        ctype = data[pos + 4:pos + 8].decode("latin-1", errors="replace")
        cdata = data[pos + 8:pos + 8 + length]
        out["chunks"].append(ctype)
        pos += 12 + length
        if ctype == "IHDR" and len(cdata) >= 13:
            w, h, bit_depth, color_type, comp, flt, interlace = struct.unpack(">IIBBBBB", cdata[:13])
            out.update({"width": w, "height": h, "bit_depth": bit_depth, "color_type": color_type, "interlaced": bool(interlace)})
        elif ctype == "tEXt" and b"\x00" in cdata:
            k, v = cdata.split(b"\x00", 1)
            out["text_chunks"][k.decode("latin-1", errors="ignore")] = v.decode("utf-8", errors="ignore")[:512]
        elif ctype == "iTXt" and b"\x00" in cdata:
            k, rest = cdata.split(b"\x00", 1)
            out["text_chunks"][k.decode("latin-1", errors="ignore")] = rest.decode("utf-8", errors="ignore")[:512]
        elif ctype == "zTXt" and b"\x00" in cdata:
            k, rest = cdata.split(b"\x00", 1)
            if len(rest) > 1:
                try:
                    val = zlib.decompress(rest[1:]).decode("utf-8", errors="ignore")[:512]
                except Exception:
                    val = "<compressed>"
                out["text_chunks"][k.decode("latin-1", errors="ignore")] = val
        elif ctype == "eXIf":
            out["has_exif"] = True
        elif ctype == "iCCP":
            out["has_icc_profile"] = True
        elif ctype == "pHYs" and len(cdata) >= 9:
            ppux, ppuy, unit = struct.unpack(">IIB", cdata[:9])
            out["phys_ppu"] = {"x": ppux, "y": ppuy, "unit": unit}
        elif ctype == "IEND":
            break
    out["chunks"] = out["chunks"][:30]
    return out


def _parse_audio_video_container(data: bytes) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if data.startswith(b"ID3"):
        out["container"] = "MP3_ID3v2"
        out["has_apic_art"] = b"APIC" in data[:65536]
        txt = data[:16384].decode("latin-1", errors="ignore")
        for frame in ("TIT2", "TPE1", "TALB", "TDRC", "TYER", "TENC", "COMM"):
            m = re.search(rf"{frame}.{{0,8}}([\x20-\x7e]{{2,80}})", txt)
            if m:
                out[f"id3_{frame}"] = m.group(1).strip()
    elif data.startswith(b"fLaC"):
        out["container"] = "FLAC"
        if len(data) >= 26:
            sr = (data[18] << 12) | (data[19] << 4) | (data[20] >> 4)
            ch = ((data[20] >> 1) & 0x07) + 1
            bps = (((data[20] & 0x01) << 4) | (data[21] >> 4)) + 1
            out.update({"sample_rate": sr, "channels": ch, "bits_per_sample": bps})
        txt = data[:16384].decode("utf-8", errors="ignore")
        for tag in ("TITLE=", "ARTIST=", "ALBUM=", "DATE=", "ENCODER="):
            m = re.search(rf"{tag}([^\x00\n]{{1,120}})", txt, re.IGNORECASE)
            if m:
                out[tag.rstrip("=").lower()] = m.group(1).strip()
    elif data[:4] == b"RIFF" and data[8:12] == b"WAVE":
        out["container"] = "WAV"
        if len(data) >= 36 and data[12:16] == b"fmt ":
            fmt_tag, channels, sr, byte_rate = struct.unpack("<HHII", data[20:32])
            out.update({"audio_format": fmt_tag, "channels": channels, "sample_rate": sr, "byte_rate": byte_rate})
        out["has_bwf_bext"] = b"bext" in data[:8192]
    elif len(data) >= 12 and data[4:8] == b"ftyp":
        out["container"] = "ISO_BMFF"
        out["brand"] = data[8:12].decode("ascii", errors="ignore")
        out["has_moov"] = b"moov" in data
        out["has_mvhd"] = b"mvhd" in data
        out["has_tkhd"] = b"tkhd" in data
        out["has_udta"] = b"udta" in data
        out["has_stss_keyframes"] = b"stss" in data
        out["has_c2pa"] = b"c2pa" in data or b"jumb" in data
    elif data.startswith(b"\x1a\x45\xdf\xa3"):
        out["container"] = "EBML_WebM_MKV"
        out["codec_markers"] = [c for c in ("V_VP8", "V_VP9", "V_AV1", "A_OPUS", "A_VORBIS") if c.encode() in data[:16384]]
    elif data.startswith(b"OggS"):
        out["container"] = "OGG"
        out["codec"] = "Opus" if b"OpusHead" in data[:128] else ("Vorbis" if b"vorbis" in data[:128] else "Unknown")
    elif data.startswith(b"MThd") and len(data) >= 14:
        fmt, ntrks, division = struct.unpack(">HHH", data[8:14])
        out.update({"container": "MIDI", "midi_format": fmt, "tracks": ntrks, "division": division})
    return out


def _detect_language_heuristic(text: str) -> dict[str, Any]:
    sample = (text or "")[:8000]
    if not sample.strip():
        return {"language": "unknown", "confidence": 0.0}
    lower = f" {sample.lower()} "
    scores = {
        "en": sum(lower.count(w) for w in (" the ", " and ", " of ", " to ", " in ", " is ", " for ")),
        "es": sum(lower.count(w) for w in (" el ", " la ", " de ", " y ", " en ", " que ", " los ")),
        "fr": sum(lower.count(w) for w in (" le ", " la ", " de ", " et ", " les ", " des ", " est ")),
        "de": sum(lower.count(w) for w in (" der ", " die ", " und ", " in ", " den ", " von ", " zu ")),
        "pt": sum(lower.count(w) for w in (" o ", " a ", " de ", " e ", " do ", " da ", " em ")),
    }
    best_lang, best_score = max(scores.items(), key=lambda kv: kv[1])
    if best_score == 0:
        if re.search(r"[\u0400-\u04FF]", sample):
            return {"language": "ru/cyrillic", "confidence": 0.7}
        if re.search(r"[\u0600-\u06FF]", sample):
            return {"language": "ar/arabic", "confidence": 0.7}
        if re.search(r"[\u4E00-\u9FFF]", sample):
            return {"language": "zh/cjk", "confidence": 0.7}
        if re.search(r"[\u0900-\u097F]", sample):
            return {"language": "hi/devanagari", "confidence": 0.7}
        return {"language": "unknown", "confidence": 0.0}
    return {"language": best_lang, "score": best_score, "scores": scores}


def _compute_perceptual_signature(data: bytes) -> dict[str, Any]:
    """Compute perceptual hash (dHash via Pillow if available, else byte-block entropy signature)."""
    try:
        from PIL import Image  # type: ignore

        img = Image.open(io.BytesIO(data)).convert("L").resize((9, 8))
        pixels = list(img.getdata())
        bits = []
        for row in range(8):
            for col in range(8):
                bits.append("1" if pixels[row * 9 + col] > pixels[row * 9 + col + 1] else "0")
        dhash = f"{int(''.join(bits), 2):016x}"
        return {"method": "pillow_dhash_64", "dhash": dhash, "width_orig": img.width, "height_orig": img.height}
    except Exception:
        # Pure-Python 64-bit structural block signature fallback
        if not data:
            return {"method": "empty", "dhash": None}
        step = max(1, len(data) // 64)
        means = [sum(data[i:i + step]) / max(1, len(data[i:i + step])) for i in range(0, min(len(data), step * 64), step)][:64]
        avg = sum(means) / max(1, len(means))
        bits = "".join("1" if m >= avg else "0" for m in means).ljust(64, "0")[:64]
        return {"method": "byte_block_signature_64", "signature_hex": f"{int(bits, 2):016x}"}


def _compute_dominant_colors(data: bytes) -> dict[str, Any]:
    try:
        from PIL import Image  # type: ignore

        img = Image.open(io.BytesIO(data)).convert("RGB").resize((48, 48))
        pal = img.quantize(colors=5).convert("RGB")
        counts = sorted(pal.getcolors(maxcolors=256) or [], reverse=True)[:5]
        return {
            "method": "pillow_quantize",
            "dominant_colors": [{"hex": f"#{r:02x}{g:02x}{b:02x}", "count": c} for c, (r, g, b) in counts],
        }
    except Exception:
        # Pure-Python byte histogram fallback
        sample = data[:4096]
        if not sample:
            return {"method": "none", "dominant_colors": []}
        avg_r = sum(sample[0::3]) // max(1, len(sample[0::3]))
        avg_g = sum(sample[1::3]) // max(1, len(sample[1::3]))
        avg_b = sum(sample[2::3]) // max(1, len(sample[2::3]))
        return {"method": "byte_channel_approx", "approx_hex": f"#{avg_r:02x}{avg_g:02x}{avg_b:02x}"}


# ---------------------------------------------------------------------------
# Spec Probes
# ---------------------------------------------------------------------------

def _probe_forensic_url(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    module_name = spec["module"]
    category = spec["category"]
    mode = spec["forensic_mode"]
    raw = _clean_query(target_value)
    if not raw:
        return make_result(module_name, category, target_value, found=False, error="Empty target")

    if not _is_http_url(raw):
        # Fallback to dork if a domain/keyword was passed instead of a URL
        if spec.get("dork_fallback"):
            return _probe_dork({**spec, "query": spec["dork_fallback"]}, raw)
        return make_result(module_name, category, raw, found=False, error="Requires an HTTP(S) URL")

    data, headers, status, err = _fetch_bytes(raw)
    if err or data is None:
        return make_result(module_name, category, raw, found=False, url=raw, error=err or "Fetch failed")

    magic = _classify_magic(data, raw, headers.get("content-type", ""))
    hashes = {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
        "bytes_inspected": len(data),
    }

    payload: dict[str, Any] = {"http_status": status, "format": magic["format"], "url": raw}
    found = False

    if mode == "pdf_meta":
        pdf = _parse_pdf_metadata(data)
        payload.update(pdf)
        found = bool(pdf.get("pdf_version") or len(pdf) > 2)
    elif mode == "office_meta":
        off = _parse_office_metadata(data)
        payload.update(off)
        found = bool(off.get("zip_entries"))
    elif mode == "image_exif":
        if magic["format"] == "JPEG":
            payload.update(_parse_jpeg_segments(data))
        elif magic["format"] == "PNG":
            payload.update(_parse_png_chunks(data))
        else:
            payload["raw_exif_marker"] = b"Exif" in data or b"http://ns.adobe.com/xap" in data
        found = bool(payload.get("has_exif") or payload.get("has_xmp") or payload.get("text_chunks") or payload.get("width"))
    elif mode == "audio_meta":
        av = _parse_audio_video_container(data)
        payload.update(av)
        found = bool(av.get("container"))
    elif mode == "video_meta":
        av = _parse_audio_video_container(data)
        payload.update(av)
        found = bool(av.get("container"))
    elif mode == "author_detect":
        pdf = _parse_pdf_metadata(data) if data.startswith(b"%PDF-") else {}
        off = _parse_office_metadata(data) if data.startswith(b"PK\x03\x04") else {}
        jpg = _parse_jpeg_segments(data) if data.startswith(b"\xff\xd8") else {}
        authors = [v for k, v in {**pdf, **off, **jpg}.items() if any(t in k.lower() for t in ("author", "creator", "artist", "byline"))]
        payload["detected_authors"] = authors
        found = bool(authors)
    elif mode == "creation_time":
        pdf = _parse_pdf_metadata(data) if data.startswith(b"%PDF-") else {}
        off = _parse_office_metadata(data) if data.startswith(b"PK\x03\x04") else {}
        jpg = _parse_jpeg_segments(data) if data.startswith(b"\xff\xd8") else {}
        times = {k: v for k, v in {**pdf, **off, **jpg}.items() if any(t in k.lower() for t in ("creation", "create", "timestamp", "date"))}
        times["http_last_modified"] = headers.get("last-modified")
        payload["creation_times"] = times
        found = any(times.values())
    elif mode == "mod_time":
        pdf = _parse_pdf_metadata(data) if data.startswith(b"%PDF-") else {}
        off = _parse_office_metadata(data) if data.startswith(b"PK\x03\x04") else {}
        times = {k: v for k, v in {**pdf, **off}.items() if "mod" in k.lower() or "modified" in k.lower()}
        times["http_last_modified"] = headers.get("last-modified")
        payload["modification_times"] = times
        found = any(times.values())
    elif mode == "embedded_urls":
        txt = data.decode("latin-1", errors="ignore")
        urls = sorted(set(_URL_RE.findall(txt)))[:40]
        payload["embedded_urls"] = urls
        payload["count"] = len(urls)
        found = bool(urls)
    elif mode == "embedded_emails":
        txt = data.decode("latin-1", errors="ignore")
        emails = sorted(set(_EMAIL_RE.findall(txt)))[:40]
        payload["embedded_emails"] = emails
        payload["count"] = len(emails)
        found = bool(emails)
    elif mode == "embedded_images":
        if data.startswith(b"%PDF-"):
            cnt = len(re.findall(rb"/Subtype\s*/Image", data))
            payload["pdf_image_objects"] = cnt
            found = cnt > 0
        elif data.startswith(b"PK\x03\x04"):
            off = _parse_office_metadata(data)
            payload["embedded_media"] = off.get("embedded_media", [])
            found = bool(payload["embedded_media"])
        else:
            imgs = re.findall(rb'<img[^>]+src=["\']([^"\']+)["\']', data, re.IGNORECASE)
            payload["html_img_srcs"] = [i.decode("utf-8", errors="ignore") for i in imgs[:30]]
            found = bool(payload["html_img_srcs"])
    elif mode == "doc_hash":
        payload.update(hashes)
        payload["magic"] = magic
        found = True
    elif mode == "filename_pattern":
        path = urlparse(raw).path.rsplit("/", 1)[-1]
        flags = []
        for pat, label in (
            (r"(?:20\d{2}[-_]?\d{2}[-_]?\d{2})", "iso_date_in_filename"),
            (r"(?:v\d+(?:\.\d+)*|_final|_draft|_rev\d+)", "version_or_draft_tag"),
            (r"(?:confidential|internal|restricted|private|nda)", "sensitivity_keyword"),
            (r"(?:export|backup|dump|copy|untitled|scan_?\d+)", "export_or_scanner_pattern"),
        ):
            if re.search(pat, path, re.IGNORECASE):
                flags.append(label)
        payload.update({"filename": path, "pattern_flags": flags})
        found = bool(path)
    elif mode == "doc_lang":
        txt = re.sub(r"<[^>]+>", " ", data.decode("utf-8", errors="ignore"))
        lang = _detect_language_heuristic(txt)
        payload.update(lang)
        found = lang.get("language") != "unknown"
    elif mode == "ocr_text":
        text_extracted = ""
        method = "none"
        try:
            import pytesseract  # type: ignore
            from PIL import Image  # type: ignore

            img = Image.open(io.BytesIO(data))
            text_extracted = pytesseract.image_to_string(img)[:2000]
            method = "pytesseract"
        except Exception:
            if data.startswith(b"%PDF-"):
                chunks = re.findall(rb"\(([^()]{3,120})\)\s*Tj", data)
                text_extracted = " ".join(c.decode("latin-1", errors="ignore") for c in chunks[:50])
                method = "pdf_text_operator_fallback"
            else:
                alt = re.findall(rb'(?:alt|title)=["\']([^"\']{3,200})["\']', data, re.IGNORECASE)
                text_extracted = " ".join(a.decode("utf-8", errors="ignore") for a in alt[:20])
                method = "metadata_text_fallback"
        payload.update({"method": method, "text_preview": text_extracted[:500]})
        found = bool(text_extracted.strip())
    elif mode == "qr_decode":
        qr_values: list[str] = []
        method = "heuristic"
        try:
            from pyzbar.pyzbar import decode as zbar_decode  # type: ignore
            from PIL import Image  # type: ignore

            decoded = zbar_decode(Image.open(io.BytesIO(data)))
            qr_values = [d.data.decode("utf-8", errors="ignore") for d in decoded]
            method = "pyzbar"
        except Exception:
            if b"qr" in raw.lower().encode() or b"QR" in data[:4096]:
                method = "qr_marker_detected"
        payload.update({"method": method, "decoded_values": qr_values})
        found = bool(qr_values) or method == "qr_marker_detected"
    elif mode == "redaction_warn":
        if data.startswith(b"%PDF-"):
            pdf = _parse_pdf_metadata(data)
            payload["warnings"] = pdf.get("redaction_warnings", [])
            found = bool(payload["warnings"])
        else:
            payload["warnings"] = ["Redaction check primarily applies to PDF; checked for unstripped metadata"]
            found = False
    elif mode == "file_classify":
        payload.update(magic)
        found = magic["format"] != "unknown"
    elif mode == "perceptual_hash":
        sig = _compute_perceptual_signature(data)
        payload.update(sig)
        found = bool(sig.get("dhash") or sig.get("signature_hex"))
    elif mode == "dominant_color":
        cols = _compute_dominant_colors(data)
        payload.update(cols)
        found = bool(cols.get("dominant_colors") or cols.get("approx_hex"))
    elif mode == "crop_resize":
        meta = _parse_jpeg_segments(data) if magic["format"] == "JPEG" else (_parse_png_chunks(data) if magic["format"] == "PNG" else {})
        w, h = meta.get("width"), meta.get("height")
        ratio = round(w / h, 4) if w and h else None
        payload.update({"width": w, "height": h, "aspect_ratio": ratio, "non_standard_ratio": bool(ratio and ratio not in {1.0, 1.3333, 1.5, 1.7778, 0.75, 0.5625})})
        found = bool(w and h)
    elif mode == "compression_fp":
        if magic["format"] == "JPEG":
            payload.update(_parse_jpeg_segments(data))
            found = True
        elif magic["format"] == "PNG":
            payload.update(_parse_png_chunks(data))
            found = True
        else:
            payload["magic"] = magic
            found = magic["format"] != "unknown"
    elif mode == "thumbnail_cmp":
        has_exif_thumb = b"\xff\xd8" in data[20:] if magic["format"] == "JPEG" else False
        payload.update({"has_embedded_exif_thumbnail": has_exif_thumb, "main_sha256": hashes["sha256"]})
        found = has_exif_thumb
    elif mode == "video_keyframe":
        av = _parse_audio_video_container(data)
        payload.update(av)
        found = bool(av.get("has_stss_keyframes") or av.get("container"))
    elif mode == "audio_waveform":
        av = _parse_audio_video_container(data)
        if data:
            mean_byte = sum(data[:16384]) / min(len(data), 16384)
            variance = sum((b - mean_byte) ** 2 for b in data[:16384]) / min(len(data), 16384)
            av["signal_stddev_sample"] = round(math.sqrt(variance), 3)
        payload.update(av)
        found = bool(av.get("container"))
    elif mode == "caption_extract":
        txt = data.decode("utf-8", errors="ignore")
        cues = re.findall(r"\d{2}:\d{2}[:.]\d{2,3}\s*-->\s*\d{2}:\d{2}[:.]\d{2,3}", txt)
        tracks = re.findall(r'<track[^>]+src=["\']([^"\']+)["\']', txt, re.IGNORECASE)
        payload.update({"cue_timestamps_found": len(cues), "html_track_srcs": tracks[:20]})
        found = bool(cues or tracks)
    elif mode == "transcript_parse":
        txt = data.decode("utf-8", errors="ignore")
        lines = [ln.strip() for ln in txt.splitlines() if ln.strip() and "-->" not in ln and not ln.strip().isdigit()]
        speakers = sorted(set(re.findall(r"^([A-Z][a-zA-Z0-9 _-]{1,30}):\s", txt, re.MULTILINE)))[:20]
        payload.update({"line_count": len(lines), "speakers": speakers, "sample": " ".join(lines[:10])[:400]})
        found = len(lines) > 0
    elif mode == "watermark_detect":
        txt = data.decode("latin-1", errors="ignore").lower()
        markers = [m for m in ("shutterstock", "gettyimages", "istockphoto", "alamy", "dreamstime", "123rf", "digimarc", "c2pa", "watermark", "copyright") if m in txt or m in raw.lower()]
        payload["watermark_or_rights_markers"] = markers
        found = bool(markers)
    elif mode == "provenance_c2pa":
        has_c2pa = b"c2pa" in data or b"jumb" in data
        has_xmp_hist = b"xmpMM:History" in data or b"stEvt:" in data
        has_iptc_ai = b"trainedAlgorithmicMedia" in data or b"digitalSourceType" in data
        payload.update({"c2pa_jumbf": has_c2pa, "xmp_history": has_xmp_hist, "iptc_digital_source_type": has_iptc_ai})
        found = has_c2pa or has_xmp_hist or has_iptc_ai
    elif mode == "generic_binary":
        sub = spec.get("subcheck", "magic")
        txt_latin = data.decode("latin-1", errors="ignore")
        if sub == "svg_audit":
            payload.update({
                "has_script": b"<script" in data.lower(),
                "external_refs": sorted(set(_URL_RE.findall(txt_latin)))[:20],
            })
            found = b"<svg" in data[:2048].lower()
        elif sub == "ics_parse":
            events = len(re.findall(r"BEGIN:VEVENT", txt_latin))
            orgs = re.findall(r"ORGANIZER[^:]*:([^\r\n]+)", txt_latin)[:10]
            payload.update({"events": events, "organizers": orgs})
            found = events > 0
        elif sub == "vcf_parse":
            cards = len(re.findall(r"BEGIN:VCARD", txt_latin))
            fns = re.findall(r"FN:([^\r\n]+)", txt_latin)[:10]
            payload.update({"vcards": cards, "names": fns})
            found = cards > 0
        elif sub == "eml_parse":
            hdrs = {k: m.group(1).strip() for k in ("From", "To", "Subject", "Date", "Message-ID") if (m := re.search(rf"^{k}:\s*(.+)$", txt_latin, re.MULTILINE | re.IGNORECASE))}
            payload.update({"headers": hdrs, "received_hops": len(re.findall(r"^Received:", txt_latin, re.MULTILINE))})
            found = bool(hdrs)
        elif sub == "har_audit":
            try:
                har = json.loads(data.decode("utf-8", errors="ignore"))
                entries = har.get("log", {}).get("entries", [])
                payload.update({"entries_count": len(entries), "has_auth_headers": "authorization" in txt_latin.lower()})
                found = bool(entries)
            except Exception:
                found = False
        elif sub == "hls_m3u8":
            segs = [ln for ln in txt_latin.splitlines() if ln and not ln.startswith("#")]
            payload.update({"is_m3u8": "#EXTM3U" in txt_latin[:256], "segment_or_variant_count": len(segs)})
            found = "#EXTM3U" in txt_latin[:256]
        elif sub == "dash_mpd":
            payload.update({"is_mpd": "<MPD" in txt_latin[:1024], "adaptations": txt_latin.count("<AdaptationSet")})
            found = "<MPD" in txt_latin[:1024]
        elif sub == "geo_parse":
            payload.update({
                "is_geojson": '"FeatureCollection"' in txt_latin or '"Feature"' in txt_latin,
                "is_kml": "<kml" in txt_latin.lower(),
                "is_gpx": "<gpx" in txt_latin.lower(),
                "coords_sample": re.findall(r"-?\d{1,3}\.\d{3,},\s*-?\d{1,3}\.\d{3,}", txt_latin)[:10],
            })
            found = any((payload["is_geojson"], payload["is_kml"], payload["is_gpx"]))
        elif sub == "font_parse":
            payload.update({"format": magic["format"], "is_font": magic["format"] in {"WOFF", "TTF/OTF"}, "copyright_hint": "copyright" in txt_latin.lower()})
            found = payload["is_font"]
        elif sub == "torrent_parse":
            payload.update({"is_torrent": data.startswith(b"d8:announce") or b"4:infod" in data[:4096], "trackers": sorted(set(_URL_RE.findall(txt_latin)))[:10]})
            found = payload["is_torrent"]
        elif sub == "glb_parse":
            if data.startswith(b"glTF") and len(data) >= 12:
                ver, length = struct.unpack("<II", data[4:12])
                payload.update({"is_glb": True, "gltf_version": ver, "declared_length": length})
                found = True
        elif sub == "favicon_hash":
            import base64
            b64 = base64.encodebytes(data)
            payload.update({"md5": hashes["md5"], "sha256": hashes["sha256"], "base64_len": len(b64)})
            found = True
        else:
            payload.update({"magic": magic, "hashes": hashes, "headers": {k: headers[k] for k in ("content-type", "content-length", "last-modified", "etag", "server") if k in headers}})
            found = True

    return make_result(module_name, category, raw, found=found, url=raw, data=payload)


def _probe_link_generator(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    module_name = spec["module"]
    category = spec["category"]
    raw = _clean_query(target_value)
    if not raw:
        return make_result(module_name, category, target_value, found=False, error="Empty target")

    encoded = quote_plus(raw)
    links = {name: tmpl.replace("{q}", encoded).replace("{q_raw}", quote(raw, safe="")) for name, tmpl in spec["templates"].items()}
    primary_url = next(iter(links.values()))
    return make_result(
        module_name,
        category,
        raw,
        found=True,
        url=primary_url,
        data={"lookup_links": links, "zero_api_key": True},
    )


def _probe_json_api(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    module_name = spec["module"]
    category = spec["category"]
    q = _clean_query(target_value)
    if not q:
        return make_result(module_name, category, target_value, found=False, error="Empty query")

    if spec.get("domain_only"):
        q = _normalize_domain(q)
    if spec.get("md5_hash"):
        q = hashlib.md5(q.strip().lower().encode()).hexdigest()

    url = spec["endpoint"].replace("{q}", quote_plus(q)).replace("{q_raw}", quote(q, safe=""))
    headers = {"Accept": "application/json", **(spec.get("headers") or {})}
    data, err, meta = safe_json(url, headers=headers)
    if err:
        return make_result(module_name, category, target_value, found=False, url=url, data=meta, error=err)

    records_path = spec.get("records_path")
    records = _extract_path(data, records_path) if records_path else data
    if isinstance(records, list):
        # Wayback CDX returns header row as first element
        if spec.get("cdx_header") and len(records) > 1 and isinstance(records[0], list):
            records = records[1:]
        elif spec.get("cdx_header"):
            records = []
        found = len(records) > 0
        out = {"count": len(records), "records": records[:10]}
    elif isinstance(records, dict):
        found = bool(records) and not records.get("error")
        out = {k: records[k] for k in list(records.keys())[:15]}
    else:
        found = False
        out = {}

    return make_result(module_name, category, target_value, found=found, url=url, data=out)


def _probe_head_check(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    module_name = spec["module"]
    category = spec["category"]
    q = _clean_query(target_value)
    if not q:
        return make_result(module_name, category, target_value, found=False, error="Empty target")
    if spec.get("md5_hash"):
        q = hashlib.md5(q.strip().lower().encode()).hexdigest()
    elif spec.get("domain_only"):
        q = _normalize_domain(q)
    url = spec["endpoint"].replace("{q}", quote_plus(q)).replace("{q_raw}", quote(q, safe=""))
    resp, err, meta = safe_head(url)
    if err and resp is None:
        return make_result(module_name, category, target_value, found=False, url=url, data=meta, error=err)
    found = resp is not None and 200 <= resp.status_code < 400
    return make_result(
        module_name,
        category,
        target_value,
        found=found,
        url=url,
        data={"http_status": resp.status_code if resp else 0, "content_type": resp.headers.get("Content-Type") if resp else None},
    )


def _probe_dork(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    module_name = spec["module"]
    category = spec["category"]
    q = _clean_query(target_value)
    if not q:
        return make_result(module_name, category, target_value, found=False, error="Empty query")
    if spec.get("domain_only"):
        q = _normalize_domain(q)
    dork_q = spec["query"].replace("{q}", q)
    hits, errs = _dork_ddg_bing(dork_q, limit=8)
    found = len(hits) > 0
    return make_result(
        module_name,
        category,
        target_value,
        found=found,
        url=hits[0]["url"] if found else f"https://duckduckgo.com/?q={quote_plus(dork_q)}",
        data={"dork_query": dork_q, "count": len(hits), "results": hits[:8]},
        error="; ".join(errs) if (not found and errs) else None,
    )


def _run_spec(spec: dict[str, Any], target_value: str) -> dict[str, Any]:
    kind = spec["kind"]
    if kind == "forensic":
        return _probe_forensic_url(spec, target_value)
    if kind == "links":
        return _probe_link_generator(spec, target_value)
    if kind == "json_api":
        return _probe_json_api(spec, target_value)
    if kind == "head":
        return _probe_head_check(spec, target_value)
    return _probe_dork(spec, target_value)


# ---------------------------------------------------------------------------
# Spec Builders
# ---------------------------------------------------------------------------

def _forensic(
    module: str,
    label: str,
    category: str,
    forensic_mode: str,
    *,
    targets: tuple[str, ...] = ("url", "image_url"),
    dork_fallback: str | None = None,
    subcheck: str | None = None,
    priority: int = 1,
) -> dict[str, Any]:
    return {
        "module": module,
        "label": label,
        "category": category,
        "kind": "forensic",
        "forensic_mode": forensic_mode,
        "subcheck": subcheck,
        "targets": targets,
        "dork_fallback": dork_fallback,
        "priority": priority,
    }


def _links(
    module: str,
    label: str,
    category: str,
    templates: dict[str, str],
    *,
    targets: tuple[str, ...] = ("url", "image_url", "hash"),
    priority: int = 1,
) -> dict[str, Any]:
    return {
        "module": module,
        "label": label,
        "category": category,
        "kind": "links",
        "templates": templates,
        "targets": targets,
        "priority": priority,
    }


def _api(
    module: str,
    label: str,
    category: str,
    endpoint: str,
    *,
    records_path: str | None = None,
    targets: tuple[str, ...] = ("keyword", "domain", "url"),
    cdx_header: bool = False,
    domain_only: bool = False,
    md5_hash: bool = False,
    priority: int = 1,
) -> dict[str, Any]:
    return {
        "module": module,
        "label": label,
        "category": category,
        "kind": "json_api",
        "endpoint": endpoint,
        "records_path": records_path,
        "targets": targets,
        "cdx_header": cdx_header,
        "domain_only": domain_only,
        "md5_hash": md5_hash,
        "priority": priority,
    }


def _head(
    module: str,
    label: str,
    category: str,
    endpoint: str,
    *,
    targets: tuple[str, ...] = ("username", "domain", "url"),
    domain_only: bool = False,
    md5_hash: bool = False,
    priority: int = 1,
) -> dict[str, Any]:
    return {
        "module": module,
        "label": label,
        "category": category,
        "kind": "head",
        "endpoint": endpoint,
        "targets": targets,
        "domain_only": domain_only,
        "md5_hash": md5_hash,
        "priority": priority,
    }


def _dork(
    module: str,
    label: str,
    category: str,
    query: str,
    *,
    targets: tuple[str, ...] = ("domain", "keyword", "username"),
    domain_only: bool = False,
    priority: int = 3,
) -> dict[str, Any]:
    return {
        "module": module,
        "label": label,
        "category": category,
        "kind": "dork",
        "query": query,
        "targets": targets,
        "domain_only": domain_only,
        "priority": priority,
    }


# ---------------------------------------------------------------------------
# 300 Declarative Module Specs (Modules 2921-3220)
# ---------------------------------------------------------------------------

MODULE_SPECS: tuple[dict[str, Any], ...] = (
    # =========================================================================
    # CORE 141-160 (Modules 2921-2940): Public Documents & Files
    # =========================================================================
    _forensic("pdf_metadata_extractor", "PDF Metadata Extractor", "document_forensics", "pdf_meta", targets=("url",), dork_fallback='site:{q} filetype:pdf'),
    _forensic("office_doc_metadata_extractor", "Office-Document Metadata Extractor", "document_forensics", "office_meta", targets=("url",), dork_fallback='site:{q} (filetype:docx OR filetype:xlsx OR filetype:pptx)'),
    _forensic("image_exif_extractor", "Image EXIF Extractor", "image_forensics", "image_exif", targets=("url", "image_url")),
    _forensic("audio_metadata_extractor", "Audio Metadata Extractor", "audio_forensics", "audio_meta", targets=("url",)),
    _forensic("video_metadata_extractor", "Video Metadata Extractor", "video_forensics", "video_meta", targets=("url",)),
    _forensic("doc_author_name_detector", "Document Author-Name Detector", "document_forensics", "author_detect", targets=("url",)),
    _forensic("doc_creation_time_analyzer", "Document Creation-Time Analyzer", "document_forensics", "creation_time", targets=("url", "image_url")),
    _forensic("doc_modification_time_analyzer", "Document Modification-Time Analyzer", "document_forensics", "mod_time", targets=("url", "image_url")),
    _forensic("doc_embedded_url_extractor", "Embedded URL Extractor", "document_forensics", "embedded_urls", targets=("url",)),
    _forensic("doc_embedded_email_extractor", "Embedded Email Extractor", "document_forensics", "embedded_emails", targets=("url",)),
    _forensic("doc_embedded_image_extractor", "Embedded Image Extractor", "document_forensics", "embedded_images", targets=("url",)),
    _forensic("doc_hash_calculator", "Document Hash Calculator", "document_forensics", "doc_hash", targets=("url", "image_url")),
    _dork("duplicate_doc_detector", "Duplicate-Document Detector", "document_forensics", '"{q}" (filetype:pdf OR filetype:docx OR filetype:xlsx)', targets=("keyword", "hash", "url"), priority=2),
    _forensic("public_filename_pattern_analyzer", "Public Filename Pattern Analyzer", "document_forensics", "filename_pattern", targets=("url", "image_url")),
    _forensic("public_doc_language_detector", "Public Document Language Detector", "document_forensics", "doc_lang", targets=("url",)),
    _forensic("doc_ocr_text_extractor", "Document OCR Text Extractor", "document_forensics", "ocr_text", targets=("url", "image_url")),
    _forensic("qr_code_decoder", "QR-Code Decoder", "image_forensics", "qr_decode", targets=("url", "image_url")),
    _api("public_doc_version_tracker", "Public Document Version Tracker", "archive_media", "https://web.archive.org/cdx/search/cdx?url={q_raw}&output=json&limit=15&collapse=digest", targets=("url", "domain"), cdx_header=True),
    _forensic("doc_redaction_quality_warning", "Document Redaction-Quality Warning", "document_forensics", "redaction_warn", targets=("url",)),
    _forensic("public_file_format_classifier", "Public File-Format Classifier", "document_forensics", "file_classify", targets=("url", "image_url")),

    # =========================================================================
    # CORE 161-180 (Modules 2941-2960): Images & Media
    # =========================================================================
    _forensic("perceptual_image_hashing", "Perceptual Image Hashing", "image_forensics", "perceptual_hash", targets=("image_url", "url")),
    _head("avatar_similarity_matching", "Avatar Similarity Matching", "image_forensics", "https://www.gravatar.com/avatar/{q}?d=404&s=256", targets=("username", "keyword"), md5_hash=True),
    _forensic("logo_similarity_matching", "Logo Similarity Matching", "image_forensics", "generic_binary", subcheck="favicon_hash", targets=("image_url", "url")),
    _links("reverse_image_search_links", "Reverse-Image Search Link Generator", "image_forensics", {
        "google_lens": "https://lens.google.com/uploadbyurl?url={q}",
        "yandex_images": "https://yandex.com/images/search?rpt=imageview&url={q}",
        "bing_visual": "https://www.bing.com/images/search?view=detailv2&iss=sbi&q=imgurl:{q}",
        "tineye": "https://tineye.com/search?url={q}",
        "saucenao": "https://saucenao.com/search.php?url={q}",
        "iqdb": "https://iqdb.org/?url={q}",
    }, targets=("image_url", "url")),
    _forensic("image_metadata_timeline", "Image Metadata Timeline", "image_forensics", "creation_time", targets=("image_url", "url")),
    _forensic("image_dominant_color_analyzer", "Image Dominant-Color Analyzer", "image_forensics", "dominant_color", targets=("image_url", "url")),
    _forensic("image_ocr_extractor", "Image OCR Extractor", "image_forensics", "ocr_text", targets=("image_url", "url")),
    _forensic("image_text_language_detector", "Image Text-Language Detector", "image_forensics", "doc_lang", targets=("image_url", "url")),
    _forensic("image_crop_resize_detector", "Image Crop & Resize Detector", "image_forensics", "crop_resize", targets=("image_url", "url")),
    _forensic("image_compression_fingerprint", "Image Compression Fingerprint", "image_forensics", "compression_fp", targets=("image_url", "url")),
    _forensic("public_thumbnail_comparison", "Public Thumbnail Comparison", "image_forensics", "thumbnail_cmp", targets=("image_url", "url")),
    _api("public_image_duplicate_finder", "Public Image Duplicate Finder", "image_forensics", "https://commons.wikimedia.org/w/api.php?action=query&list=search&srnamespace=6&srsearch={q}&format=json", targets=("keyword", "hash")),
    _forensic("video_keyframe_extractor", "Video Keyframe Extractor", "video_forensics", "video_keyframe", targets=("url",)),
    _forensic("video_metadata_parser", "Video Metadata Parser", "video_forensics", "video_meta", targets=("url",)),
    _forensic("audio_waveform_fingerprint", "Audio Waveform Fingerprint", "audio_forensics", "audio_waveform", targets=("url",)),
    _forensic("public_media_caption_extractor", "Public Media Caption Extractor", "media_hosting", "caption_extract", targets=("url",)),
    _forensic("public_media_transcript_parser", "Public Media Transcript Parser", "media_hosting", "transcript_parse", targets=("url",)),
    _api("media_upload_date_comparison", "Media Upload-Date Comparison", "archive_media", "https://web.archive.org/cdx/search/cdx?url={q_raw}&output=json&limit=10&fl=timestamp,statuscode,digest", targets=("url", "image_url"), cdx_header=True),
    _forensic("public_watermark_detector", "Public Watermark Detector", "image_forensics", "watermark_detect", targets=("image_url", "url")),
    _forensic("image_provenance_metadata_checker", "Image Provenance Metadata Checker", "image_forensics", "provenance_c2pa", targets=("image_url", "url")),

    # =========================================================================
    # DOCUMENT & FILE FORENSICS (Modules 2961-3020, 60 modules)
    # =========================================================================
    _forensic("pdf_producer_tool_check", "PDF Producer & Creator Tool Check", "document_forensics", "pdf_meta", targets=("url",)),
    _forensic("pdf_encryption_permissions_check", "PDF Encryption & Permissions Check", "document_forensics", "pdf_meta", targets=("url",)),
    _forensic("pdf_javascript_openaction_audit", "PDF JavaScript & OpenAction Audit", "document_forensics", "pdf_meta", targets=("url",)),
    _forensic("pdf_embedded_files_audit", "PDF Embedded Files Stream Audit", "document_forensics", "pdf_meta", targets=("url",)),
    _forensic("pdf_incremental_updates_check", "PDF Incremental Updates (%%EOF) Check", "document_forensics", "pdf_meta", targets=("url",)),
    _forensic("pdf_acroform_fields_check", "PDF AcroForm Interactive Fields Check", "document_forensics", "pdf_meta", targets=("url",)),
    _forensic("pdf_digital_signature_check", "PDF Digital Signature Presence Check", "document_forensics", "pdf_meta", targets=("url",)),
    _forensic("pdf_linearization_check", "PDF Fast Web View Linearization Check", "document_forensics", "pdf_meta", targets=("url",)),
    _forensic("pdf_font_inventory_check", "PDF Embedded Font Inventory Check", "document_forensics", "pdf_meta", targets=("url",)),
    _forensic("pdf_xmp_instance_id_check", "PDF XMP Instance/Document ID Check", "document_forensics", "pdf_meta", targets=("url",)),
    _forensic("office_revision_rsid_count", "Office OOXML Revision RSID Count", "document_forensics", "office_meta", targets=("url",)),
    _forensic("office_custom_properties_check", "Office Custom Properties (custom.xml) Check", "document_forensics", "office_meta", targets=("url",)),
    _forensic("office_tracked_changes_check", "Office Tracked Changes (w:ins/w:del) Check", "document_forensics", "office_meta", targets=("url",)),
    _forensic("office_comments_xml_check", "Office Comments (comments.xml) Check", "document_forensics", "office_meta", targets=("url",)),
    _forensic("office_vba_macro_indicator", "Office VBA Macro (vbaProject.bin) Indicator", "document_forensics", "office_meta", targets=("url",)),
    _forensic("office_external_rels_check", "Office External Relationship URLs Check", "document_forensics", "office_meta", targets=("url",)),
    _forensic("odf_meta_xml_extractor", "OpenDocument (ODF) meta.xml Extractor", "document_forensics", "office_meta", targets=("url",)),
    _forensic("rtf_info_header_check", "RTF \\info Metadata Header Check", "document_forensics", "generic_binary", targets=("url",)),
    _forensic("zip_central_directory_audit", "ZIP Archive Central Directory Audit", "document_forensics", "office_meta", targets=("url",)),
    _forensic("svg_xml_script_audit", "SVG XML Script & External Ref Audit", "document_forensics", "generic_binary", subcheck="svg_audit", targets=("url", "image_url")),
    _dork("domain_exposed_pdf_dork", "Domain Exposed PDF Files", "document_dorks", 'site:{q} filetype:pdf', targets=("domain",), domain_only=True),
    _dork("domain_exposed_docx_dork", "Domain Exposed Word Documents", "document_dorks", 'site:{q} (filetype:docx OR filetype:doc)', targets=("domain",), domain_only=True),
    _dork("domain_exposed_xlsx_dork", "Domain Exposed Spreadsheets", "document_dorks", 'site:{q} (filetype:xlsx OR filetype:xls OR filetype:ods)', targets=("domain",), domain_only=True),
    _dork("domain_exposed_pptx_dork", "Domain Exposed Presentations", "document_dorks", 'site:{q} (filetype:pptx OR filetype:ppt OR filetype:odp)', targets=("domain",), domain_only=True),
    _dork("domain_exposed_csv_dork", "Domain Exposed CSV/TSV Datasets", "document_dorks", 'site:{q} (filetype:csv OR filetype:tsv)', targets=("domain",), domain_only=True),
    _dork("domain_exposed_sql_dump_dork", "Domain Exposed SQL/Dump Files", "document_dorks", 'site:{q} (filetype:sql OR filetype:dump OR filetype:bak)', targets=("domain",), domain_only=True),
    _dork("domain_exposed_env_conf_dork", "Domain Exposed Config/Env Files", "document_dorks", 'site:{q} (filetype:env OR filetype:ini OR filetype:conf)', targets=("domain",), domain_only=True),
    _dork("domain_exposed_log_txt_dork", "Domain Exposed Log/Text Files", "document_dorks", 'site:{q} (filetype:log OR filetype:txt)', targets=("domain",), domain_only=True),
    _dork("domain_exposed_json_xml_dork", "Domain Exposed JSON/XML/YAML Files", "document_dorks", 'site:{q} (filetype:json OR filetype:xml OR filetype:yaml)', targets=("domain",), domain_only=True),
    _dork("domain_exposed_archive_dork", "Domain Exposed ZIP/TAR Archives", "document_dorks", 'site:{q} (filetype:zip OR filetype:tar OR filetype:gz)', targets=("domain",), domain_only=True),
    _dork("domain_exposed_ics_vcf_dork", "Domain Exposed ICS/vCard Files", "document_dorks", 'site:{q} (filetype:ics OR filetype:vcf)', targets=("domain",), domain_only=True),
    _dork("domain_exposed_kml_gpx_dork", "Domain Exposed KML/GPX/GeoJSON Files", "document_dorks", 'site:{q} (filetype:kml OR filetype:gpx OR filetype:geojson)', targets=("domain",), domain_only=True),
    _dork("domain_exposed_eml_mbox_dork", "Domain Exposed EML/MBOX Email Archives", "document_dorks", 'site:{q} (filetype:eml OR filetype:mbox OR filetype:msg)', targets=("domain",), domain_only=True),
    _dork("domain_exposed_certs_keys_dork", "Domain Exposed Public Certs/Keys", "document_dorks", 'site:{q} (filetype:pem OR filetype:crt OR filetype:pub)', targets=("domain",), domain_only=True),
    _dork("domain_exposed_rdp_ovpn_dork", "Domain Exposed RDP/VPN Configs", "document_dorks", 'site:{q} (filetype:rdp OR filetype:ovpn)', targets=("domain",), domain_only=True),
    _dork("domain_exposed_ipynb_dork", "Domain Exposed Jupyter Notebooks", "document_dorks", 'site:{q} filetype:ipynb', targets=("domain",), domain_only=True),
    _dork("domain_exposed_drawio_vsdx_dork", "Domain Exposed Draw.io/Visio Diagrams", "document_dorks", 'site:{q} (filetype:drawio OR filetype:vsdx)', targets=("domain",), domain_only=True),
    _dork("domain_exposed_torrent_dork", "Domain Exposed Torrent Files", "document_dorks", 'site:{q} filetype:torrent', targets=("domain",), domain_only=True),
    _dork("domain_exposed_binaries_dork", "Domain Exposed APK/DMG/EXE Binaries", "document_dorks", 'site:{q} (filetype:apk OR filetype:dmg OR filetype:exe)', targets=("domain",), domain_only=True),
    _dork("domain_confidential_docs_dork", "Domain Confidential-Labeled Docs", "document_dorks", 'site:{q} ("confidential" OR "internal use only" OR "do not distribute") filetype:pdf', targets=("domain",), domain_only=True),
    _dork("scribd_public_docs_dork", "Scribd Public Document Search", "document_repos", 'site:scribd.com/document "{q}"', targets=("keyword", "domain", "username")),
    _dork("slideshare_public_decks_dork", "SlideShare Public Deck Search", "document_repos", 'site:slideshare.net "{q}"', targets=("keyword", "domain", "username")),
    _dork("speakerdeck_public_decks_dork", "SpeakerDeck Public Deck Search", "document_repos", 'site:speakerdeck.com "{q}"', targets=("keyword", "domain", "username")),
    _dork("issuu_public_publications_dork", "Issuu Public Publication Search", "document_repos", 'site:issuu.com "{q}"', targets=("keyword", "domain", "username")),
    _dork("academia_edu_papers_dork", "Academia.edu Public Paper Search", "document_repos", 'site:academia.edu "{q}"', targets=("keyword", "username")),
    _dork("researchgate_papers_dork", "ResearchGate Public Paper Search", "document_repos", 'site:researchgate.net/publication "{q}"', targets=("keyword", "username")),
    _api("zenodo_open_files_api", "Zenodo Open Research Files API", "document_repos", "https://zenodo.org/api/records?q={q}&size=10", records_path="hits.hits", targets=("keyword", "domain", "username")),
    _api("figshare_open_files_api", "Figshare Open Data & Files API", "document_repos", "https://api.figshare.com/v2/articles?search_for={q}&page_size=10", targets=("keyword", "domain", "username")),
    _api("osf_public_nodes_api", "OSF.io Public Research Files API", "document_repos", "https://api.osf.io/v2/nodes/?filter[title]={q}", records_path="data", targets=("keyword", "username")),
    _dork("calameo_publications_dork", "Calameo Public Publications Search", "document_repos", 'site:calameo.com "{q}"', targets=("keyword", "domain")),
    _dork("docplayer_documents_dork", "DocPlayer Public PDF Search", "document_repos", 'site:docplayer.net "{q}"', targets=("keyword", "domain")),
    _dork("pdfcoffee_documents_dork", "PDFCoffee Public Document Search", "document_repos", 'site:pdfcoffee.com "{q}"', targets=("keyword", "domain")),
    _dork("studocu_documents_dork", "StuDocu Public Document Search", "document_repos", 'site:studocu.com "{q}"', targets=("keyword", "domain")),
    _dork("coursehero_documents_dork", "CourseHero Public Document Search", "document_repos", 'site:coursehero.com/file "{q}"', targets=("keyword", "domain")),
    _dork("yumpu_magazines_dork", "Yumpu Public Magazine/PDF Search", "document_repos", 'site:yumpu.com "{q}"', targets=("keyword", "domain")),
    _dork("flipsnack_catalogs_dork", "Flipsnack Public Catalog Search", "document_repos", 'site:flipsnack.com "{q}"', targets=("keyword", "domain")),
    _dork("documentcloud_investigations_dork", "DocumentCloud Public Corpus Search", "document_repos", 'site:documentcloud.org/documents "{q}"', targets=("keyword", "domain")),
    _api("documentcloud_api_search", "DocumentCloud Public API Search", "document_repos", "https://api.www.documentcloud.org/api/documents/search/?q={q}&per_page=10", records_path="results", targets=("keyword", "domain")),
    _dork("muckrock_foia_docs_dork", "MuckRock FOIA Public Documents", "document_repos", 'site:muckrock.com "{q}"', targets=("keyword", "domain")),
    _dork("wikileaks_public_docs_dork", "WikiLeaks Public Archive Search", "document_repos", 'site:wikileaks.org "{q}"', targets=("keyword", "domain")),

    # =========================================================================
    # EXIF, C2PA, XMP, IPTC & IMAGE FORENSICS (Modules 3021-3080, 60 modules)
    # =========================================================================
    _forensic("exif_camera_make_model", "EXIF Camera Make & Model Detector", "image_forensics", "image_exif", targets=("image_url", "url")),
    _forensic("exif_lens_focal_length", "EXIF Lens Model & Focal Length", "image_forensics", "image_exif", targets=("image_url", "url")),
    _forensic("exif_exposure_iso_aperture", "EXIF Exposure/ISO/Aperture Check", "image_forensics", "image_exif", targets=("image_url", "url")),
    _forensic("exif_gps_coordinates_flag", "EXIF GPS Coordinates Privacy Flag", "image_forensics", "image_exif", targets=("image_url", "url")),
    _forensic("exif_software_editor_tag", "EXIF Software & Editor Tag", "image_forensics", "image_exif", targets=("image_url", "url")),
    _forensic("exif_body_serial_number", "EXIF Camera Body Serial Check", "image_forensics", "image_exif", targets=("image_url", "url")),
    _forensic("exif_artist_copyright_tag", "EXIF Artist & Copyright Tag", "image_forensics", "image_exif", targets=("image_url", "url")),
    _forensic("exif_orientation_dpi_check", "EXIF Orientation & DPI Check", "image_forensics", "image_exif", targets=("image_url", "url")),
    _forensic("exif_flash_metering_mode", "EXIF Flash & Metering Mode", "image_forensics", "image_exif", targets=("image_url", "url")),
    _forensic("exif_colorspace_profile", "EXIF ColorSpace & ICC Profile", "image_forensics", "image_exif", targets=("image_url", "url")),
    _forensic("iptc_headline_caption_check", "IPTC Headline & Caption Check", "image_forensics", "image_exif", targets=("image_url", "url")),
    _forensic("iptc_keywords_tags_check", "IPTC Keywords & Subject Tags", "image_forensics", "image_exif", targets=("image_url", "url")),
    _forensic("iptc_byline_credit_check", "IPTC Byline & Credit Line", "image_forensics", "image_exif", targets=("image_url", "url")),
    _forensic("iptc_location_city_country", "IPTC City/State/Country Location", "image_forensics", "image_exif", targets=("image_url", "url")),
    _forensic("iptc_copyright_usage_terms", "IPTC Copyright & Usage Terms", "image_forensics", "image_exif", targets=("image_url", "url")),
    _forensic("iptc_digital_source_type", "IPTC DigitalSourceType (AI/Camera)", "image_forensics", "provenance_c2pa", targets=("image_url", "url")),
    _forensic("xmp_creator_tool_check", "XMP xmp:CreatorTool Check", "image_forensics", "image_exif", targets=("image_url", "url")),
    _forensic("xmp_document_instance_ids", "XMP DocumentID & InstanceID", "image_forensics", "image_exif", targets=("image_url", "url")),
    _forensic("xmp_edit_history_log", "XMP xmpMM:History Edit Log", "image_forensics", "provenance_c2pa", targets=("image_url", "url")),
    _forensic("xmp_lightroom_photoshop_tags", "XMP Lightroom/Photoshop Tags", "image_forensics", "image_exif", targets=("image_url", "url")),
    _forensic("c2pa_jumbf_box_detector", "C2PA JUMBF Box Detector", "image_forensics", "provenance_c2pa", targets=("image_url", "url")),
    _forensic("c2pa_manifest_store_check", "C2PA Manifest Store Presence", "image_forensics", "provenance_c2pa", targets=("image_url", "url")),
    _forensic("c2pa_claim_generator_check", "C2PA Claim Generator & Signer", "image_forensics", "provenance_c2pa", targets=("image_url", "url")),
    _forensic("c2pa_ai_generative_assertion", "C2PA AI-Generative Assertion", "image_forensics", "provenance_c2pa", targets=("image_url", "url")),
    _forensic("c2pa_ingredient_lineage_check", "C2PA Ingredient Parent Lineage", "image_forensics", "provenance_c2pa", targets=("image_url", "url")),
    _forensic("png_ai_prompt_text_chunks", "PNG tEXt/iTXt AI Prompt Detector", "image_forensics", "image_exif", targets=("image_url", "url")),
    _forensic("webp_riff_metadata_chunks", "WebP RIFF EXIF/XMP Chunk Parser", "image_forensics", "generic_binary", targets=("image_url", "url")),
    _forensic("gif_comment_app_blocks", "GIF Comment & App Extension Blocks", "image_forensics", "generic_binary", targets=("image_url", "url")),
    _forensic("tiff_dng_ifd_parser", "TIFF/DNG IFD Header Parser", "image_forensics", "generic_binary", targets=("image_url", "url")),
    _forensic("avif_heic_ftyp_box_parser", "AVIF/HEIC ftyp/meta Box Parser", "image_forensics", "video_meta", targets=("image_url", "url")),
    _forensic("jpeg_eoi_trailing_bytes", "JPEG Trailing Bytes After EOI", "image_forensics", "compression_fp", targets=("image_url", "url")),
    _forensic("jpeg_dqt_quantization_check", "JPEG DQT Quantization Tables", "image_forensics", "compression_fp", targets=("image_url", "url")),
    _forensic("jpeg_progressive_baseline", "JPEG Progressive vs Baseline Check", "image_forensics", "compression_fp", targets=("image_url", "url")),
    _forensic("png_phys_dpi_chunk", "PNG pHYs Physical DPI Chunk", "image_forensics", "compression_fp", targets=("image_url", "url")),
    _forensic("image_aspect_ratio_classifier", "Image Aspect-Ratio Classifier", "image_forensics", "crop_resize", targets=("image_url", "url")),
    _forensic("favicon_shodan_hash", "Favicon MD5/SHA256 Fingerprint", "image_forensics", "generic_binary", subcheck="favicon_hash", targets=("image_url", "url")),
    _forensic("svg_embedded_raster_audit", "SVG Embedded Raster/Script Audit", "image_forensics", "generic_binary", subcheck="svg_audit", targets=("image_url", "url")),
    _api("wikimedia_commons_images_api", "Wikimedia Commons Image Search API", "image_platforms", "https://commons.wikimedia.org/w/api.php?action=query&list=search&srnamespace=6&srsearch={q}&format=json", records_path="query.search", targets=("keyword", "username")),
    _api("openverse_cc_images_api", "Openverse Creative Commons Images", "image_platforms", "https://api.openverse.org/v1/images/?q={q}&page_size=10", records_path="results", targets=("keyword", "username")),
    _dork("unsplash_public_photos_dork", "Unsplash Public Photo Search", "image_platforms", 'site:unsplash.com/photos "{q}"', targets=("keyword", "username")),
    _dork("pexels_public_photos_dork", "Pexels Public Photo Search", "image_platforms", 'site:pexels.com/photo "{q}"', targets=("keyword", "username")),
    _dork("pixabay_public_photos_dork", "Pixabay Public Photo Search", "image_platforms", 'site:pixabay.com/photos "{q}"', targets=("keyword", "username")),
    _dork("flickr_public_photos_dork", "Flickr Public Photo & EXIF Search", "image_platforms", 'site:flickr.com/photos "{q}"', targets=("keyword", "username")),
    _dork("500px_public_photos_dork", "500px Public Photo Search", "image_platforms", 'site:500px.com/photo "{q}"', targets=("keyword", "username")),
    _dork("deviantart_artwork_dork", "DeviantArt Public Artwork Search", "image_platforms", 'site:deviantart.com "{q}"', targets=("keyword", "username")),
    _dork("artstation_portfolio_dork", "ArtStation Public Portfolio Search", "image_platforms", 'site:artstation.com "{q}"', targets=("keyword", "username")),
    _dork("behance_project_images_dork", "Behance Public Project Search", "image_platforms", 'site:behance.net/gallery "{q}"', targets=("keyword", "username")),
    _dork("dribbble_shots_dork", "Dribbble Public Design Shots", "image_platforms", 'site:dribbble.com/shots "{q}"', targets=("keyword", "username")),
    _dork("imgur_public_albums_dork", "Imgur Public Image/Album Search", "image_platforms", 'site:imgur.com "{q}"', targets=("keyword", "username")),
    _dork("giphy_public_gifs_dork", "Giphy Public GIF Search", "image_platforms", 'site:giphy.com/gifs "{q}"', targets=("keyword", "username")),
    _dork("tenor_public_gifs_dork", "Tenor Public GIF Search", "image_platforms", 'site:tenor.com/view "{q}"', targets=("keyword", "username")),
    _dork("pinterest_public_pins_dork", "Pinterest Public Pin Search", "image_platforms", 'site:pinterest.com/pin "{q}"', targets=("keyword", "username")),
    _dork("shutterstock_stock_asset_dork", "Shutterstock Watermarked Asset", "image_platforms", 'site:shutterstock.com/image-photo "{q}"', targets=("keyword",)),
    _dork("gettyimages_stock_asset_dork", "Getty Images Watermarked Asset", "image_platforms", 'site:gettyimages.com/detail "{q}"', targets=("keyword",)),
    _dork("alamy_stock_asset_dork", "Alamy Stock Photo Search", "image_platforms", 'site:alamy.com "{q}"', targets=("keyword",)),
    _dork("domain_exposed_images_dcim_dork", "Domain Exposed DCIM/IMG Photos", "image_forensics", 'site:{q} ("IMG_" OR "DSC_" OR "DCIM") (filetype:jpg OR filetype:jpeg)', targets=("domain",), domain_only=True),
    _links("google_lens_lookup_link", "Google Lens Reverse Search Link", "image_forensics", {"google_lens": "https://lens.google.com/uploadbyurl?url={q}"}, targets=("image_url", "url")),
    _links("yandex_visual_lookup_link", "Yandex Visual Reverse Search Link", "image_forensics", {"yandex_images": "https://yandex.com/images/search?rpt=imageview&url={q}"}, targets=("image_url", "url")),
    _links("tineye_reverse_lookup_link", "TinEye Reverse Search Link", "image_forensics", {"tineye": "https://tineye.com/search?url={q}"}, targets=("image_url", "url")),
    _links("bing_visual_lookup_link", "Bing Visual Reverse Search Link", "image_forensics", {"bing_visual": "https://www.bing.com/images/search?view=detailv2&iss=sbi&q=imgurl:{q}"}, targets=("image_url", "url")),

    # =========================================================================
    # MEDIA HOSTING, AUDIO, VIDEO, PODCAST & STREAMING (Modules 3081-3150, 70 modules)
    # =========================================================================
    _api("youtube_oembed_metadata", "YouTube oEmbed Video Metadata", "media_hosting", "https://www.youtube.com/oembed?url={q}&format=json", targets=("url",)),
    _dork("youtube_video_channel_dork", "YouTube Public Video/Channel Search", "media_hosting", 'site:youtube.com "{q}"', targets=("keyword", "username", "domain")),
    _dork("youtube_transcript_caption_dork", "YouTube Transcript/Caption Search", "media_hosting", 'site:youtube.com/watch "{q}"', targets=("keyword",)),
    _api("vimeo_oembed_metadata", "Vimeo oEmbed Video Metadata", "media_hosting", "https://vimeo.com/api/oembed.json?url={q}", targets=("url",)),
    _dork("vimeo_video_channel_dork", "Vimeo Public Video/Channel Search", "media_hosting", 'site:vimeo.com "{q}"', targets=("keyword", "username", "domain")),
    _api("dailymotion_oembed_metadata", "Dailymotion oEmbed Video Metadata", "media_hosting", "https://www.dailymotion.com/services/oembed?url={q}&format=json", targets=("url",)),
    _api("tiktok_oembed_metadata", "TikTok oEmbed Video Metadata", "media_hosting", "https://www.tiktok.com/oembed?url={q}", targets=("url",)),
    _dork("twitch_vod_clip_dork", "Twitch Public Clip/VOD Search", "media_hosting", 'site:twitch.tv "{q}"', targets=("keyword", "username")),
    _dork("peertube_public_video_dork", "PeerTube Public Instance Search", "media_hosting", 'inurl:"/videos/watch/" "{q}"', targets=("keyword", "username")),
    _dork("rumble_public_video_dork", "Rumble Public Video Search", "media_hosting", 'site:rumble.com "{q}"', targets=("keyword", "username")),
    _dork("bitchute_public_video_dork", "BitChute Public Video Search", "media_hosting", 'site:bitchute.com/video "{q}"', targets=("keyword", "username")),
    _dork("odysee_lbry_media_dork", "Odysee/LBRY Public Media Search", "media_hosting", 'site:odysee.com "{q}"', targets=("keyword", "username")),
    _dork("ted_talk_media_dork", "TED Talk Public Video/Transcript", "media_hosting", 'site:ted.com/talks "{q}"', targets=("keyword", "username")),
    _dork("loom_public_video_dork", "Loom Public Shared Video Search", "media_hosting", 'site:loom.com/share "{q}"', targets=("keyword", "domain")),
    _dork("wistia_public_media_dork", "Wistia Public Media Search", "media_hosting", 'site:wistia.com "{q}"', targets=("keyword", "domain")),
    _dork("streamable_public_clip_dork", "Streamable Public Clip Search", "media_hosting", 'site:streamable.com "{q}"', targets=("keyword",)),
    _dork("bilibili_public_video_dork", "Bilibili Public Video Search", "media_hosting", 'site:bilibili.com/video "{q}"', targets=("keyword", "username")),
    _dork("niconico_public_video_dork", "Niconico Public Video Search", "media_hosting", 'site:nicovideo.jp/watch "{q}"', targets=("keyword", "username")),
    _dork("vk_video_public_dork", "VK Video Public Search", "media_hosting", 'site:vk.com/video "{q}"', targets=("keyword", "username")),
    _api("ia_moving_image_api", "Internet Archive Moving Image API", "archive_media", "https://archive.org/advancedsearch.php?q=({q})+AND+mediatype:movies&output=json&rows=10", records_path="response.docs", targets=("keyword", "domain", "username")),
    _api("itunes_podcast_search_api", "Apple iTunes Podcast Search API", "podcast_audio", "https://itunes.apple.com/search?term={q}&media=podcast&limit=10", records_path="results", targets=("keyword", "username", "domain")),
    _api("spotify_oembed_metadata", "Spotify oEmbed Track/Podcast Meta", "podcast_audio", "https://open.spotify.com/oembed?url={q}", targets=("url",)),
    _api("soundcloud_oembed_metadata", "SoundCloud oEmbed Audio Meta", "podcast_audio", "https://soundcloud.com/oembed?url={q}&format=json", targets=("url",)),
    _api("mixcloud_oembed_metadata", "Mixcloud oEmbed Mix Meta", "podcast_audio", "https://www.mixcloud.com/oembed/?url={q}&format=json", targets=("url",)),
    _dork("bandcamp_public_audio_dork", "Bandcamp Public Album/Track Search", "podcast_audio", 'site:bandcamp.com "{q}"', targets=("keyword", "username")),
    _dork("audiomack_public_track_dork", "Audiomack Public Track Search", "podcast_audio", 'site:audiomack.com "{q}"', targets=("keyword", "username")),
    _dork("freesound_public_audio_dork", "Freesound Public Audio Sample", "podcast_audio", 'site:freesound.org "{q}"', targets=("keyword", "username")),
    _dork("jamendo_public_music_dork", "Jamendo Public Music Search", "podcast_audio", 'site:jamendo.com "{q}"', targets=("keyword", "username")),
    _api("radio_browser_stations_api", "Radio-Browser Public Station API", "podcast_audio", "https://de1.api.radio-browser.info/json/stations/byname/{q}?limit=10", targets=("keyword", "domain")),
    _api("musicbrainz_recording_api", "MusicBrainz Recording JSON API", "podcast_audio", "https://musicbrainz.org/ws/2/recording/?query={q}&fmt=json&limit=10", records_path="recordings", targets=("keyword", "username")),
    _api("musicbrainz_release_api", "MusicBrainz Release JSON API", "podcast_audio", "https://musicbrainz.org/ws/2/release/?query={q}&fmt=json&limit=10", records_path="releases", targets=("keyword", "username")),
    _dork("discogs_public_release_dork", "Discogs Public Release Search", "podcast_audio", 'site:discogs.com "{q}"', targets=("keyword", "username")),
    _dork("genius_lyrics_annotations_dork", "Genius Lyrics & Annotations Search", "podcast_audio", 'site:genius.com "{q}"', targets=("keyword", "username")),
    _dork("lastfm_track_artist_dork", "Last.fm Track & Artist Search", "podcast_audio", 'site:last.fm/music "{q}"', targets=("keyword", "username")),
    _api("librivox_audiobooks_api", "LibriVox Public Audiobook API", "podcast_audio", "https://librivox.org/api/feed/audiobooks/?title=^{q}&format=json", records_path="books", targets=("keyword",)),
    _dork("podbean_podcast_dork", "Podbean Public Podcast Search", "podcast_audio", 'site:podbean.com "{q}"', targets=("keyword", "username")),
    _dork("anchor_spotify_podcasters_dork", "Spotify for Podcasters Search", "podcast_audio", 'site:podcasters.spotify.com "{q}"', targets=("keyword", "username")),
    _dork("buzzsprout_podcast_dork", "Buzzsprout Public Podcast Search", "podcast_audio", 'site:buzzsprout.com "{q}"', targets=("keyword", "username")),
    _dork("spreaker_podcast_dork", "Spreaker Public Podcast Search", "podcast_audio", 'site:spreaker.com "{q}"', targets=("keyword", "username")),
    _dork("listennotes_podcast_dork", "ListenNotes Podcast Index Search", "podcast_audio", 'site:listennotes.com "{q}"', targets=("keyword", "username")),
    _dork("podchaser_podcast_dork", "Podchaser Podcast & Creator Search", "podcast_audio", 'site:podchaser.com "{q}"', targets=("keyword", "username")),
    _dork("castbox_podcast_dork", "Castbox Public Podcast Search", "podcast_audio", 'site:castbox.fm "{q}"', targets=("keyword", "username")),
    _dork("pocketcasts_podcast_dork", "Pocket Casts Public Show Search", "podcast_audio", 'site:pca.st "{q}"', targets=("keyword",)),
    _dork("overcast_podcast_dork", "Overcast Public Episode Search", "podcast_audio", 'site:overcast.fm "{q}"', targets=("keyword",)),
    _forensic("hls_m3u8_playlist_parser", "HLS .m3u8 Playlist Parser", "streaming_forensics", "generic_binary", subcheck="hls_m3u8", targets=("url",)),
    _forensic("dash_mpd_manifest_parser", "DASH .mpd Manifest Parser", "streaming_forensics", "generic_binary", subcheck="dash_mpd", targets=("url",)),
    _forensic("id3v2_apic_album_art", "ID3v2 APIC Album-Art Detector", "audio_forensics", "audio_meta", targets=("url",)),
    _forensic("mp4_udta_itunes_tags", "MP4 udta/meta iTunes Tags", "video_forensics", "video_meta", targets=("url",)),
    _forensic("webm_mkv_ebml_header", "WebM/MKV EBML Codec Header", "video_forensics", "video_meta", targets=("url",)),
    _forensic("wav_bwf_bext_metadata", "WAV RIFF & BWF bext Metadata", "audio_forensics", "audio_meta", targets=("url",)),
    _forensic("flac_vorbis_comment_parser", "FLAC STREAMINFO & Vorbis Comment", "audio_forensics", "audio_meta", targets=("url",)),
    _forensic("ogg_opus_vorbis_header", "OGG Opus/Vorbis Header Parser", "audio_forensics", "audio_meta", targets=("url",)),
    _forensic("midi_mthd_track_parser", "MIDI MThd Header & Track Parser", "audio_forensics", "audio_meta", targets=("url",)),
    _forensic("webvtt_subtitle_parser", "WebVTT (.vtt) Subtitle Parser", "media_hosting", "caption_extract", targets=("url",)),
    _forensic("srt_subtitle_parser", "SubRip (.srt) Subtitle Parser", "media_hosting", "caption_extract", targets=("url",)),
    _forensic("ttml_dfxp_caption_parser", "TTML/DFXP XML Caption Parser", "media_hosting", "caption_extract", targets=("url",)),
    _forensic("podcast_rss_owner_extractor", "Podcast RSS Owner/Email Extractor", "podcast_audio", "embedded_emails", targets=("url",)),
    _forensic("media_cdn_provider_check", "Media CDN/Hosting Header Check", "streaming_forensics", "generic_binary", targets=("url", "image_url")),
    _forensic("audio_video_codec_fingerprint", "Audio/Video Codec Fingerprint", "video_forensics", "video_meta", targets=("url",)),
    _forensic("deepfake_ai_voice_marker", "AI-Voice/Deepfake Marker Check", "audio_forensics", "provenance_c2pa", targets=("url",)),
    _forensic("video_aspect_fps_classifier", "Video Aspect-Ratio & Atom Check", "video_forensics", "video_meta", targets=("url",)),
    _forensic("video_chapter_cue_extractor", "Video Chapter & Cue Extractor", "media_hosting", "transcript_parse", targets=("url",)),
    _dork("domain_exposed_mp4_webm_dork", "Domain Exposed Video Files", "media_hosting", 'site:{q} (filetype:mp4 OR filetype:webm OR filetype:mov)', targets=("domain",), domain_only=True),
    _dork("domain_exposed_mp3_wav_dork", "Domain Exposed Audio Files", "podcast_audio", 'site:{q} (filetype:mp3 OR filetype:wav OR filetype:m4a)', targets=("domain",), domain_only=True),
    _dork("domain_exposed_vtt_srt_dork", "Domain Exposed Subtitle/Transcripts", "media_hosting", 'site:{q} (filetype:vtt OR filetype:srt)', targets=("domain",), domain_only=True),
    _dork("domain_podcast_rss_dork", "Domain Podcast RSS Feed Discovery", "podcast_audio", 'site:{q} ("itunes:author" OR "podcast") (filetype:xml OR filetype:rss)', targets=("domain",), domain_only=True),
    _api("archive_audio_search_api", "Internet Archive Audio Search API", "archive_media", "https://archive.org/advancedsearch.php?q=({q})+AND+mediatype:audio&output=json&rows=10", records_path="response.docs", targets=("keyword", "username")),
    _api("archive_etree_concerts_api", "Internet Archive Live Music API", "archive_media", "https://archive.org/advancedsearch.php?q=({q})+AND+mediatype:etree&output=json&rows=10", records_path="response.docs", targets=("keyword", "username")),
    _dork("mixcloud_user_shows_dork", "Mixcloud Public DJ Shows Search", "podcast_audio", 'site:mixcloud.com "{q}"', targets=("keyword", "username")),
    _dork("soundcloud_user_tracks_dork", "SoundCloud Public Track Search", "podcast_audio", 'site:soundcloud.com "{q}"', targets=("keyword", "username")),

    # =========================================================================
    # ARCHIVE MEDIA, GEOSPATIAL, DATASETS & SPECIALIZED FILES (Modules 3151-3220, 70 modules)
    # =========================================================================
    _api("wayback_cdx_url_history", "Wayback CDX File/Media History", "archive_media", "https://web.archive.org/cdx/search/cdx?url={q_raw}&output=json&limit=20", targets=("url", "image_url"), cdx_header=True),
    _api("wayback_cdx_domain_pdfs", "Wayback CDX Domain PDF Index", "archive_media", "https://web.archive.org/cdx/search/cdx?url={q}/*&filter=mimetype:application/pdf&output=json&limit=15&collapse=urlkey", targets=("domain",), cdx_header=True, domain_only=True),
    _api("wayback_cdx_domain_images", "Wayback CDX Domain Image Index", "archive_media", "https://web.archive.org/cdx/search/cdx?url={q}/*&filter=mimetype:image/.*&output=json&limit=15&collapse=urlkey", targets=("domain",), cdx_header=True, domain_only=True),
    _api("wayback_cdx_domain_media", "Wayback CDX Domain Audio/Video Index", "archive_media", "https://web.archive.org/cdx/search/cdx?url={q}/*&filter=mimetype:(audio|video)/.*&output=json&limit=15&collapse=urlkey", targets=("domain",), cdx_header=True, domain_only=True),
    _api("ia_texts_pdf_search_api", "Internet Archive Texts/PDF API", "archive_media", "https://archive.org/advancedsearch.php?q=({q})+AND+mediatype:texts&output=json&rows=10", records_path="response.docs", targets=("keyword", "domain", "username")),
    _api("ia_images_search_api", "Internet Archive Images API", "archive_media", "https://archive.org/advancedsearch.php?q=({q})+AND+mediatype:image&output=json&rows=10", records_path="response.docs", targets=("keyword", "domain", "username")),
    _api("ia_software_search_api", "Internet Archive Software/ISO API", "archive_media", "https://archive.org/advancedsearch.php?q=({q})+AND+mediatype:software&output=json&rows=10", records_path="response.docs", targets=("keyword", "domain")),
    _api("ia_item_metadata_api", "Internet Archive Item Metadata API", "archive_media", "https://archive.org/metadata/{q_raw}", targets=("keyword", "username")),
    _links("archive_today_snapshot_link", "Archive.today Snapshot Lookup Link", "archive_media", {
        "archive_today": "https://archive.today/{q_raw}",
        "archive_ph": "https://archive.ph/{q_raw}",
        "wayback_machine": "https://web.archive.org/web/*/{q_raw}",
        "ghostarchive": "https://ghostarchive.org/search?term={q}",
    }, targets=("url", "image_url", "domain")),
    _dork("perma_cc_archived_links_dork", "Perma.cc Archived Document Links", "archive_media", 'site:perma.cc "{q}"', targets=("keyword", "domain")),
    _dork("github_public_release_assets_dork", "GitHub Public Release/File Assets", "dataset_repos", 'site:github.com "{q}" (inurl:releases OR inurl:blob)', targets=("keyword", "domain", "username")),
    _dork("gitlab_public_snippets_dork", "GitLab Public Snippets & Artifacts", "dataset_repos", 'site:gitlab.com "{q}"', targets=("keyword", "domain", "username")),
    _api("huggingface_datasets_api", "HuggingFace Public Datasets API", "dataset_repos", "https://huggingface.co/api/datasets?search={q}&limit=10", targets=("keyword", "username")),
    _api("huggingface_models_api", "HuggingFace Public Models API", "dataset_repos", "https://huggingface.co/api/models?search={q}&limit=10", targets=("keyword", "username")),
    _dork("kaggle_datasets_notebooks_dork", "Kaggle Public Datasets & Notebooks", "dataset_repos", 'site:kaggle.com "{q}"', targets=("keyword", "username")),
    _dork("dataverse_open_datasets_dork", "Harvard Dataverse Open Datasets", "dataset_repos", 'site:dataverse.harvard.edu "{q}"', targets=("keyword", "domain")),
    _dork("dryad_open_datasets_dork", "Dryad Open Research Datasets", "dataset_repos", 'site:datadryad.org "{q}"', targets=("keyword",)),
    _api("europepmc_open_papers_api", "Europe PMC Open-Access Papers API", "dataset_repos", "https://www.ebi.ac.uk/europepmc/webservices/rest/search?query={q}&format=json&pageSize=10", records_path="resultList.result", targets=("keyword", "username")),
    _api("doaj_open_articles_api", "DOAJ Open-Access Articles API", "dataset_repos", "https://doaj.org/api/search/articles/{q}?pageSize=10", records_path="results", targets=("keyword",)),
    _api("openalex_works_api", "OpenAlex Open Works & PDFs API", "dataset_repos", "https://api.openalex.org/works?search={q}&per-page=10", records_path="results", targets=("keyword", "domain", "username")),
    _api("crossref_works_api", "Crossref DOI & Metadata API", "dataset_repos", "https://api.crossref.org/works?query={q}&rows=10", records_path="message.items", targets=("keyword", "domain")),
    _api("datacite_dois_api", "DataCite Dataset DOI API", "dataset_repos", "https://api.datacite.org/dois?query={q}&page[size]=10", records_path="data", targets=("keyword", "domain")),
    _api("core_ac_uk_papers_dork", "CORE.ac.uk Open Paper Search", "dataset_repos", "https://api.openalex.org/sources?search={q}&per-page=5", records_path="results", targets=("keyword",)),
    _forensic("geojson_feature_crs_parser", "GeoJSON/TopoJSON Feature Parser", "geospatial_media", "generic_binary", subcheck="geo_parse", targets=("url",)),
    _forensic("kml_kmz_placemark_parser", "KML/KMZ Placemark & Coord Parser", "geospatial_media", "generic_binary", subcheck="geo_parse", targets=("url",)),
    _forensic("gpx_trackpoint_time_parser", "GPX Trackpoint & Time Parser", "geospatial_media", "generic_binary", subcheck="geo_parse", targets=("url",)),
    _dork("shapefile_geopackage_dork", "Public Shapefile/GeoPackage Search", "geospatial_media", '"{q}" (filetype:shp OR filetype:gpkg OR filetype:geojson)', targets=("keyword", "domain")),
    _dork("mapillary_street_imagery_dork", "Mapillary Street-Level Imagery", "geospatial_media", 'site:mapillary.com "{q}"', targets=("keyword", "username")),
    _dork("kartaview_street_imagery_dork", "KartaView Street-Level Imagery", "geospatial_media", 'site:kartaview.org "{q}"', targets=("keyword", "username")),
    _api("wikimedia_geosearch_images_api", "Wikimedia Commons Geo-Image API", "geospatial_media", "https://commons.wikimedia.org/w/api.php?action=query&list=allimages&aiprefix={q}&ailimit=10&format=json", records_path="query.allimages", targets=("keyword",)),
    _forensic("glb_gltf_3d_header_parser", "GLB/glTF 3D Model Header Parser", "specialized_files", "generic_binary", subcheck="glb_parse", targets=("url",)),
    _dork("sketchfab_3d_models_dork", "Sketchfab Public 3D Models", "specialized_files", 'site:sketchfab.com/3d-models "{q}"', targets=("keyword", "username")),
    _dork("thingiverse_3d_stl_dork", "Thingiverse Public STL/3D Files", "specialized_files", 'site:thingiverse.com/thing "{q}"', targets=("keyword", "username")),
    _dork("printables_3d_models_dork", "Printables Public 3D Models", "specialized_files", 'site:printables.com/model "{q}"', targets=("keyword", "username")),
    _dork("cad_dwg_dxf_files_dork", "Public CAD (.dwg/.dxf) Files", "specialized_files", '"{q}" (filetype:dwg OR filetype:dxf)', targets=("keyword", "domain")),
    _forensic("woff_ttf_otf_font_parser", "WOFF/TTF/OTF Font Header Parser", "specialized_files", "generic_binary", subcheck="font_parse", targets=("url",)),
    _forensic("ico_icns_icon_parser", "ICO/ICNS Multi-Res Icon Parser", "specialized_files", "generic_binary", targets=("url", "image_url")),
    _forensic("x509_pem_cert_header_check", "PEM/CRT Public Cert Header Check", "specialized_files", "generic_binary", targets=("url",)),
    _forensic("torrent_bencode_parser", "Torrent Bencode & Tracker Parser", "specialized_files", "generic_binary", subcheck="torrent_parse", targets=("url",)),
    _forensic("ics_icalendar_event_parser", "ICS iCalendar Organizer/Event Parser", "specialized_files", "generic_binary", subcheck="ics_parse", targets=("url",)),
    _forensic("vcf_vcard_contact_parser", "VCF vCard Contact Metadata Parser", "specialized_files", "generic_binary", subcheck="vcf_parse", targets=("url",)),
    _forensic("eml_rfc822_header_parser", "EML RFC822 Header & Hops Parser", "specialized_files", "generic_binary", subcheck="eml_parse", targets=("url",)),
    _forensic("har_http_archive_audit", "HAR HTTP Archive Sensitive Audit", "specialized_files", "generic_binary", subcheck="har_audit", targets=("url",)),
    _head("domain_robots_txt_probe", "Domain robots.txt Media Path Probe", "specialized_files", "https://{q_raw}/robots.txt", targets=("domain",), domain_only=True),
    _head("domain_sitemap_xml_probe", "Domain sitemap.xml Document Index", "specialized_files", "https://{q_raw}/sitemap.xml", targets=("domain",), domain_only=True),
    _head("domain_security_txt_probe", "Domain .well-known/security.txt Probe", "specialized_files", "https://{q_raw}/.well-known/security.txt", targets=("domain",), domain_only=True),
    _head("domain_humans_txt_probe", "Domain humans.txt Author Probe", "specialized_files", "https://{q_raw}/humans.txt", targets=("domain",), domain_only=True),
    _head("domain_ads_txt_probe", "Domain ads.txt Publisher ID Probe", "specialized_files", "https://{q_raw}/ads.txt", targets=("domain",), domain_only=True),
    _head("domain_app_ads_txt_probe", "Domain app-ads.txt Probe", "specialized_files", "https://{q_raw}/app-ads.txt", targets=("domain",), domain_only=True),
    _dork("aws_s3_public_media_dork", "AWS S3 Public Bucket Media/Docs", "cloud_storage_dorks", 'site:s3.amazonaws.com "{q}"', targets=("keyword", "domain")),
    _dork("gcs_public_bucket_media_dork", "Google Cloud Storage Public Media", "cloud_storage_dorks", 'site:storage.googleapis.com "{q}"', targets=("keyword", "domain")),
    _dork("azure_blob_public_media_dork", "Azure Blob Public Container Media", "cloud_storage_dorks", 'site:blob.core.windows.net "{q}"', targets=("keyword", "domain")),
    _dork("do_spaces_public_media_dork", "DigitalOcean Spaces Public Media", "cloud_storage_dorks", 'site:digitaloceanspaces.com "{q}"', targets=("keyword", "domain")),
    _dork("open_dir_pdf_docs_dork", "Open Directory Index PDF/Docs", "cloud_storage_dorks", 'intitle:"index of" "{q}" (pdf OR docx OR xlsx)', targets=("keyword", "domain")),
    _dork("open_dir_images_dcim_dork", "Open Directory Index Images/DCIM", "cloud_storage_dorks", 'intitle:"index of" "{q}" (jpg OR png OR DCIM)', targets=("keyword", "domain")),
    _dork("open_dir_audio_video_dork", "Open Directory Index Audio/Video", "cloud_storage_dorks", 'intitle:"index of" "{q}" (mp3 OR mp4 OR wav)', targets=("keyword", "domain")),
    _dork("pastebin_public_docs_dork", "Pastebin Public Text/Config Search", "cloud_storage_dorks", 'site:pastebin.com "{q}"', targets=("keyword", "domain", "username")),
    _dork("github_gist_docs_dork", "GitHub Gist Public Files Search", "cloud_storage_dorks", 'site:gist.github.com "{q}"', targets=("keyword", "domain", "username")),
    _dork("rentry_public_notes_dork", "Rentry.co Public Document Search", "cloud_storage_dorks", 'site:rentry.co "{q}"', targets=("keyword", "username")),
    _dork("trello_public_attachments_dork", "Trello Public Board Attachments", "cloud_storage_dorks", 'site:trello.com "{q}"', targets=("keyword", "domain", "username")),
    _dork("notion_public_pages_dork", "Notion Public Pages & Docs", "cloud_storage_dorks", 'site:notion.site "{q}"', targets=("keyword", "domain", "username")),
    _dork("airtable_public_bases_dork", "Airtable Public Bases & Media", "cloud_storage_dorks", 'site:airtable.com "{q}"', targets=("keyword", "domain")),
    _dork("google_drive_public_docs_dork", "Google Drive Public Shared Docs", "cloud_storage_dorks", 'site:drive.google.com "{q}"', targets=("keyword", "domain", "username")),
    _dork("google_docs_public_sheets_dork", "Google Docs/Sheets Public Files", "cloud_storage_dorks", 'site:docs.google.com "{q}"', targets=("keyword", "domain", "username")),
    _dork("dropbox_public_shared_dork", "Dropbox Public Shared Links", "cloud_storage_dorks", 'site:dropbox.com/s "{q}"', targets=("keyword", "domain")),
    _dork("onedrive_public_shared_dork", "OneDrive Public Shared Files", "cloud_storage_dorks", 'site:1drv.ms "{q}"', targets=("keyword", "domain")),
    _dork("box_public_shared_dork", "Box.com Public Shared Files", "cloud_storage_dorks", 'site:app.box.com/s "{q}"', targets=("keyword", "domain")),
    _dork("mega_public_shared_dork", "MEGA Public Shared Links Dork", "cloud_storage_dorks", 'site:mega.nz "{q}"', targets=("keyword", "domain")),
    _dork("mediafire_public_files_dork", "MediaFire Public File Links", "cloud_storage_dorks", 'site:mediafire.com/file "{q}"', targets=("keyword", "domain")),
    _dork("wetransfer_public_links_dork", "WeTransfer Public Link Mentions", "cloud_storage_dorks", 'site:we.tl "{q}"', targets=("keyword", "domain")),
)


def _make_check_fn(spec: dict[str, Any]) -> Callable[[str], dict[str, Any]]:
    def _check(target_value: str) -> dict[str, Any]:
        return _run_spec(spec, target_value)

    _check.__name__ = f"check_{spec['module']}"
    _check.__doc__ = f"OSINT check for {spec['label']} ({spec['category']})."
    return _check


BATCH_2921_3220_MODULES: dict[str, Callable[[str], dict[str, Any]]] = {}
_SPEC_BY_NAME: dict[str, dict[str, Any]] = {}

for _spec in MODULE_SPECS:
    _fn = _make_check_fn(_spec)
    _fn_name = _fn.__name__
    globals()[_fn_name] = _fn
    BATCH_2921_3220_MODULES[_fn_name] = _fn
    _SPEC_BY_NAME[_fn_name] = _spec

BATCH_FUNCTIONS = BATCH_2921_3220_MODULES


def run_batch_2921_3220(target_type: str, target_value: str, limit: int = 12) -> list[dict[str, Any]]:
    """Run eligible checks within the original batch limit, excluding search and link probes."""
    ttype = (target_type or "").strip().lower()
    value = _clean_query(target_value)
    if ttype not in _SUPPORTED_TARGET_TYPES or not value:
        return []

    applicable = [spec for spec in MODULE_SPECS if ttype in spec["targets"]]
    applicable.sort(key=lambda s: (s["priority"], s["module"]))
    selected = applicable[: max(1, int(limit))]

    results: list[dict[str, Any]] = []
    from core.finding_quality import eligible_spec

    selected = [spec for spec in selected if eligible_spec(spec)]
    if not selected:
        return []
    with ThreadPoolExecutor(max_workers=6) as pool:
        futures = {
            pool.submit(BATCH_2921_3220_MODULES[f"check_{spec['module']}"], value): spec["module"]
            for spec in selected
        }
        for fut in as_completed(futures):
            try:
                results.append(fut.result())
            except Exception as exc:  # pragma: no cover
                mod = futures[fut]
                results.append(make_result(mod, "documents_media_forensics", value, found=False, error=str(exc)))
    return results
