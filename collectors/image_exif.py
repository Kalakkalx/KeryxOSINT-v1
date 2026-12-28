"""Collector #13: Image EXIF & Camera/Software Fingerprint Extractor.

Inspects locally cached or downloaded images for unstripped EXIF metadata:
camera model, software editor, creation date, and GPS coordinates if present.
"""

import io
import logging
from PIL import Image
from PIL.ExifTags import TAGS, GPSTAGS
import httpx

logger = logging.getLogger("KeryxOSINT_image_exif")


def _convert_to_degrees(value) -> float:
    try:
        d = float(value[0])
        m = float(value[1])
        s = float(value[2])
        return d + (m / 60.0) + (s / 3600.0)
    except Exception:
        return 0.0


def extract_exif(image_bytes: bytes) -> dict:
    findings = {
        "has_exif": False,
        "camera_make": "",
        "camera_model": "",
        "software": "",
        "datetime_original": "",
        "gps": None
    }

    try:
        img = Image.open(io.BytesIO(image_bytes))
        exif_raw = img._getexif()
        if not exif_raw:
            return findings

        findings["has_exif"] = True
        gps_info = {}

        for tag_id, value in exif_raw.items():
            tag = TAGS.get(tag_id, tag_id)
            if tag == "Make":
                findings["camera_make"] = str(value).strip()
            elif tag == "Model":
                findings["camera_model"] = str(value).strip()
            elif tag == "Software":
                findings["software"] = str(value).strip()
            elif tag in ("DateTimeOriginal", "DateTime"):
                findings["datetime_original"] = str(value).strip()
            elif tag == "GPSInfo":
                for t in value:
                    sub_tag = GPSTAGS.get(t, t)
                    gps_info[sub_tag] = value[t]

        if gps_info and "GPSLatitude" in gps_info and "GPSLongitude" in gps_info:
            lat = _convert_to_degrees(gps_info["GPSLatitude"])
            if gps_info.get("GPSLatitudeRef") == "S":
                lat = -lat
            lon = _convert_to_degrees(gps_info["GPSLongitude"])
            if gps_info.get("GPSLongitudeRef") == "W":
                lon = -lon

            findings["gps"] = {
                "latitude": round(lat, 6),
                "longitude": round(lon, 6),
                "maps_url": f"https://www.google.com/maps?q={round(lat, 6)},{round(lon, 6)}"
            }

    except Exception as e:
        logger.debug(f"EXIF parsing error: {e}")

    return findings


async def run(image_url: str, timeout: float = 5.0) -> dict:
    clean_url = image_url.strip()
    if not clean_url or not clean_url.startswith("http"):
        return {"status": "skipped", "findings": {}}

    headers = {"User-Agent": "KeryxOSINT/2.0"}
    try:
        async with httpx.AsyncClient(headers=headers, timeout=timeout, follow_redirects=True) as client:
            resp = await client.get(clean_url)
            if resp.status_code == 200 and len(resp.content) > 100:
                exif = extract_exif(resp.content)
                exif["url"] = clean_url
                return {
                    "status": "success" if exif["has_exif"] else "no_exif",
                    "findings": exif
                }
    except Exception as e:
        logger.debug(f"Image EXIF fetch error for {clean_url}: {e}")

    return {"status": "no_hits", "findings": {}}
