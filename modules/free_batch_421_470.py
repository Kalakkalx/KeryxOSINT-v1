"""Modules 421-470: Geospatial/Imagery/Aviation/Maritime GEOINT (421-445) & Multi-Chain Crypto/Web3 Forensics (446-470).

All 50 modules are 100% free, zero-API-key checks returning the MODULE_CONTRACT.md schema:
  {"module": str, "category": str, "found": bool, "identifier": str,
   "url": str | None, "data": dict, "error": str | None}
"""

from __future__ import annotations

import colorsys
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import html
import io
import json
import math
import random
import re
import threading
import time
from typing import Any, Callable
from urllib.parse import quote, urlparse

from PIL import Image

try:
    from modules.free_batch_01 import (
        make_result,
        safe_get,
        safe_head,
        safe_json,
        safe_post,
        safe_xml,
    )
    from modules.free_batch_321_370 import _dork_ddg_bing
except ImportError:  # pragma: no cover
    from free_batch_01 import (  # type: ignore
        make_result,
        safe_get,
        safe_head,
        safe_json,
        safe_post,
        safe_xml,
    )
    from free_batch_321_370 import _dork_ddg_bing  # type: ignore


_DESKTOP_UAS: tuple[str, ...] = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
)

_CACHE_LOCK = threading.Lock()
_CACHE: dict[str, tuple[float, Any]] = {}


def _headers(extra: dict[str, str] | None = None) -> dict[str, str]:
    hdrs = {
        "User-Agent": random.choice(_DESKTOP_UAS),
        "Accept-Language": "en-US,en;q=0.9",
    }
    if extra:
        hdrs.update(extra)
    return hdrs


def _parse_lat_lon(lat_lon: str) -> tuple[float, float] | None:
    m = re.match(r"^\s*(-?\d+(?:\.\d+)?)\s*[,;\s]\s*(-?\d+(?:\.\d+)?)\s*$", str(lat_lon or ""))
    if not m:
        return None
    lat, lon = float(m.group(1)), float(m.group(2))
    if not (-90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0):
        return None
    return lat, lon


def _haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371.0088
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(min(1.0, math.sqrt(a)))


def _download_capped_bytes(url: str, max_bytes: int = 5 * 1024 * 1024) -> tuple[bytes | None, Any, str | None]:
    resp, err, _ = safe_get(url, headers=_headers(), timeout=8, stream=True)
    if err or resp is None:
        return None, resp, err or "Download failed"
    if resp.status_code != 200:
        return None, resp, f"HTTP {resp.status_code}"
    chunks: list[bytes] = []
    size = 0
    for chunk in resp.iter_content(chunk_size=32768):
        if chunk:
            chunks.append(chunk)
            size += len(chunk)
            if size >= max_bytes:
                break
    return b"".join(chunks), resp, None


# =============================================================================
# PILLAR 5: GEOSPATIAL, IMAGERY, AVIATION & MARITIME GEOINT (421-445)
# =============================================================================

def check_perceptual_phash_and_whash(image_url: str) -> dict[str, Any]:
    """421. Compute dHash, pHash, wHash multi-hash fingerprints + HSV color signature for an image."""
    mod, cat = "perceptual_phash_and_whash", "Imagery Forensics"
    u = (image_url or "").strip()
    if not u.startswith(("http://", "https://")):
        return make_result(mod, cat, u, error="Invalid image URL")
    raw, resp, err = _download_capped_bytes(u)
    if err or not raw:
        return make_result(mod, cat, u, error=err or "Empty image")
    try:
        img = Image.open(io.BytesIO(raw)).convert("RGB")
    except Exception as exc:
        return make_result(mod, cat, u, error=f"Image decode failed: {exc}")

    # dHash (9x8 -> 64 bits)
    gray_d = img.convert("L").resize((9, 8), Image.Resampling.LANCZOS)
    dpix = list(gray_d.getdata())
    d_bits = [1 if dpix[r * 9 + c] > dpix[r * 9 + c + 1] else 0 for r in range(8) for c in range(8)]
    dhash_hex = f"{int(''.join(map(str, d_bits)), 2):016x}"

    # pHash (32x32 2D DCT -> top-left 8x8 -> 64 bits)
    gray_p = img.convert("L").resize((32, 32), Image.Resampling.LANCZOS)
    pmat = [[gray_p.getpixel((x, y)) for x in range(32)] for y in range(32)]
    dct_low: list[float] = []
    for u_i in range(8):
        row_c = [math.cos((2 * y + 1) * u_i * math.pi / 64.0) for y in range(32)]
        for v_i in range(8):
            col_c = [math.cos((2 * x + 1) * v_i * math.pi / 64.0) for x in range(32)]
            val = sum(pmat[y][x] * row_c[y] * col_c[x] for y in range(32) for x in range(32))
            dct_low.append(val)
    ac_vals = sorted(dct_low[1:])
    median_ac = ac_vals[len(ac_vals) // 2]
    p_bits = [1 if v > median_ac else 0 for v in dct_low]
    phash_hex = f"{int(''.join(map(str, p_bits)), 2):016x}"

    # wHash (16x16 Haar-like LL low-band 8x8 -> 64 bits)
    gray_w = img.convert("L").resize((16, 16), Image.Resampling.LANCZOS)
    ll = []
    for y in range(0, 16, 2):
        for x in range(0, 16, 2):
            avg = (gray_w.getpixel((x, y)) + gray_w.getpixel((x + 1, y)) + gray_w.getpixel((x, y + 1)) + gray_w.getpixel((x + 1, y + 1))) / 4.0
            ll.append(avg)
    ll_sorted = sorted(ll)
    ll_med = ll_sorted[len(ll_sorted) // 2]
    w_bits = [1 if v > ll_med else 0 for v in ll]
    whash_hex = f"{int(''.join(map(str, w_bits)), 2):016x}"

    # Compact 8-bin hue signature
    small_rgb = img.resize((32, 32), Image.Resampling.BILINEAR)
    hue_bins = [0] * 8
    for r_v, g_v, b_v in small_rgb.getdata():
        h_v, s_v, v_v = colorsys.rgb_to_hsv(r_v / 255.0, g_v / 255.0, b_v / 255.0)
        if s_v >= 0.15 and v_v >= 0.15:
            hue_bins[min(7, int(h_v * 8))] += 1

    return make_result(
        mod,
        cat,
        u,
        found=True,
        url=u,
        data={
            "width": img.width,
            "height": img.height,
            "dhash": dhash_hex,
            "phash": phash_hex,
            "whash": whash_hex,
            "hsv_hue_bins": hue_bins,
        },
    )


def extract_c2pa_ai_content_credentials(image_url: str) -> dict[str, Any]:
    """422. Inspect PNG/JPEG chunks & XMP headers for C2PA or Stable Diffusion/Midjourney/ComfyUI AI signatures."""
    mod, cat = "c2pa_ai_content_credentials", "Imagery Forensics"
    u = (image_url or "").strip()
    if not u.startswith(("http://", "https://")):
        return make_result(mod, cat, u, error="Invalid image URL")
    raw, _, err = _download_capped_bytes(u, max_bytes=2 * 1024 * 1024)
    if err or not raw:
        return make_result(mod, cat, u, error=err or "Empty image")

    text_scan = raw.decode("latin-1", errors="ignore")
    markers: list[str] = []
    for sig, label in (
        ("jumb", "C2PA JUMBF Container"),
        ("c2pa", "C2PA Content Credentials"),
        ("Midjourney", "Midjourney AI Signature"),
        ("ComfyUI", "ComfyUI Workflow Metadata"),
        ("Steps:", "Stable Diffusion Generation Parameters"),
        ("Negative prompt:", "Stable Diffusion Prompt Block"),
        ("DALL-E", "DALL-E Signature"),
        ("Adobe Firefly", "Adobe Firefly C2PA"),
    ):
        if sig.lower() in text_scan.lower() and label not in markers:
            markers.append(label)

    if not markers:
        return make_result(mod, cat, u, found=False)
    return make_result(mod, cat, u, found=True, url=u, data={"ai_generated_detected": True, "markers": markers})


def generate_reverse_image_pivot_links(image_url: str) -> dict[str, Any]:
    """423. Generate Yandex Images, Google Lens, Bing Visual Search, and TinEye reverse image lookup URLs."""
    mod, cat = "reverse_image_pivot_links", "Imagery Forensics"
    u = (image_url or "").strip()
    if not u.startswith(("http://", "https://")):
        return make_result(mod, cat, u, error="Invalid image URL")
    q = quote(u, safe="")
    links = {
        "yandex_images": f"https://yandex.com/images/search?rpt=imageview&url={q}",
        "google_lens": f"https://lens.google.com/uploadbyurl?url={q}",
        "bing_visual_search": f"https://www.bing.com/images/search?view=detailv2&iss=sbi&form=SBIIRP&q=imgurl:{q}",
        "tineye": f"https://tineye.com/search?url={q}",
    }
    return make_result(mod, cat, u, found=True, url=links["yandex_images"], data={"pivot_links": links})


def check_opensky_live_aircraft_icao24(icao24: str) -> dict[str, Any]:
    """424. Query OpenSky Network live state vectors for ICAO24 transponder hex."""
    mod, cat = "opensky_live_aircraft_icao24", "Aviation GEOINT"
    hx = (icao24 or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{6}", hx):
        return make_result(mod, cat, icao24, error="Invalid 6-hex ICAO24")
    ep = f"https://opensky-network.org/api/states/all?icao24={hx}"
    resp, err, meta = safe_get(ep, headers=_headers(), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, hx, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(mod, cat, hx, data=meta, error=f"HTTP {resp.status_code}")
    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not payload.get("states"):
        return make_result(mod, cat, hx, found=False)
    s = payload["states"][0]
    return make_result(
        mod,
        cat,
        hx,
        found=True,
        url=f"https://globe.adsbexchange.com/?icao={hx}",
        data={
            "icao24": s[0], "callsign": (s[1] or "").strip(), "origin_country": s[2],
            "longitude": s[5], "latitude": s[6], "baro_altitude_m": s[7],
            "on_ground": s[8], "velocity_ms": s[9], "true_track_deg": s[10],
        },
    )


def check_opensky_bounding_box(lat_lon: str) -> dict[str, Any]:
    """425. Query OpenSky Network aircraft inside +/-0.45 deg bounding box around lat,lon."""
    mod, cat = "opensky_bounding_box", "Aviation GEOINT"
    coords = _parse_lat_lon(lat_lon)
    if not coords:
        return make_result(mod, cat, lat_lon, error="Expected 'lat,lon'")
    lat, lon = coords
    ep = f"https://opensky-network.org/api/states/all?lamin={lat-0.45:.4f}&lomin={lon-0.45:.4f}&lamax={lat+0.45:.4f}&lomax={lon+0.45:.4f}"
    resp, err, meta = safe_get(ep, headers=_headers(), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, lat_lon, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(mod, cat, lat_lon, data=meta, error=f"HTTP {resp.status_code}")
    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not payload.get("states"):
        return make_result(mod, cat, lat_lon, found=False)
    aircraft = [
        {"icao24": s[0], "callsign": (s[1] or "").strip(), "country": s[2], "lat": s[6], "lon": s[5], "alt_m": s[7]}
        for s in (payload.get("states") or [])[:20] if isinstance(s, list) and len(s) >= 8
    ]
    return make_result(mod, cat, f"{lat},{lon}", found=bool(aircraft), url=ep, data={"aircraft_count": len(aircraft), "aircraft": aircraft})


_MMSI_MIDS: dict[str, str] = {
    "211": "Germany", "218": "Germany", "224": "Spain", "226": "France", "227": "France", "228": "France",
    "232": "United Kingdom", "233": "United Kingdom", "234": "United Kingdom", "235": "United Kingdom",
    "244": "Netherlands", "245": "Netherlands", "246": "Netherlands", "247": "Italy", "257": "Norway",
    "258": "Norway", "259": "Norway", "265": "Sweden", "266": "Sweden", "273": "Russia",
    "303": "United States (Alaska)", "316": "Canada", "338": "United States", "366": "United States",
    "367": "United States", "368": "United States", "369": "United States", "351": "Panama",
    "352": "Panama", "353": "Panama", "354": "Panama", "370": "Panama", "371": "Panama",
    "372": "Panama", "412": "China", "413": "China", "414": "China", "416": "Taiwan",
    "419": "India", "431": "Japan", "432": "Japan", "440": "South Korea", "441": "South Korea",
    "477": "Hong Kong", "503": "Australia", "512": "New Zealand", "525": "Indonesia",
    "533": "Malaysia", "538": "Marshall Islands", "548": "Philippines", "563": "Singapore",
    "564": "Singapore", "565": "Singapore", "566": "Singapore", "636": "Liberia", "637": "Liberia",
}


def decode_maritime_mmsi_mid(mmsi: str) -> dict[str, Any]:
    """426. Decode 9-digit Maritime Mobile Service Identity (MMSI) country/flag or station role."""
    mod, cat = "decode_maritime_mmsi_mid", "Maritime GEOINT"
    m = re.sub(r"\s+", "", str(mmsi or ""))
    if not re.fullmatch(r"\d{9}", m):
        return make_result(mod, cat, m or str(mmsi), found=False, error="Invalid 9-digit MMSI")

    station_type = "Ship Station"
    mid = m[:3]
    if m.startswith("00"):
        station_type = "Coast Radio Station"
        mid = m[2:5]
    elif m.startswith("111"):
        station_type = "SAR Aircraft"
        mid = m[3:6]
    elif m.startswith("0"):
        station_type = "Group of Ships"
        mid = m[1:4]
    elif m.startswith(("970", "972", "974", "98")):
        station_type = "AIS / EPIRB / Craft Associated with Parent Ship"

    flag_state = _MMSI_MIDS.get(mid)
    return make_result(
        mod,
        cat,
        m,
        found=True,
        url=f"https://www.marinetraffic.com/en/ais/details/ships/mmsi:{m}",
        data={
            "mmsi": m,
            "mid": mid,
            "station_type": station_type,
            "flag_state": flag_state or f"Maritime MID {mid}",
        },
    )


def check_celestrak_satellite_tle(name: str) -> dict[str, Any]:
    """427. Query CelesTrak active GP orbital elements JSON by satellite name."""
    mod, cat = "celestrak_satellite_tle", "Satellite GEOINT"
    sat = (name or "").strip()
    if not sat:
        return make_result(mod, cat, sat, error="Empty satellite name")
    ep = f"https://celestrak.org/NORAD/elements/gp.php?NAME={quote(sat, safe='')}&FORMAT=json"
    resp, err, meta = safe_get(ep, headers=_headers(), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, sat, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(mod, cat, sat, data=meta, error=f"HTTP {resp.status_code}")
    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, list) or not payload:
        return make_result(mod, cat, sat, found=False)
    return make_result(mod, cat, sat, found=True, url=ep, data={"match_count": len(payload), "satellites": payload[:5]})


def check_nasa_eonet_natural_events(lat_lon: str) -> dict[str, Any]:
    """428. Query NASA EONET open natural events near coordinates."""
    mod, cat = "nasa_eonet_natural_events", "Geospatial Events"
    coords = _parse_lat_lon(lat_lon)
    if not coords:
        return make_result(mod, cat, lat_lon, error="Expected 'lat,lon'")
    lat, lon = coords
    ep = "https://eonet.gsfc.nasa.gov/api/v3/events?status=open&limit=20"
    resp, err, meta = safe_get(ep, headers=_headers(), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, lat_lon, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(mod, cat, lat_lon, data=meta, error=f"HTTP {resp.status_code}")
    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(mod, cat, lat_lon, error=j_err or "Invalid JSON")
    nearby: list[dict[str, Any]] = []
    for ev in payload.get("events") or []:
        if not isinstance(ev, dict):
            continue
        for geo in ev.get("geometry") or []:
            c = geo.get("coordinates") if isinstance(geo, dict) else None
            if isinstance(c, list) and len(c) >= 2 and isinstance(c[0], (int, float)):
                dist = _haversine_km(lat, lon, float(c[1]), float(c[0]))
                if dist <= 500.0:
                    nearby.append({"id": ev.get("id"), "title": ev.get("title"), "distance_km": round(dist, 1), "date": geo.get("date")})
                    break
    if not nearby:
        return make_result(mod, cat, f"{lat},{lon}", found=False)
    return make_result(mod, cat, f"{lat},{lon}", found=True, url=ep, data={"nearby_events": nearby})


def check_usgs_earthquakes_nearby(lat_lon: str) -> dict[str, Any]:
    """429. Query USGS Earthquake API within 100km radius."""
    mod, cat = "usgs_earthquakes_nearby", "Geospatial Events"
    coords = _parse_lat_lon(lat_lon)
    if not coords:
        return make_result(mod, cat, lat_lon, error="Expected 'lat,lon'")
    lat, lon = coords
    ep = f"https://earthquake.usgs.gov/fdsnws/event/1/query?format=geojson&latitude={lat}&longitude={lon}&maxradiuskm=100&limit=10"
    resp, err, meta = safe_get(ep, headers=_headers(), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, lat_lon, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(mod, cat, lat_lon, data=meta, error=f"HTTP {resp.status_code}")
    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(mod, cat, lat_lon, error=j_err or "Invalid JSON")
    feats = payload.get("features") or []
    if not feats:
        return make_result(mod, cat, f"{lat},{lon}", found=False)
    quakes = [
        {"mag": (f.get("properties") or {}).get("mag"), "place": (f.get("properties") or {}).get("place"), "time_ms": (f.get("properties") or {}).get("time")}
        for f in feats[:10] if isinstance(f, dict)
    ]
    return make_result(mod, cat, f"{lat},{lon}", found=True, url=ep, data={"count": len(quakes), "earthquakes": quakes})


def _overpass_query(lat: float, lon: float, tag_kv: str, radius: int) -> tuple[list[dict[str, Any]], str | None]:
    ql = f'[out:json][timeout:8];node[{tag_kv}](around:{radius},{lat},{lon});out body 25;'
    resp, err, _ = safe_post("https://overpass-api.de/api/interpreter", data={"data": ql}, headers=_headers(), timeout=8)
    if err or resp is None:
        return [], err or "Request failed"
    if resp.status_code != 200:
        return [], f"HTTP {resp.status_code}"
    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return [], j_err or "Invalid JSON"
    els = payload.get("elements") or []
    return [{"id": e.get("id"), "lat": e.get("lat"), "lon": e.get("lon"), "tags": e.get("tags")} for e in els[:25] if isinstance(e, dict)], None


def check_overpass_cctv_surveillance_map(lat_lon: str) -> dict[str, Any]:
    """430. Query OpenStreetMap Overpass surveillance cameras within 500m."""
    mod, cat = "overpass_cctv_surveillance_map", "Physical GEOINT"
    coords = _parse_lat_lon(lat_lon)
    if not coords:
        return make_result(mod, cat, lat_lon, error="Expected 'lat,lon'")
    els, err = _overpass_query(coords[0], coords[1], '"man_made"="surveillance"', 500)
    if err:
        return make_result(mod, cat, lat_lon, error=err)
    return make_result(mod, cat, lat_lon, found=bool(els), url=f"https://www.openstreetmap.org/#map=17/{coords[0]}/{coords[1]}", data={"camera_count": len(els), "cameras": els})


def check_overpass_telecom_masts(lat_lon: str) -> dict[str, Any]:
    """431. Query OpenStreetMap Overpass telecom masts within 1000m."""
    mod, cat = "overpass_telecom_masts", "Physical GEOINT"
    coords = _parse_lat_lon(lat_lon)
    if not coords:
        return make_result(mod, cat, lat_lon, error="Expected 'lat,lon'")
    els, err = _overpass_query(coords[0], coords[1], '"man_made"="mast"', 1000)
    if err:
        return make_result(mod, cat, lat_lon, error=err)
    return make_result(mod, cat, lat_lon, found=bool(els), url=f"https://www.openstreetmap.org/#map=16/{coords[0]}/{coords[1]}", data={"mast_count": len(els), "masts": els})


def check_wikivoyage_city_intel(city: str) -> dict[str, Any]:
    """432. Query Wikivoyage API for city overview extract."""
    mod, cat = "wikivoyage_city_intel", "Location Intel"
    c = (city or "").strip()
    if not c:
        return make_result(mod, cat, c, error="Empty city")
    ep = f"https://en.wikivoyage.org/w/api.php?action=query&prop=extracts&exintro=1&explaintext=1&titles={quote(c, safe='')}&format=json"
    resp, err, meta = safe_get(ep, headers=_headers(), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, c, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(mod, cat, c, data=meta, error=f"HTTP {resp.status_code}")
    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(mod, cat, c, error=j_err or "Invalid JSON")
    pages = ((payload.get("query") or {}).get("pages")) or {}
    for pid, page in pages.items():
        if str(pid) != "-1" and isinstance(page, dict) and page.get("extract"):
            return make_result(mod, cat, c, found=True, url=f"https://en.wikivoyage.org/wiki/{quote(c.replace(' ', '_'), safe='')}", data={"title": page.get("title"), "extract": str(page["extract"])[:600]})
    return make_result(mod, cat, c, found=False)


def check_timezone_from_coordinates(lat_lon: str) -> dict[str, Any]:
    """433. Resolve IANA timezone and UTC offset from lat,lon coordinates."""
    mod, cat = "timezone_from_coordinates", "Location Intel"
    coords = _parse_lat_lon(lat_lon)
    if not coords:
        return make_result(mod, cat, lat_lon, error="Expected 'lat,lon'")
    lat, lon = coords
    tz_name = None
    utc_offset_sec = None
    try:
        from timezonefinder import TimezoneFinder  # type: ignore
        tz_name = TimezoneFinder().timezone_at(lat=lat, lng=lon)
    except Exception:
        pass
    if not tz_name:
        r, e, _ = safe_get(f"https://api.open-meteo.com/v1/forecast?latitude={lat}&longitude={lon}&timezone=auto", headers=_headers(), timeout=6)
        if not e and r is not None and r.status_code == 200:
            p, je = safe_json(r)
            if not je and isinstance(p, dict):
                tz_name = p.get("timezone")
                utc_offset_sec = p.get("utc_offset_seconds")
    if not tz_name:
        est_off = round(lon / 15.0)
        tz_name = f"UTC{'+' if est_off >= 0 else ''}{est_off} (Solar Approx)"
        utc_offset_sec = est_off * 3600
    return make_result(mod, cat, f"{lat},{lon}", found=True, data={"timezone": tz_name, "utc_offset_seconds": utc_offset_sec})


def check_osm_nominatim_polygon(query: str) -> dict[str, Any]:
    """434. Query OpenStreetMap Nominatim for location coordinates, bounding box, and GeoJSON polygon."""
    mod, cat = "osm_nominatim_polygon", "Location Intel"
    q = (query or "").strip()
    if not q:
        return make_result(mod, cat, q, error="Empty query")
    ep = f"https://nominatim.openstreetmap.org/search?q={quote(q, safe='')}&format=json&polygon_geojson=1&limit=1"
    resp, err, meta = safe_get(ep, headers={"User-Agent": "KeryxOSINTOSINT/1.0 (local research)"}, timeout=8)
    if err or resp is None:
        return make_result(mod, cat, q, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(mod, cat, q, data=meta, error=f"HTTP {resp.status_code}")
    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, list) or not payload:
        return make_result(mod, cat, q, found=False)
    top = payload[0]
    return make_result(
        mod,
        cat,
        q,
        found=True,
        url=f"https://www.openstreetmap.org/?mlat={top.get('lat')}&mlon={top.get('lon')}",
        data={"display_name": top.get("display_name"), "lat": top.get("lat"), "lon": top.get("lon"), "boundingbox": top.get("boundingbox"), "geojson_type": (top.get("geojson") or {}).get("type")},
    )


def generate_street_imagery_pivot_links(lat_lon: str) -> dict[str, Any]:
    """435. Generate Mapillary, KartaView, and Google Street View pivot links."""
    mod, cat = "street_imagery_pivot_links", "Location Intel"
    coords = _parse_lat_lon(lat_lon)
    if not coords:
        return make_result(mod, cat, lat_lon, error="Expected 'lat,lon'")
    lat, lon = coords
    links = {
        "mapillary": f"https://www.mapillary.com/app/?lat={lat}&lng={lon}&z=17",
        "kartaview": f"https://kartaview.org/map/@{lat},{lon},17z",
        "google_street_view": f"https://www.google.com/maps/@?api=1&map_action=pano&viewpoint={lat},{lon}",
    }
    return make_result(mod, cat, f"{lat},{lon}", found=True, url=links["mapillary"], data={"pivot_links": links})


def check_wikimedia_geo_images_nearby(lat_lon: str) -> dict[str, Any]:
    """436. Query Wikimedia Commons geosearch within 1000m."""
    mod, cat = "wikimedia_geo_images_nearby", "Location Intel"
    coords = _parse_lat_lon(lat_lon)
    if not coords:
        return make_result(mod, cat, lat_lon, error="Expected 'lat,lon'")
    lat, lon = coords
    ep = f"https://commons.wikimedia.org/w/api.php?action=query&list=geosearch&gscoord={lat}|{lon}&gsradius=1000&gslimit=10&format=json"
    resp, err, meta = safe_get(ep, headers=_headers(), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, lat_lon, data=meta, error=err)
    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(mod, cat, lat_lon, error=j_err or "Invalid JSON")
    geos = ((payload.get("query") or {}).get("geosearch")) or []
    if not geos:
        return make_result(mod, cat, f"{lat},{lon}", found=False)
    return make_result(mod, cat, f"{lat},{lon}", found=True, url=f"https://commons.wikimedia.org/?curid={geos[0].get('pageid')}", data={"count": len(geos), "items": geos[:10]})


def check_open_meteo_current_weather(lat_lon: str) -> dict[str, Any]:
    """437. Query Open-Meteo current weather for coordinates."""
    mod, cat = "open_meteo_current_weather", "Location Intel"
    coords = _parse_lat_lon(lat_lon)
    if not coords:
        return make_result(mod, cat, lat_lon, error="Expected 'lat,lon'")
    lat, lon = coords
    ep = f"https://api.open-meteo.com/v1/forecast?latitude={lat}&longitude={lon}&current_weather=true"
    resp, err, meta = safe_get(ep, headers=_headers(), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, lat_lon, data=meta, error=err)
    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not payload.get("current_weather"):
        return make_result(mod, cat, lat_lon, found=False)
    return make_result(mod, cat, f"{lat},{lon}", found=True, url=ep, data={"current_weather": payload["current_weather"], "elevation": payload.get("elevation")})


def calculate_haversine_bearing(coord_pair: str) -> dict[str, Any]:
    """438. Compute Haversine distance (km/miles) and initial compass bearing for 'lat1,lon1|lat2,lon2'."""
    mod, cat = "calculate_haversine_bearing", "Location Intel"
    parts = str(coord_pair or "").split("|", 1)
    if len(parts) != 2:
        return make_result(mod, cat, coord_pair, error="Expected 'lat1,lon1|lat2,lon2'")
    c1, c2 = _parse_lat_lon(parts[0]), _parse_lat_lon(parts[1])
    if not c1 or not c2:
        return make_result(mod, cat, coord_pair, error="Invalid coordinate pair")
    lat1, lon1 = c1
    lat2, lon2 = c2
    km = _haversine_km(lat1, lon1, lat2, lon2)
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dl = math.radians(lon2 - lon1)
    x = math.sin(dl) * math.cos(p2)
    y = math.cos(p1) * math.sin(p2) - math.sin(p1) * math.cos(p2) * math.cos(dl)
    bearing = (math.degrees(math.atan2(x, y)) + 360.0) % 360.0
    return make_result(
        mod,
        cat,
        coord_pair,
        found=True,
        data={"distance_km": round(km, 3), "distance_miles": round(km * 0.621371, 3), "initial_bearing_deg": round(bearing, 2)},
    )


def check_image_qr_barcode_scanner(image_url: str) -> dict[str, Any]:
    """439. Scan remote image for embedded QR/barcodes if cv2/pyzbar is available."""
    mod, cat = "image_qr_barcode_scanner", "Imagery Forensics"
    u = (image_url or "").strip()
    if not u.startswith(("http://", "https://")):
        return make_result(mod, cat, u, error="Invalid image URL")
    raw, _, err = _download_capped_bytes(u)
    if err or not raw:
        return make_result(mod, cat, u, error=err or "Empty image")
    decoded: list[str] = []
    try:
        from pyzbar.pyzbar import decode as zbar_decode  # type: ignore
        img = Image.open(io.BytesIO(raw))
        decoded = [obj.data.decode("utf-8", errors="ignore") for obj in zbar_decode(img) if obj.data]
    except Exception:
        try:
            import cv2  # type: ignore
            import numpy as np  # type: ignore
            arr = np.frombuffer(raw, np.uint8)
            mat = cv2.imdecode(arr, cv2.IMREAD_COLOR)
            val, _, _ = cv2.QRCodeDetector().detectAndDecode(mat)
            if val:
                decoded = [val]
        except Exception:
            return make_result(mod, cat, u, found=False, data={"note": "Optional cv2/pyzbar QR decoder not installed"})
    if not decoded:
        return make_result(mod, cat, u, found=False)
    return make_result(mod, cat, u, found=True, url=u, data={"qr_payloads": decoded})


def check_image_ocr_text_extractor(image_url: str) -> dict[str, Any]:
    """440. Extract text via pytesseract if installed or embedded text metadata, emitting emails/handles."""
    mod, cat = "image_ocr_text_extractor", "Imagery Forensics"
    u = (image_url or "").strip()
    if not u.startswith(("http://", "https://")):
        return make_result(mod, cat, u, error="Invalid image URL")
    raw, _, err = _download_capped_bytes(u)
    if err or not raw:
        return make_result(mod, cat, u, error=err or "Empty image")
    extracted_txt = ""
    source = "metadata_fallback"
    try:
        import pytesseract  # type: ignore
        img = Image.open(io.BytesIO(raw))
        extracted_txt = (pytesseract.image_to_string(img) or "").strip()
        source = "pytesseract"
    except Exception:
        try:
            img = Image.open(io.BytesIO(raw))
            extracted_txt = " ".join(f"{k}: {v}" for k, v in (img.info or {}).items() if isinstance(v, (str, bytes))).strip()
        except Exception:
            pass

    emails = list(dict.fromkeys(re.findall(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", extracted_txt)))
    handles = list(dict.fromkeys(h.lstrip("@") for h in re.findall(r"(?<![a-zA-Z0-9._%+-])@[A-Za-z0-9_]{3,30}", extracted_txt)))
    if not extracted_txt and not emails and not handles:
        return make_result(mod, cat, u, found=False)
    return make_result(mod, cat, u, found=True, url=u, data={"source": source, "text_excerpt": extracted_txt[:500], "emails": emails, "pivot_usernames": handles})


def check_media_http_headers_forensics(media_url: str) -> dict[str, Any]:
    """441. Inspect remote media headers (Last-Modified, ETag, x-amz-meta-*, CDN cache age)."""
    mod, cat = "media_http_headers_forensics", "Media Forensics"
    u = (media_url or "").strip()
    if not u.startswith(("http://", "https://")):
        return make_result(mod, cat, u, error="Invalid URL")
    resp, err, meta = safe_head(u, headers=_headers(), timeout=8)
    if err or resp is None or resp.status_code == 405:
        resp, err, meta = safe_get(u, headers=_headers({"Range": "bytes=0-65535"}), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, u, data=meta, error=err)
    amz = {k: v for k, v in resp.headers.items() if k.lower().startswith("x-amz-meta-")}
    info = {
        "http_status": resp.status_code,
        "last_modified": resp.headers.get("Last-Modified"),
        "etag": resp.headers.get("ETag"),
        "age_seconds": resp.headers.get("Age"),
        "content_type": resp.headers.get("Content-Type"),
        "content_length": resp.headers.get("Content-Length"),
        "amz_meta": amz,
    }
    has_sig = any(v for v in (info["last_modified"], info["etag"], amz))
    return make_result(mod, cat, u, found=bool(has_sig), url=u if has_sig else None, data=info)


def check_youtube_video_upload_timestamp(video_url: str) -> dict[str, Any]:
    """442. Fetch YouTube watch HTML to extract uploadDate, publishDate, channelId, and keywords."""
    mod, cat = "youtube_video_upload_timestamp", "Media Forensics"
    u = (video_url or "").strip()
    if "youtube.com" not in u.lower() and "youtu.be" not in u.lower():
        return make_result(mod, cat, u, error="Not a YouTube video URL")
    resp, err, meta = safe_get(u, headers=_headers(), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, u, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(mod, cat, u, data=meta, error=f"HTTP {resp.status_code}")
    body = resp.text or ""
    up = re.search(r'"uploadDate"\s*:\s*"([^"]+)"', body)
    pub = re.search(r'"publishDate"\s*:\s*"([^"]+)"', body)
    ch = re.search(r'"channelId"\s*:\s*"(UC[A-Za-z0-9_-]{20,})"', body)
    kw = re.search(r'"keywords"\s*:\s*(\[[^\]]{1,500}\])', body)
    keywords = []
    if kw:
        try:
            keywords = json.loads(kw.group(1))
        except Exception:
            pass
    if not up and not pub and not ch:
        return make_result(mod, cat, u, found=False)
    return make_result(
        mod,
        cat,
        u,
        found=True,
        url=u,
        data={"upload_date": up.group(1) if up else None, "publish_date": pub.group(1) if pub else None, "channel_id": ch.group(1) if ch else None, "keywords": keywords[:15]},
    )


def check_youtube_channel_rss_feed(channel_id: str) -> dict[str, Any]:
    """443. Fetch YouTube channel Atom RSS feed for recent video titles and UTC publish timestamps."""
    mod, cat = "youtube_channel_rss_feed", "Media Forensics"
    cid = (channel_id or "").strip()
    if not cid.startswith("UC"):
        return make_result(mod, cat, cid, error="Invalid YouTube UC channel ID")
    ep = f"https://www.youtube.com/feeds/videos.xml?channel_id={quote(cid, safe='')}"
    root, err = safe_xml(ep, timeout=8)
    if err or root is None:
        return make_result(mod, cat, cid, error=err or "XML parse failed")
    ns = {"a": "http://www.w3.org/2005/Atom"}
    videos: list[dict[str, str]] = []
    for entry in root.findall("a:entry", ns)[:10]:
        link_el = entry.find("a:link", ns)
        videos.append({
            "title": (entry.findtext("a:title", default="", namespaces=ns) or "").strip(),
            "published": (entry.findtext("a:published", default="", namespaces=ns) or "").strip(),
            "url": link_el.attrib.get("href", "") if link_el is not None else "",
        })
    if not videos:
        return make_result(mod, cat, cid, found=False)
    return make_result(mod, cat, cid, found=True, url=f"https://www.youtube.com/channel/{cid}", data={"video_count": len(videos), "videos": videos})


def check_vimeo_oembed_meta(video_url: str) -> dict[str, Any]:
    """444. Query Vimeo public oEmbed API."""
    mod, cat = "vimeo_oembed_meta", "Media Forensics"
    u = (video_url or "").strip()
    if "vimeo.com" not in u.lower():
        return make_result(mod, cat, u, error="Not a Vimeo URL")
    ep = f"https://vimeo.com/api/oembed.json?url={quote(u, safe='')}"
    resp, err, meta = safe_get(ep, headers=_headers(), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, u, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(mod, cat, u, found=False)
    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(mod, cat, u, error=j_err or "Invalid JSON")
    return make_result(mod, cat, u, found=True, url=payload.get("author_url") or u, data={"title": payload.get("title"), "author_name": payload.get("author_name"), "upload_date": payload.get("upload_date"), "thumbnail_url": payload.get("thumbnail_url")})


def aggregate_geotagged_artifacts(findings: list[dict[str, Any]] | str | None = None) -> dict[str, Any]:
    """445. Aggregate discovered coordinates, IP geolocations, telecom circles, and cities into one GEOINT card."""
    mod, cat = "aggregate_geotagged_artifacts", "GEOINT Summary"
    items = findings if isinstance(findings, list) else []
    ident = str(findings) if isinstance(findings, str) else "target"
    coords: list[dict[str, Any]] = []
    locations: list[str] = []
    for f in items:
        if not isinstance(f, dict) or not f.get("found"):
            continue
        d = f.get("data") or {}
        if d.get("lat") is not None and d.get("lon") is not None:
            coords.append({"source": f.get("module"), "lat": d["lat"], "lon": d["lon"]})
        for k in ("location", "region", "city", "state_name", "original_circle", "rto_district", "timezone"):
            if d.get(k) and str(d[k]) not in locations:
                locations.append(str(d[k]))
    if not coords and not locations:
        return make_result(mod, cat, ident, found=False)
    return make_result(mod, cat, ident, found=True, data={"coordinates": coords[:20], "location_hints": locations[:25]})


# =============================================================================
# PILLAR 6: MULTI-CHAIN CRYPTO, WEB3 IDENTITY & ON-CHAIN FORENSICS (446-470)
# =============================================================================

def auto_detect_crypto_chain(address: str) -> dict[str, Any]:
    """446. Regex-classify BTC, EVM (0x), Solana, Tron, TON, XRP, and Cosmos wallet addresses."""
    mod, cat = "auto_detect_crypto_chain", "Web3 Forensics"
    addr = (address or "").strip()
    if not addr:
        return make_result(mod, cat, addr, error="Empty address")

    chain = None
    subtype = None
    if re.fullmatch(r"0x[a-fA-F0-9]{40}", addr):
        chain, subtype = "EVM (Ethereum / Base / Polygon / Arbitrum / Optimism / BSC)", "ERC20 / Hex-40"
    elif re.fullmatch(r"0x[a-fA-F0-9]{64}", addr):
        chain, subtype = "Sui / Aptos (Move 64-hex)", "Move Address"
    elif re.fullmatch(r"bc1p[a-z0-9]{58}", addr):
        chain, subtype = "Bitcoin", "Taproot (P2TR Bech32m)"
    elif re.fullmatch(r"bc1[a-z0-9]{39,59}", addr):
        chain, subtype = "Bitcoin", "Native SegWit (Bech32)"
    elif re.fullmatch(r"3[a-km-zA-HJ-NP-Z1-9]{25,34}", addr):
        chain, subtype = "Bitcoin", "P2SH"
    elif re.fullmatch(r"1[a-km-zA-HJ-NP-Z1-9]{25,34}", addr):
        chain, subtype = "Bitcoin", "Legacy P2PKH"
    elif re.fullmatch(r"T[a-km-zA-HJ-NP-Z1-9]{33}", addr):
        chain, subtype = "Tron", "TRC20"
    elif re.fullmatch(r"(?:EQ|UQ)[A-Za-z0-9_-]{46}", addr):
        chain, subtype = "TON (The Open Network)", "Base64url User-Friendly"
    elif re.fullmatch(r"r[1-9A-HJ-NP-Za-km-z]{24,34}", addr):
        chain, subtype = "XRP Ledger", "Classic Address"
    elif re.fullmatch(r"cosmos1[a-z0-9]{38}", addr):
        chain, subtype = "Cosmos Hub", "Bech32"
    elif addr.lower().endswith(".near") or re.fullmatch(r"[0-9a-f]{64}", addr):
        chain, subtype = "NEAR Protocol", "Named / Implicit"
    elif re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]{32,44}", addr):
        chain, subtype = "Solana", "Base58 Ed25519"

    if not chain:
        return make_result(mod, cat, addr, found=False)
    return make_result(mod, cat, addr, found=True, data={"address": addr, "chain": chain, "subtype": subtype})


def check_ens_domains_resolve(eth_or_ens: str) -> dict[str, Any]:
    """447. Resolve ENS (.eth <-> 0x) via public ENSIdeas API."""
    mod, cat = "ens_domains_resolve", "Web3 Identity"
    val = (eth_or_ens or "").strip()
    if not val:
        return make_result(mod, cat, val, error="Empty ENS or ETH address")
    ep = f"https://api.ensideas.com/ens/resolve/{quote(val, safe='')}"
    resp, err, meta = safe_get(ep, headers=_headers(), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, val, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(mod, cat, val, found=False)
    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not (payload.get("name") or payload.get("address")):
        return make_result(mod, cat, val, found=False)
    return make_result(mod, cat, val, found=True, url=f"https://app.ens.domains/{payload.get('name') or val}", data=payload)


def check_unstoppable_domains_resolve(domain_or_addr: str) -> dict[str, Any]:
    """448. Query Unstoppable Domains public metadata endpoint."""
    mod, cat = "unstoppable_domains_resolve", "Web3 Identity"
    val = (domain_or_addr or "").strip().lower()
    if not any(val.endswith(ext) for ext in (".crypto", ".nft", ".wallet", ".blockchain", ".x", ".bitcoin", ".dao")):
        return make_result(mod, cat, val, found=False)
    ep = f"https://api.unstoppabledomains.com/resolve/domains/{quote(val, safe='')}"
    resp, err, meta = safe_get(ep, headers=_headers(), timeout=8)
    if err or resp is None or resp.status_code != 200:
        return make_result(mod, cat, val, found=False, error=err)
    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not payload.get("meta"):
        return make_result(mod, cat, val, found=False)
    return make_result(mod, cat, val, found=True, url=f"https://unstoppabledomains.com/d/{quote(val, safe='')}", data={"meta": payload.get("meta"), "records": payload.get("records")})


def check_space_id_bnb_arb_domains(address: str) -> dict[str, Any]:
    """449. Query Space ID reverse resolution for .bnb (chain 56) and .arb (chain 42161)."""
    mod, cat = "space_id_bnb_arb_domains", "Web3 Identity"
    addr = (address or "").strip()
    if not re.fullmatch(r"0x[a-fA-F0-9]{40}", addr):
        return make_result(mod, cat, addr, found=False)
    names: dict[str, str] = {}
    for chain_id, label in ((56, "bnb"), (42161, "arb")):
        r, e, _ = safe_get(f"https://nameapi.space.id/getName?chainid={chain_id}&address={addr}", headers=_headers(), timeout=6)
        if not e and r is not None and r.status_code == 200:
            p, je = safe_json(r)
            if not je and isinstance(p, dict) and p.get("name"):
                names[label] = p["name"]
    if not names:
        return make_result(mod, cat, addr, found=False)
    return make_result(mod, cat, addr, found=True, url=f"https://space.id/profile/{addr}", data={"domains": names})


def check_solana_sns_bonfida_domain(sol_address: str) -> dict[str, Any]:
    """450. Query Bonfida SNS proxy for .sol domains owned by Solana address."""
    mod, cat = "solana_sns_bonfida_domain", "Web3 Identity"
    addr = (sol_address or "").strip()
    if not re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]{32,44}", addr):
        return make_result(mod, cat, addr, found=False)
    ep = f"https://sns-sdk-proxy.bonfida.workers.dev/domains/{quote(addr, safe='')}"
    resp, err, meta = safe_get(ep, headers=_headers(), timeout=8)
    if err or resp is None or resp.status_code != 200:
        return make_result(mod, cat, addr, found=False, error=err)
    payload, j_err = safe_json(resp)
    res = payload.get("result") if isinstance(payload, dict) else []
    if j_err or not res:
        return make_result(mod, cat, addr, found=False)
    domains = [r.get("domain") if isinstance(r, dict) else str(r) for r in res[:20]]
    return make_result(mod, cat, addr, found=True, url=f"https://www.sns.id/search?search={quote(addr, safe='')}", data={"domains": domains})


def check_ton_wallet_info(ton_address: str) -> dict[str, Any]:
    """451. Query TON Center getAddressInformation for TON wallet balance and state."""
    mod, cat = "ton_wallet_info", "Web3 Forensics"
    addr = (ton_address or "").strip()
    if not re.fullmatch(r"(?:EQ|UQ)[A-Za-z0-9_-]{46}", addr):
        return make_result(mod, cat, addr, found=False)
    ep = f"https://toncenter.com/api/v2/getAddressInformation?address={quote(addr, safe='')}"
    resp, err, meta = safe_get(ep, headers=_headers(), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, addr, data=meta, error=err)
    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not payload.get("ok"):
        return make_result(mod, cat, addr, found=False)
    r = payload.get("result") or {}
    bal_ton = round(int(r.get("balance") or 0) / 1e9, 4)
    return make_result(mod, cat, addr, found=True, url=f"https://tonviewer.com/{quote(addr, safe='')}", data={"state": r.get("state"), "balance_ton": bal_ton})


def check_poap_events_attendance(eth_or_ens: str) -> dict[str, Any]:
    """452. Query POAP attendance badges for EVM address or ENS name."""
    mod, cat = "poap_events_attendance", "Web3 Identity"
    val = (eth_or_ens or "").strip()
    ep = f"https://api.poap.tech/actions/scan/{quote(val, safe='')}"
    resp, err, meta = safe_get(ep, headers=_headers(), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, val, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(mod, cat, val, found=False)
    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, list) or not payload:
        return make_result(mod, cat, val, found=False)
    events = [{"name": (p.get("event") or {}).get("name"), "city": (p.get("event") or {}).get("city"), "country": (p.get("event") or {}).get("country"), "start_date": (p.get("event") or {}).get("start_date")} for p in payload[:15] if isinstance(p, dict)]
    return make_result(mod, cat, val, found=True, url=f"https://collectors.poap.xyz/scan/{quote(val, safe='')}", data={"poap_count": len(payload), "events": events})


def check_snapshot_dao_votes(eth_address: str) -> dict[str, Any]:
    """453. Query Snapshot GraphQL for recent DAO governance votes by EVM address."""
    mod, cat = "snapshot_dao_votes", "Web3 Forensics"
    addr = (eth_address or "").strip().lower()
    if not re.fullmatch(r"0x[a-f0-9]{40}", addr):
        return make_result(mod, cat, addr, found=False)
    gql = {"query": f'{{ votes(first: 10, where: {{ voter: "{addr}" }}, orderBy: "created", orderDirection: desc) {{ created space {{ id name }} proposal {{ title }} }} }}'}
    resp, err, meta = safe_post("https://hub.snapshot.org/graphql", json_body=gql, headers=_headers(), timeout=8)
    if err or resp is None or resp.status_code != 200:
        return make_result(mod, cat, addr, found=False, error=err)
    payload, j_err = safe_json(resp)
    votes = (((payload or {}).get("data") or {}).get("votes")) or [] if not j_err and isinstance(payload, dict) else []
    if not votes:
        return make_result(mod, cat, addr, found=False)
    spaces = list(dict.fromkeys((v.get("space") or {}).get("id") for v in votes if isinstance(v, dict) and (v.get("space") or {}).get("id")))
    return make_result(mod, cat, addr, found=True, url=f"https://snapshot.org/#/profile/{addr}", data={"vote_count": len(votes), "spaces": spaces, "votes": votes[:10]})


def check_safe_multisig_owners(eth_address: str) -> dict[str, Any]:
    """454. Query Safe (Gnosis Safe) mainnet transaction service for safes co-owned by EVM address."""
    mod, cat = "safe_multisig_owners", "Web3 Forensics"
    addr = (eth_address or "").strip()
    if not re.fullmatch(r"0x[a-fA-F0-9]{40}", addr):
        return make_result(mod, cat, addr, found=False)
    ep = f"https://safe-transaction-mainnet.safe.global/api/v1/owners/{addr}/safes/"
    resp, err, meta = safe_get(ep, headers=_headers(), timeout=8)
    if err or resp is None or resp.status_code != 200:
        return make_result(mod, cat, addr, found=False, error=err)
    payload, j_err = safe_json(resp)
    safes = (payload or {}).get("safes") or [] if not j_err and isinstance(payload, dict) else []
    if not safes:
        return make_result(mod, cat, addr, found=False)
    return make_result(mod, cat, addr, found=True, url=f"https://app.safe.global/home?safe=eth:{safes[0]}", data={"safe_count": len(safes), "safes": safes[:15]})


def _blockscout_address(mod: str, base_url: str, explorer_label: str, eth_address: str, include_txs: bool = False) -> dict[str, Any]:
    cat = "Web3 Forensics"
    addr = (eth_address or "").strip()
    if not re.fullmatch(r"0x[a-fA-F0-9]{40}", addr):
        return make_result(mod, cat, addr, found=False)
    ep = f"{base_url}/api/v2/addresses/{addr}"
    resp, err, meta = safe_get(ep, headers=_headers(), timeout=8)
    if err or resp is None:
        return make_result(mod, cat, addr, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(mod, cat, addr, found=False)
    if resp.status_code != 200:
        return make_result(mod, cat, addr, data=meta, error=f"HTTP {resp.status_code}")
    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(mod, cat, addr, error=j_err or "Invalid JSON")
    bal_wei = int(payload.get("coin_balance") or 0) if str(payload.get("coin_balance") or "").isdigit() else 0
    has_activity = bal_wei > 0 or bool(payload.get("has_validated_blocks") or payload.get("has_token_transfers") or payload.get("is_contract") or payload.get("ens_domain_name"))
    txs: list[dict[str, Any]] = []
    if include_txs:
        tr, te, _ = safe_get(f"{ep}/transactions", headers=_headers(), timeout=6)
        if not te and tr is not None and tr.status_code == 200:
            tp, tje = safe_json(tr)
            if not tje and isinstance(tp, dict):
                txs = [{"hash": t.get("hash"), "timestamp": t.get("timestamp"), "to": (t.get("to") or {}).get("hash"), "value": t.get("value")} for t in (tp.get("items") or [])[:10] if isinstance(t, dict)]
                if txs:
                    has_activity = True
    if not has_activity:
        return make_result(mod, cat, addr, found=False)
    return make_result(mod, cat, addr, found=True, url=f"{base_url}/address/{addr}", data={"chain": explorer_label, "balance_eth_approx": round(bal_wei / 1e18, 6), "is_contract": payload.get("is_contract"), "ens": payload.get("ens_domain_name"), "recent_txs": txs})


def check_eth_blockscout_txs(eth_address: str) -> dict[str, Any]:
    """455. Query Ethereum Mainnet Blockscout v2 address & transactions."""
    return _blockscout_address("eth_blockscout_txs", "https://eth.blockscout.com", "Ethereum", eth_address, include_txs=True)


def check_base_blockscout_txs(eth_address: str) -> dict[str, Any]:
    """456. Query Base Blockscout v2 address."""
    return _blockscout_address("base_blockscout_txs", "https://base.blockscout.com", "Base", eth_address)


def check_optimism_blockscout_txs(eth_address: str) -> dict[str, Any]:
    """457. Query Optimism Blockscout v2 address."""
    return _blockscout_address("optimism_blockscout_txs", "https://optimism.blockscout.com", "Optimism", eth_address)


def check_arbitrum_blockscout_txs(eth_address: str) -> dict[str, Any]:
    """458. Query Arbitrum Blockscout v2 address."""
    return _blockscout_address("arbitrum_blockscout_txs", "https://arbitrum.blockscout.com", "Arbitrum", eth_address)


def check_polygon_blockscout_txs(eth_address: str) -> dict[str, Any]:
    """459. Query Polygon Blockscout v2 address."""
    return _blockscout_address("polygon_blockscout_txs", "https://polygon.blockscout.com", "Polygon", eth_address)


def check_mempool_space_btc_utxos(btc_address: str) -> dict[str, Any]:
    """460. Query Mempool.space address stats and recent BTC transactions."""
    mod, cat = "mempool_space_btc_utxos", "Web3 Forensics"
    addr = (btc_address or "").strip()
    if not re.fullmatch(r"(?:[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-z0-9]{39,62})", addr):
        return make_result(mod, cat, addr, found=False)
    ep = f"https://mempool.space/api/address/{addr}"
    resp, err, meta = safe_get(ep, headers=_headers(), timeout=8)
    if err or resp is None or resp.status_code != 200:
        return make_result(mod, cat, addr, found=False, error=err)
    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(mod, cat, addr, error=j_err or "Invalid JSON")
    cs = payload.get("chain_stats") or {}
    funded = int(cs.get("funded_txo_sum") or 0)
    spent = int(cs.get("spent_txo_sum") or 0)
    tx_count = int(cs.get("tx_count") or 0)
    if tx_count == 0 and funded == 0:
        return make_result(mod, cat, addr, found=False)
    return make_result(mod, cat, addr, found=True, url=f"https://mempool.space/address/{addr}", data={"tx_count": tx_count, "balance_btc": round((funded - spent) / 1e8, 8), "total_received_btc": round(funded / 1e8, 8)})


def check_btc_common_input_cluster(btc_address: str) -> dict[str, Any]:
    """461. Apply common-input-ownership heuristic on Mempool.space BTC txs to identify sibling wallets."""
    mod, cat = "btc_common_input_cluster", "Web3 Forensics"
    addr = (btc_address or "").strip()
    if not re.fullmatch(r"(?:[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-z0-9]{39,62})", addr):
        return make_result(mod, cat, addr, found=False)
    resp, err, _ = safe_get(f"https://mempool.space/api/address/{addr}/txs", headers=_headers(), timeout=8)
    if err or resp is None or resp.status_code != 200:
        return make_result(mod, cat, addr, found=False, error=err)
    txs, j_err = safe_json(resp)
    if j_err or not isinstance(txs, list):
        return make_result(mod, cat, addr, found=False)
    siblings: set[str] = set()
    for tx in txs[:25]:
        if not isinstance(tx, dict):
            continue
        vin_addrs = {((v.get("prevout") or {}).get("scriptpubkey_address") or "") for v in (tx.get("vin") or []) if isinstance(v, dict)}
        if addr in vin_addrs and len(vin_addrs) > 1:
            siblings.update(a for a in vin_addrs if a and a != addr)
    if not siblings:
        return make_result(mod, cat, addr, found=False)
    return make_result(mod, cat, addr, found=True, url=f"https://mempool.space/address/{addr}", data={"sibling_count": len(siblings), "sibling_addresses": sorted(siblings)[:25]})


def check_ofac_crypto_sanctions_match(address: str) -> dict[str, Any]:
    """462. Match wallet address against cached OFAC sanctioned digital currency addresses."""
    mod, cat = "ofac_crypto_sanctions_match", "Sanctions & Watchlists"
    addr = (address or "").strip().lower()
    if not addr:
        return make_result(mod, cat, addr, error="Empty address")
    now = time.time()
    with _CACHE_LOCK:
        cached = _CACHE.get("ofac_crypto")
    if not cached or (now - cached[0]) >= 86400:
        r, e, _ = safe_get("https://raw.githubusercontent.com/0xB10C/ofac-sanctioned-digital-currency-addresses/lists/sanctioned_addresses_ALL.txt", headers=_headers(), timeout=8)
        if not e and r is not None and r.status_code == 200:
            addrs = {line.strip().lower() for line in (r.text or "").splitlines() if line.strip()}
            with _CACHE_LOCK:
                _CACHE["ofac_crypto"] = (now, addrs)
            cached = (now, addrs)
        else:
            return make_result(mod, cat, address, error=e or "Could not fetch OFAC address list")
    sanctioned = addr in cached[1]
    return make_result(mod, cat, address, found=sanctioned, url="https://sanctionssearch.ofac.treas.gov/" if sanctioned else None, data={"sanctioned_ofac_match": sanctioned})


def check_chainabuse_public_reports_dork(address: str) -> dict[str, Any]:
    """463. Dork chainabuse.com for scam/fraud reports mentioning crypto address."""
    hits, errs = _dork_ddg_bing(f'site:chainabuse.com "{address}"', limit=8)
    if not hits:
        return make_result("chainabuse_public_reports_dork", "Web3 Forensics", address, found=False, error="; ".join(errs) if errs and len(errs) == 2 else None)
    return make_result("chainabuse_public_reports_dork", "Web3 Forensics", address, found=True, url=hits[0]["url"], data={"hits": hits})


def check_bitcoinwhoswho_dork(address: str) -> dict[str, Any]:
    """464. Dork bitcoinwhoswho.com for address taggings."""
    hits, errs = _dork_ddg_bing(f'site:bitcoinwhoswho.com "{address}"', limit=8)
    if not hits:
        return make_result("bitcoinwhoswho_dork", "Web3 Forensics", address, found=False, error="; ".join(errs) if errs and len(errs) == 2 else None)
    return make_result("bitcoinwhoswho_dork", "Web3 Forensics", address, found=True, url=hits[0]["url"], data={"hits": hits})


def check_xrpl_account_info(xrp_address: str) -> dict[str, Any]:
    """465. Query XRP Ledger public JSON-RPC account_info."""
    mod, cat = "xrpl_account_info", "Web3 Forensics"
    addr = (xrp_address or "").strip()
    if not re.fullmatch(r"r[1-9A-HJ-NP-Za-km-z]{24,34}", addr):
        return make_result(mod, cat, addr, found=False)
    resp, err, meta = safe_post("https://s1.ripple.com:51234/", json_body={"method": "account_info", "params": [{"account": addr}]}, headers=_headers(), timeout=8)
    if err or resp is None or resp.status_code != 200:
        return make_result(mod, cat, addr, found=False, error=err)
    p, je = safe_json(resp)
    acc = ((p or {}).get("result") or {}).get("account_data") if not je and isinstance(p, dict) else None
    if not acc:
        return make_result(mod, cat, addr, found=False)
    return make_result(mod, cat, addr, found=True, url=f"https://xrpscan.com/account/{addr}", data={"balance_xrp": round(int(acc.get("Balance") or 0) / 1e6, 6), "sequence": acc.get("Sequence")})


def check_near_account_info(near_id: str) -> dict[str, Any]:
    """466. Query NEAR mainnet JSON-RPC view_account for .near named accounts."""
    mod, cat = "near_account_info", "Web3 Forensics"
    nid = (near_id or "").strip().lower()
    if not nid.endswith(".near") and not re.fullmatch(r"[0-9a-f]{64}", nid):
        return make_result(mod, cat, nid, found=False)
    resp, err, _ = safe_post("https://rpc.mainnet.near.org", json_body={"jsonrpc": "2.0", "id": "1", "method": "query", "params": {"request_type": "view_account", "finality": "final", "account_id": nid}}, headers=_headers(), timeout=8)
    if err or resp is None or resp.status_code != 200:
        return make_result(mod, cat, nid, found=False, error=err)
    p, je = safe_json(resp)
    res = (p or {}).get("result") if not je and isinstance(p, dict) else None
    if not isinstance(res, dict) or "amount" not in res:
        return make_result(mod, cat, nid, found=False)
    return make_result(mod, cat, nid, found=True, url=f"https://nearblocks.io/address/{nid}", data={"balance_near": round(int(res["amount"]) / 1e24, 4), "storage_usage": res.get("storage_usage")})


def check_sui_address_balances(sui_address: str) -> dict[str, Any]:
    """467. Query Sui mainnet JSON-RPC suix_getAllBalances."""
    mod, cat = "sui_address_balances", "Web3 Forensics"
    addr = (sui_address or "").strip().lower()
    if not re.fullmatch(r"0x[0-9a-f]{64}", addr):
        return make_result(mod, cat, addr, found=False)
    resp, err, _ = safe_post("https://fullnode.mainnet.sui.io:443", json_body={"jsonrpc": "2.0", "id": 1, "method": "suix_getAllBalances", "params": [addr]}, headers=_headers(), timeout=8)
    if err or resp is None or resp.status_code != 200:
        return make_result(mod, cat, addr, found=False, error=err)
    p, je = safe_json(resp)
    bals = (p or {}).get("result") if not je and isinstance(p, dict) else None
    if not bals:
        return make_result(mod, cat, addr, found=False)
    return make_result(mod, cat, addr, found=True, url=f"https://suiscan.xyz/mainnet/account/{addr}", data={"balances": bals[:10]})


def check_aptos_account_resources(aptos_address: str) -> dict[str, Any]:
    """468. Query Aptos mainnet REST API account info."""
    mod, cat = "aptos_account_resources", "Web3 Forensics"
    addr = (aptos_address or "").strip().lower()
    if not re.fullmatch(r"0x[0-9a-f]{64}", addr):
        return make_result(mod, cat, addr, found=False)
    ep = f"https://fullnode.mainnet.aptoslabs.com/v1/accounts/{addr}"
    resp, err, _ = safe_get(ep, headers=_headers(), timeout=8)
    if err or resp is None or resp.status_code != 200:
        return make_result(mod, cat, addr, found=False, error=err)
    p, je = safe_json(resp)
    if je or not isinstance(p, dict) or "sequence_number" not in p:
        return make_result(mod, cat, addr, found=False)
    return make_result(mod, cat, addr, found=True, url=f"https://explorer.aptoslabs.com/account/{addr}", data={"sequence_number": p.get("sequence_number"), "authentication_key": p.get("authentication_key")})


def check_tron_tronscan_account(tron_address: str) -> dict[str, Any]:
    """469. Query Tronscan API accountv2 for Tron TRX wallet."""
    mod, cat = "tron_tronscan_account", "Web3 Forensics"
    addr = (tron_address or "").strip()
    if not re.fullmatch(r"T[a-km-zA-HJ-NP-Z1-9]{33}", addr):
        return make_result(mod, cat, addr, found=False)
    ep = f"https://apilist.tronscanapi.com/api/accountv2?address={addr}"
    resp, err, _ = safe_get(ep, headers=_headers(), timeout=8)
    if err or resp is None or resp.status_code != 200:
        return make_result(mod, cat, addr, found=False, error=err)
    p, je = safe_json(resp)
    if je or not isinstance(p, dict) or not (p.get("totalTransactionCount") or p.get("balance")):
        return make_result(mod, cat, addr, found=False)
    return make_result(mod, cat, addr, found=True, url=f"https://tronscan.org/#/address/{addr}", data={"balance_trx": round(int(p.get("balance") or 0) / 1e6, 4), "tx_count": p.get("totalTransactionCount"), "date_created": p.get("date_created")})


def analyze_wallet_active_hours_timezone(address: str) -> dict[str, Any]:
    """470. Aggregate on-chain transaction timestamps into 24h UTC heatmap to estimate operator timezone."""
    mod, cat = "wallet_active_hours_timezone", "Web3 Behavioral"
    addr = (address or "").strip()
    hours: list[int] = []
    if re.fullmatch(r"0x[a-fA-F0-9]{40}", addr):
        r, e, _ = safe_get(f"https://eth.blockscout.com/api/v2/addresses/{addr}/transactions", headers=_headers(), timeout=8)
        if not e and r is not None and r.status_code == 200:
            p, je = safe_json(r)
            if not je and isinstance(p, dict):
                for t in (p.get("items") or [])[:50]:
                    ts = (t.get("timestamp") or "") if isinstance(t, dict) else ""
                    if ts:
                        try:
                            hours.append(datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone(timezone.utc).hour)
                        except ValueError:
                            pass
    elif re.fullmatch(r"(?:[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-z0-9]{39,62})", addr):
        r, e, _ = safe_get(f"https://mempool.space/api/address/{addr}/txs", headers=_headers(), timeout=8)
        if not e and r is not None and r.status_code == 200:
            p, je = safe_json(r)
            if not je and isinstance(p, list):
                for tx in p[:50]:
                    bt = ((tx.get("status") or {}).get("block_time")) if isinstance(tx, dict) else None
                    if bt:
                        hours.append(datetime.fromtimestamp(int(bt), tz=timezone.utc).hour)

    if not hours:
        return make_result(mod, cat, addr, found=False)
    buckets = [0] * 24
    for h in hours:
        buckets[h] += 1
    best_start = min(range(24), key=lambda s: sum(buckets[(s + i) % 24] for i in range(6)))
    sleep_center = (best_start + 3.0) % 24
    off = round(3.5 - sleep_center)
    if off > 14:
        off -= 24
    elif off < -12:
        off += 24
    return make_result(
        mod,
        cat,
        addr,
        found=True,
        data={"tx_sample_size": len(hours), "hours_utc": buckets, "sleep_window_utc": f"{best_start:02d}:00-{(best_start+6)%24:02d}:00 UTC", "estimated_utc_offset": f"UTC{'+' if off >= 0 else ''}{off}"},
    )


# =============================================================================
# Orchestrator
# =============================================================================

def run_batch_421_470(target_type: str, target_value: str) -> list[dict[str, Any]]:
    """Run applicable Modules 421-470 for target_type and target_value."""
    t_type = (target_type or "").strip().lower()
    t_val = (target_value or "").strip()
    if not t_val:
        return []

    tasks: list[tuple[Callable[[str], dict[str, Any]], str]] = []
    if t_type == "image_url":
        tasks = [
            (check_perceptual_phash_and_whash, t_val),
            (extract_c2pa_ai_content_credentials, t_val),
            (generate_reverse_image_pivot_links, t_val),
            (check_image_qr_barcode_scanner, t_val),
            (check_image_ocr_text_extractor, t_val),
            (check_media_http_headers_forensics, t_val),
        ]
    elif t_type == "url":
        low = t_val.lower()
        tasks.append((check_media_http_headers_forensics, t_val))
        if "youtube.com" in low or "youtu.be" in low:
            tasks.append((check_youtube_video_upload_timestamp, t_val))
        if "vimeo.com" in low:
            tasks.append((check_vimeo_oembed_meta, t_val))
        if any(ext in low for ext in (".jpg", ".jpeg", ".png", ".webp")):
            tasks.extend([(check_perceptual_phash_and_whash, t_val), (extract_c2pa_ai_content_credentials, t_val), (generate_reverse_image_pivot_links, t_val)])
    elif t_type == "icao24":
        tasks = [(check_opensky_live_aircraft_icao24, t_val)]
    elif t_type == "mmsi":
        tasks = [(decode_maritime_mmsi_mid, t_val)]
    elif t_type == "location":
        if _parse_lat_lon(t_val):
            tasks = [
                (check_opensky_bounding_box, t_val), (check_nasa_eonet_natural_events, t_val),
                (check_usgs_earthquakes_nearby, t_val), (check_overpass_cctv_surveillance_map, t_val),
                (check_overpass_telecom_masts, t_val), (check_timezone_from_coordinates, t_val),
                (generate_street_imagery_pivot_links, t_val), (check_wikimedia_geo_images_nearby, t_val),
                (check_open_meteo_current_weather, t_val),
            ]
        else:
            tasks = [(check_wikivoyage_city_intel, t_val), (check_osm_nominatim_polygon, t_val)]
    elif t_type == "crypto":
        tasks = [
            (auto_detect_crypto_chain, t_val), (check_ens_domains_resolve, t_val),
            (check_unstoppable_domains_resolve, t_val), (check_space_id_bnb_arb_domains, t_val),
            (check_solana_sns_bonfida_domain, t_val), (check_ton_wallet_info, t_val),
            (check_poap_events_attendance, t_val), (check_snapshot_dao_votes, t_val),
            (check_safe_multisig_owners, t_val), (check_eth_blockscout_txs, t_val),
            (check_base_blockscout_txs, t_val), (check_optimism_blockscout_txs, t_val),
            (check_arbitrum_blockscout_txs, t_val), (check_polygon_blockscout_txs, t_val),
            (check_mempool_space_btc_utxos, t_val), (check_btc_common_input_cluster, t_val),
            (check_ofac_crypto_sanctions_match, t_val), (check_chainabuse_public_reports_dork, t_val),
            (check_bitcoinwhoswho_dork, t_val), (check_xrpl_account_info, t_val),
            (check_near_account_info, t_val), (check_sui_address_balances, t_val),
            (check_aptos_account_resources, t_val), (check_tron_tronscan_account, t_val),
            (analyze_wallet_active_hours_timezone, t_val),
        ]
    elif t_type == "keyword":
        tasks = [(check_celestrak_satellite_tle, t_val), (check_wikivoyage_city_intel, t_val)]

    if not tasks:
        return []

    results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=6) as executor:
        fut_map = {executor.submit(fn, arg): fn.__name__ for fn, arg in tasks}
        for fut in as_completed(fut_map):
            fn_name = fut_map[fut]
            try:
                res = fut.result()
                if isinstance(res, dict):
                    results.append(res)
            except Exception as exc:
                results.append(make_result(fn_name, "Error", t_val, error=str(exc)))

    geo = aggregate_geotagged_artifacts(results)
    if geo.get("found"):
        results.append(geo)
    return results
