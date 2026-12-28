import logging
from datetime import datetime

logger = logging.getLogger("KeryxOSINT_temporal")

TIMEZONE_REGIONS = {
    -10: "Hawaii-Aleutian (UTC-10)",
    -8: "US Pacific / Vancouver (UTC-8)",
    -7: "US Mountain / Denver (UTC-7)",
    -6: "US Central / Chicago / Mexico City (UTC-6)",
    -5: "US Eastern / New York / Toronto (UTC-5)",
    -4: "Atlantic / Santiago (UTC-4)",
    -3: "Brazil / Argentina / Buenos Aires (UTC-3)",
    0: "UK / Ireland / Portugal / GMT (UTC+0)",
    1: "Central Europe / Germany / France (UTC+1)",
    2: "Eastern Europe / Cairo / South Africa (UTC+2)",
    3: "Moscow / Saudi Arabia / Turkey (UTC+3)",
    4: "Dubai / UAE / Caucasus (UTC+4)",
    5: "Pakistan / Uzbekistan (UTC+5)",
    5.5: "India / Sri Lanka (UTC+5:30)",
    6: "Bangladesh / Kazakhstan (UTC+6)",
    7: "Southeast Asia / Thailand / Vietnam (UTC+7)",
    8: "China / Singapore / Perth (UTC+8)",
    9: "Japan / South Korea (UTC+9)",
    10: "Eastern Australia / Sydney (UTC+10)",
    12: "New Zealand / Auckland (UTC+12)"
}


def analyze_temporal_footprint(iso_timestamps: list[str]) -> dict:
    """Analyzes a series of activity timestamps to calculate UTC hour distribution,

    detect sleep cycles, and infer probable physical timezones.
    """
    if not iso_timestamps:
        return {
            "has_data": False,
            "hourly_distribution": [0] * 24,
            "estimated_timezone": "Unknown (Insufficient data)",
            "sleep_window_utc": "Unknown",
            "peak_hour_utc": "Unknown"
        }

    hour_counts = [0] * 24
    valid_samples = 0

    for ts in iso_timestamps:
        try:
            # Handle standard ISO formats: 2026-11-20T14:32:10Z or with offset
            clean_ts = ts.replace("Z", "+00:00")
            dt = datetime.fromisoformat(clean_ts)
            hour_counts[dt.hour] += 1
            valid_samples += 1
        except Exception:
            continue

    if valid_samples < 25:
        # Require >= 25 events across platforms before displaying an inferred timezone (ERR-05 / Milestone 4)
        return {
            "has_data": valid_samples > 0,
            "sample_size": valid_samples,
            "hourly_distribution": hour_counts,
            "peak_hour_utc": f"{hour_counts.index(max(hour_counts)):02d}:00 UTC" if valid_samples > 0 else "Unknown",
            "sleep_window_utc": "Insufficient Sample",
            "estimated_timezone": "Insufficient Sample — Low Reliability (events < 25)",
            "inferred_offset_hours": None,
            "confidence_rating": "INSUFFICIENT"
        }

    # Find peak activity hour (UTC)
    peak_hour = hour_counts.index(max(hour_counts))

    # Find 7-hour contiguous sleep window with the minimum total activity
    min_activity = float("inf")
    sleep_start = 0
    for start in range(24):
        window_sum = sum(hour_counts[(start + i) % 24] for i in range(7))
        if window_sum < min_activity:
            min_activity = window_sum
            sleep_start = start

    sleep_end = (sleep_start + 7) % 24

    # Heuristic for Timezone Offset:
    # Typical sleep window is approximately 00:00 to 07:00 local time.
    # If sleep_start is in UTC, then Local Mid-Sleep ~ 03:30 local time.
    # UTC Mid-Sleep = (sleep_start + 3.5) % 24
    # Offset = 3.5 - UTC Mid-Sleep
    utc_mid_sleep = (sleep_start + 3.5) % 24
    inferred_offset = 3.5 - utc_mid_sleep

    # Normalize offset to range -12 to +14
    if inferred_offset < -12:
        inferred_offset += 24
    elif inferred_offset > 14:
        inferred_offset -= 24

    # Match closest known timezone region
    closest_offset = min(TIMEZONE_REGIONS.keys(), key=lambda o: abs(o - inferred_offset))
    tz_label = TIMEZONE_REGIONS.get(closest_offset, f"UTC{closest_offset:+0.1f}")

    return {
        "has_data": True,
        "sample_size": valid_samples,
        "hourly_distribution": hour_counts,
        "peak_hour_utc": f"{peak_hour:02d}:00 UTC",
        "sleep_window_utc": f"{sleep_start:02d}:00–{sleep_end:02d}:00 UTC",
        "estimated_timezone": tz_label,
        "inferred_offset_hours": closest_offset,
        "confidence_rating": "HIGH" if valid_samples >= 25 else "MODERATE" if valid_samples >= 10 else "LOW"
    }
