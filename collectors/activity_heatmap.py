"""Collector #21: Activity Heatmap & Timezone Estimator.

Aggregates timestamps from public Git commits, posts, and domain/archive records
inside the parent scan to infer the target's active working hours and likely timezone.
"""

import logging
from datetime import datetime
from collections import Counter

logger = logging.getLogger("KeryxOSINT_activity_heatmap")


def estimate_timezone_from_timestamps(timestamps: list[str]) -> dict:
    """Bins UTC timestamps into 24 hours of the day (0..23) to infer peak working hours."""
    hour_counts = Counter()
    total_events = 0

    for ts in timestamps:
        if not ts:
            continue
        try:
            # Handle ISO formats: "2026-11-23T14:12:54Z" or "2026-11-23 14:12:54"
            clean_ts = ts.replace("Z", "+00:00")
            dt = datetime.fromisoformat(clean_ts)
            hour_counts[dt.hour] += 1
            total_events += 1
        except Exception:
            continue

    if total_events == 0:
        return {
            "total_events": 0,
            "estimated_timezone": "Insufficient Data",
            "peak_utc_hours": [],
            "hourly_distribution": {h: 0 for h in range(24)}
        }

    # Identify top 3 peak hours
    peak_hours = [h for h, _ in hour_counts.most_common(3)]
    avg_peak_hour = sum(peak_hours) / len(peak_hours) if peak_hours else 12

    # Guess offset assuming standard daytime activity peaks around 14:00 (2 PM) local time
    # local_peak = (utc_peak + offset) % 24  =>  offset = 14 - utc_peak
    estimated_offset = int(round(14.0 - avg_peak_hour))
    if estimated_offset > 12:
        estimated_offset -= 24
    elif estimated_offset < -12:
        estimated_offset += 24

    sign = "+" if estimated_offset >= 0 else "-"
    tz_label = f"UTC{sign}{abs(estimated_offset):02d}:00"

    # Familiar timezone labels
    if estimated_offset in (5, 6):
        tz_label += " (Likely IST / South Asia)"
    elif estimated_offset in (0, 1):
        tz_label += " (Likely Western Europe / GMT / CET)"
    elif estimated_offset in (-5, -4):
        tz_label += " (Likely US Eastern / Americas)"
    elif estimated_offset in (-8, -7):
        tz_label += " (Likely US Pacific)"

    return {
        "total_events": total_events,
        "estimated_timezone": tz_label,
        "offset_hours": estimated_offset,
        "peak_utc_hours": peak_hours,
        "hourly_distribution": {h: hour_counts.get(h, 0) for h in range(24)}
    }


async def run(timestamps: list[str]) -> dict:
    res = estimate_timezone_from_timestamps(timestamps)
    return {
        "status": "success" if res["total_events"] > 0 else "no_data",
        "findings": res
    }
