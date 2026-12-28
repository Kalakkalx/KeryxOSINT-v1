"""Collector #8: Cross-Platform dHash Avatar Clustering.

Automatically compares the 64-bit dHash of every downloaded avatar in a parent scan
and groups profiles with Hamming distance <= 6 into a 'Visually Verified Same Person' cluster.
"""

import logging

logger = logging.getLogger("KeryxOSINT_avatar_clustering")


def hamming_distance(hash1: str, hash2: str) -> int:
    """Calculates Hamming distance between two hex dHash strings."""
    try:
        val1 = int(hash1, 16)
        val2 = int(hash2, 16)
        xor_val = val1 ^ val2
        return bin(xor_val).count("1")
    except Exception:
        return 999


def cluster_avatars(matches: list[dict], threshold: int = 6) -> dict:
    """Clusters profile matches by avatar visual similarity."""
    profiles_with_hash = []
    for m in matches:
        av_hash = m.get("avatar_dhash")
        av_url = m.get("avatar")
        # Check inside rich_profile
        if not av_hash and isinstance(m.get("rich_profile"), dict):
            av_hash = m.get("rich_profile", {}).get("avatar", {}).get("dhash")

        if av_hash and len(str(av_hash).strip()) >= 8:
            profiles_with_hash.append({
                "platform": m.get("platform", "Unknown"),
                "url": m.get("url", ""),
                "avatar_url": av_url,
                "dhash": str(av_hash).strip()
            })

    clusters = []
    visited_indices = set()

    for i in range(len(profiles_with_hash)):
        if i in visited_indices:
            continue
        current_cluster = [profiles_with_hash[i]]
        visited_indices.add(i)

        for j in range(i + 1, len(profiles_with_hash)):
            if j in visited_indices:
                continue
            dist = hamming_distance(profiles_with_hash[i]["dhash"], profiles_with_hash[j]["dhash"])
            if dist <= threshold:
                current_cluster.append(profiles_with_hash[j])
                visited_indices.add(j)

        if len(current_cluster) > 1:
            clusters.append({
                "cluster_size": len(current_cluster),
                "visual_confidence": "HIGH (Distance <= 6)",
                "profiles": current_cluster
            })

    return {
        "status": "success" if clusters else "no_clusters",
        "total_clusters": len(clusters),
        "verified_clusters": clusters
    }


async def run(matches: list[dict], threshold: int = 6) -> dict:
    return cluster_avatars(matches, threshold)
