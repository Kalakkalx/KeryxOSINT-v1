import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import unittest
from storage.database import (
    init_db, exclude_item, is_item_excluded, get_excluded_items,
    save_investigation, get_investigation_dossier, merge_child_into_parent,
    save_keyword_pivots, get_keyword_pivots
)
from scanner import extract_top_20_keywords
from parsers.profile_enricher import enrich_profile_sync
import collectors

print("[+] Testing Database exclusions and merge...")
init_db()

# Test 1: Exclude item
exclude_res = exclude_item("test_scan_001", "url", "https://github.com/badmatch")
assert exclude_res["success"] is True
assert is_item_excluded("test_scan_001", "https://github.com/badmatch") is True
assert is_item_excluded("test_scan_001", "https://github.com/goodmatch") is False
print("    [OK] Exclude item and blacklist verified.")

# Test 2: Top 20 keywords extraction
sample_matches = [
    {
        "platform": "GitHub",
        "url": "https://github.com/alice",
        "ids_data": {
            "company": "Stripe",
            "location": "San Francisco",
            "headline": "Senior Infrastructure Engineer at Stripe",
            "bio": "Passionate about distributed systems, Rust, Kubernetes, and open-source."
        }
    },
    {
        "platform": "LinkedIn",
        "url": "https://linkedin.com/in/alice",
        "ids_data": {
            "company": "Stripe",
            "role": "Infrastructure Architect",
            "bio": "Speaker at KubeCon. Contributor to Envoy and Tokio."
        }
    }
]
kws = extract_top_20_keywords(sample_matches, "alice")
assert len(kws) > 0
print(f"    [OK] Top keywords extracted: {len(kws)} items: {[k['keyword'] for k in kws[:5]]}")

# Test 3: Parent-child merge
parent_dossier = {
    "query": "alice",
    "scan_type": "username",
    "matches": [{"url": "https://github.com/alice", "platform": "GitHub"}],
    "discovered_emails_and_links": {"emails": [], "links": [], "handles": ["@alice_dev"]}
}
save_investigation("parent_001", "alice", "username", parent_dossier)

child_dossier = {
    "query": "alice_dev",
    "scan_type": "username",
    "matches": [{"url": "https://twitter.com/alice_dev", "platform": "Twitter"}],
    "discovered_emails_and_links": {"emails": ["alice@work.com"], "links": [], "handles": []}
}
merged = merge_child_into_parent("parent_001", child_dossier, "Pivoted from @alice_dev")
assert merged is not None
assert len(merged["matches"]) == 2
assert merged["matches"][1]["discovered_via"] == "Pivoted from @alice_dev"
assert "alice@work.com" in merged["discovered_emails_and_links"]["emails"]
print("    [OK] Parent-child scan merge & discovered_via badge verified.")

# Test 4: Collectors loading
print(f"[+] Loaded {len(collectors.COLLECTOR_REGISTRY)} collectors in COLLECTOR_REGISTRY...")
assert len(collectors.COLLECTOR_REGISTRY) == 22
print("    [OK] All 22 collectors verified in registry.")

print("\n[ALL UNIT TESTS PASSED CLEANLY!]")
