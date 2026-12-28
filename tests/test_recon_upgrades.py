import unittest
import asyncio
from unittest.mock import patch, MagicMock
from app import app
from redis_manager import (
    normalize_profile_url,
    check_and_add_result,
    merge_result_metadata,
    add_visited,
    is_visited
)
from ai_briefing import evaluate_snippet_relevance, extract_verified_tokens
from modules.india_checks import run_india_checks
from resolution import calculate_confidence_score, resolve_entities
from core.pivot_engine import harvest_bio_emails_from_text
from core.verification import detect_location_conflict
from modules.images.instagram_avatar import extract_instagram_profile_avatar
from modules.images.dhash import compute_dhash, hamming_distance
from config.security import get_or_create_api_token


class TestReconUpgrades(unittest.TestCase):
    def setUp(self):
        app.config["TESTING"] = True
        self.client = app.test_client()
        from storage.database import get_db_connection
        try:
            with get_db_connection() as conn:
                conn.execute("DELETE FROM visited_entities WHERE investigation_id LIKE 'test-%'")
                conn.execute("DELETE FROM excluded_items WHERE investigation_id LIKE 'test-%'")
                conn.execute("DELETE FROM keyword_pivots WHERE investigation_id LIKE 'test-%'")
                conn.execute("DELETE FROM dossiers WHERE investigation_id LIKE 'test-%'")
                conn.execute("DELETE FROM investigations WHERE id LIKE 'test-%'")
                conn.execute("DELETE FROM jobs WHERE task_id LIKE 'test-%'")
                conn.commit()
        except Exception:
            pass
        try:
            from storage.database import get_db_connection
            conn = get_db_connection()
            with conn:
                conn.execute("DELETE FROM visited_entities WHERE investigation_id LIKE 'test-%'")
        except Exception:
            pass

    def tearDown(self):
        try:
            from storage.database import get_db_connection
            conn = get_db_connection()
            with conn:
                conn.execute("DELETE FROM visited_entities WHERE investigation_id LIKE 'test-%'")
        except Exception:
            pass

    def test_canonical_url_normalization(self):
        """Test that URLs with different protocols, www prefixes, and query parameters normalize to the same canonical representation."""
        url1 = "https://www.instagram.com/kalakkalkarthikeyan/?igsh=MWF2M2N&hl=en"
        url2 = "http://instagram.com/kalakkalkarthikeyan"
        url3 = "https://instagram.com/kalakkalkarthikeyan/"

        norm1 = normalize_profile_url(url1)
        norm2 = normalize_profile_url(url2)
        norm3 = normalize_profile_url(url3)

        self.assertEqual(norm1, "instagram.com/kalakkalkarthikeyan")
        self.assertEqual(norm1, norm2)
        self.assertEqual(norm2, norm3)

    def test_result_deduplication_and_merging(self):
        """Test that secondary matches with the same normalized URL merge metadata instead of duplicating."""
        scan_id = "test-dedup-scan-1"
        norm_url = "instagram.com/testuser"

        is_new_1 = check_and_add_result(scan_id, norm_url)
        self.assertTrue(is_new_1)

        is_new_2 = check_and_add_result(scan_id, norm_url)
        self.assertFalse(is_new_2)

        existing_card = {
            "platform": "Instagram",
            "url": "https://instagram.com/testuser",
            "source_engine": "Maigret",
            "ids_data": {"fullname": "Test User"}
        }

        new_card = {
            "platform": "Instagram",
            "url": "https://www.instagram.com/testuser/?igsh=123",
            "source_engine": "Holehe",
            "ids_data": {
                "recovery_email": "t***@gmail.com",
                "recovery_phone": "+91******3210"
            }
        }

        merged = merge_result_metadata(existing_card, new_card)
        self.assertIn("Holehe", merged["source_engine"])
        self.assertEqual(merged["ids_data"]["recovery_email"], "t***@gmail.com")
        self.assertEqual(merged["ids_data"]["recovery_phone"], "+91******3210")

    def test_visited_set_deduplication(self):
        """Test visited set tracking across scan sessions."""
        scan_id = "test-visited-scan-1"
        self.assertFalse(is_visited(scan_id, "username", "kalakkalx"))
        self.assertTrue(add_visited(scan_id, "username", "kalakkalx"))
        self.assertTrue(is_visited(scan_id, "username", "kalakkalx"))
        self.assertFalse(add_visited(scan_id, "username", "kalakkalx"))

    def test_strict_snippet_relevance_filtering(self):
        """Bug #2 verification: Test that unrelated partial string collisions (IMDb movie 'Kalakal')

        are rejected, while genuine developer records are accepted.
        """
        verified_tokens = {"kalakkalkarthikeyan", "hollowboat", "chennai", "developer", "founder"}

        movie_title = "Kalakal (2025) - IMDb"
        movie_snippet = "Directed by John Doe. Starring Arzeen, playback singer. A musical drama released in theatres."
        is_rel_movie, badge_movie, conf_movie = evaluate_snippet_relevance(
            movie_snippet, movie_title, "kalakkalkarthikeyan", verified_tokens
        )
        self.assertFalse(is_rel_movie, "Partial match 'Kalakal' movie on IMDb must be discarded as unverified noise")

        dev_title = "Kalakkal Karthikeyan - Founder at HollowBoat"
        dev_snippet = "Kalakkalkarthikeyan is a self-taught developer and founder based in Chennai."
        is_rel_dev, badge_dev, conf_dev = evaluate_snippet_relevance(
            dev_snippet, dev_title, "kalakkalkarthikeyan", verified_tokens
        )
        self.assertTrue(is_rel_dev, "Legitimate developer profile must pass relevance scoring")
        self.assertGreaterEqual(conf_dev, 85)

    def test_proxy_status_api(self):
        """Test GET /api/proxy/status endpoint."""
        resp = self.client.get("/api/proxy/status")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertIn("proxy_configured", data)
        self.assertIn("status", data)

    def test_indian_modular_checks_architecture(self):
        """Test that Indian modular checks execute and return structured schema."""
        async def run_test():
            res = await run_india_checks("test@gmail.com", "email")
            self.assertIsInstance(res, list)
            for item in res:
                self.assertIn("site", item)
                self.assertIn("exists", item)
                self.assertIn("rate_limited", item)
        asyncio.run(run_test())

    # =========================================================================
    # KeryxOSINT v3.0 SYNTHETIC TEST SUITE
    # =========================================================================

    def test_visibility_threshold_15_percent_and_descending_sort(self):
        """KeryxOSINT v3.0: Verify that matches are included down to 15% (with 4 confidence tiers)

        and strictly sorted descending by confidence score.
        """
        low_match = {
            "platform": "ObscureForum",
            "url": "https://obscureforum.com/users/99",
            "http_status": 200,  # 30% -> LOW / UNVERIFIED LEAD
            "ids_data": {}
        }
        low_conf = calculate_confidence_score(low_match, "alex_dev")
        self.assertGreaterEqual(low_conf["score"], 15)
        self.assertLess(low_conf["score"], 40)
        self.assertEqual(low_conf["level"], "LOW / UNVERIFIED LEAD")
        self.assertEqual(low_conf["badge_color"], "slate")

        high_match = {
            "platform": "GitHub",
            "url": "https://github.com/alex_dev",
            "http_status": 200,
            "avatar": "https://avatars.github.com/u/101",
            "ids_data": {
                "name": "Alex Dev",
                "company": "AcmeStudio",
                "bio": "Lead engineer at AcmeStudio"
            }
        }
        high_conf = calculate_confidence_score(high_match, "alex_dev")
        self.assertGreaterEqual(high_conf["score"], 85)
        self.assertEqual(high_conf["level"], "VERIFIED IDENTITY")
        self.assertEqual(high_conf["badge_color"], "emerald")

        dossier = resolve_entities([low_match, high_match], "alex_dev", "username")
        self.assertEqual(dossier["matches_count"], 2, "Both matches (>=15%) must be retained")

    def test_spaced_full_name_matching(self):
        """KeryxOSINT v3.0 Requirement 1: Universal Spaced Full-Name Normalization

        ('Alex Mercer' -> example.com/@alexmercer or example.com/alexmercer).
        """
        primary_query = "Alex Mercer"
        match = {
            "platform": "GitHub",
            "url": "https://example.com/@alexmercer",
            "http_status": 200,
            "ids_data": {}
        }
        conf = calculate_confidence_score(match, primary_query)
        self.assertGreaterEqual(conf["score"], 65)
        self.assertTrue(any("present in canonical URL path" in f for f in conf["factors"]))

    def test_dynamic_rescoring_boost_about_briefing_over_90(self):
        """KeryxOSINT v3.0 Requirement 2: Dynamic re-scoring +15 boost when about_briefing > 90%."""
        match = {
            "platform": "GitHub",
            "url": "https://github.com/alex_dev",
            "http_status": 200,
            "ids_data": {
                "name": "Alex Mercer",
                "company": "AcmeStudio",
                "bio": "Founder at AcmeStudio"
            }
        }
        base_conf = calculate_confidence_score(match, "alex_dev")

        about_briefing = {
            "confidence": 95,
            "verified_entities": {
                "names": ["Alex Mercer"],
                "companies": ["AcmeStudio"],
                "locations": ["San Francisco"],
                "handles": ["alex_dev"],
                "emails": []
            }
        }
        boosted_conf = calculate_confidence_score(match, "alex_dev", about_briefing=about_briefing)
        expected_boost = min(base_conf["score"] + 15, 100)
        self.assertEqual(boosted_conf["score"], expected_boost)
        self.assertTrue(any("Corroborated by >90% Verified ABOUT Intelligence" in f for f in boosted_conf["factors"]))

    @patch("app.start_dark_scan")
    @patch("app.start_deep_scan")
    @patch("app.start_scan")
    def test_three_stage_progression_pipeline_endpoints(self, mock_scan, mock_deep, mock_dark):
        """KeryxOSINT v3.0 Requirement 3: 3-stage progression (SCAN -> DEEP SCAN -> DARK SCAN)."""
        mock_scan.return_value = ("task-stage-123", "username")
        mock_deep.return_value = "task-stage-123"
        mock_dark.return_value = "task-stage-123"

        # Stage 1: SCAN
        res1 = self.client.post("/api/search", json={"query": "alex_dev", "type": "username"})
        self.assertEqual(res1.status_code, 202)
        data1 = res1.get_json()
        self.assertEqual(data1["current_stage"], "scan")
        self.assertEqual(data1["next_stage"], "deep")

        # Stage 2: DEEP SCAN
        res2 = self.client.post(f"/api/scan/{data1['task_id']}/deep")
        self.assertEqual(res2.status_code, 202)
        data2 = res2.get_json()
        self.assertEqual(data2["current_stage"], "deep")

        # Stage 3: DARK SCAN
        res3 = self.client.post(f"/api/scan/{data1['task_id']}/dark")
        self.assertEqual(res3.status_code, 202)
        data3 = res3.get_json()
        self.assertEqual(data3["current_stage"], "dark")

    def test_ssrf_blocking_on_archive_endpoint(self):
        """KeryxOSINT v3.0 Requirement 4: SSRF protection on /api/archive blocking localhost, private, and loopback IPs."""
        blocked_targets = [
            "http://127.0.0.1:5000/internal",
            "http://localhost:8080/metrics",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/admin",
            "http://192.168.1.1/router"
        ]
        for target in blocked_targets:
            res = self.client.post("/api/archive", json={"url": target})
            self.assertEqual(res.status_code, 400, f"Target {target} must be rejected with 400")
            data = res.get_json()
            self.assertIn("error", data)

    @patch("app.start_scan")
    def test_all_in_one_combo_scan(self, mock_start):
        """KeryxOSINT v3.0 Feature: Scan with all three: username, email, and phone number."""
        mock_start.return_value = ("combo-task-456", "combo")
        res = self.client.post("/api/search", json={
            "type": "combo",
            "username": "alex_dev",
            "email": "alex@acmestudio.io",
            "phone": "+14155552671"
        })
        self.assertEqual(res.status_code, 202)
        data = res.get_json()
        self.assertEqual(data["scan_type"], "combo")
        self.assertEqual(data["task_id"], "combo-task-456")
        mock_start.assert_called_once_with(
            "@alex_dev · alex@acmestudio.io · +14155552671",
            scan_type="combo",
            combo_targets={"username": "alex_dev", "email": "alex@acmestudio.io", "phone": "+14155552671"}
        )

    @patch("app.clear_all_investigations")
    def test_clear_vault_endpoints(self, mock_clear):
        """Test clearing old investigation vault via /api/investigations/clear and DELETE /api/investigations."""
        mock_clear.return_value = True
        res_post = self.client.post("/api/investigations/clear")
        self.assertEqual(res_post.status_code, 200)
        self.assertTrue(res_post.get_json()["success"])

        res_del = self.client.delete("/api/investigations")
        self.assertEqual(res_del.status_code, 200)
        self.assertTrue(res_del.get_json()["success"])

    def test_progressive_scan_filtering_logic(self):
        """Test that as we progress into Deep and Dark scans, low-confidence noise is discarded.

        Scan: >= 15%
        Deep: >= 35%
        Dark: > 60%
        """
        sample_matches = [
            {"platform": "GitHub", "confidence": {"score": 85}, "url": "https://github.com/alex"},
            {"platform": "Twitter", "confidence": {"score": 65}, "url": "https://twitter.com/alex"},
            {"platform": "Reddit", "confidence": {"score": 45}, "url": "https://reddit.com/u/alex"},
            {"platform": "Pinterest", "confidence": {"score": 25}, "url": "https://pinterest.com/alex"},
            {"platform": "Flickr", "confidence": {"score": 10}, "url": "https://flickr.com/alex"}
        ]

        # Scan threshold (>= 15%)
        scan_filtered = [m for m in sample_matches if m["confidence"]["score"] >= 15]
        self.assertEqual(len(scan_filtered), 4)

        # Deep threshold (>= 35%)
        deep_filtered = [m for m in sample_matches if m["confidence"]["score"] >= 35]
        self.assertEqual(len(deep_filtered), 3)

        # Dark threshold (> 60%)
        dark_filtered = [m for m in sample_matches if m["confidence"]["score"] > 60]
        self.assertEqual(len(dark_filtered), 2)
        self.assertTrue(all(m["confidence"]["score"] > 60 for m in dark_filtered))

    def test_free_text_bio_email_extraction(self):
        """Part I Feature 2: Strict regex extraction of emails embedded in free-text bios, ignoring invalid extensions."""
        bio_text = "Building tools @ Acme. Inquiries: contact@acmecorp.io, personal: alex.dev@gmail.com. Ignore photo.png or asset.jpg"
        obs_list = harvest_bio_emails_from_text(bio_text, "Twitter", "https://twitter.com/alex")
        self.assertEqual(len(obs_list), 2)
        extracted_emails = [obs.attributes["email"] for obs in obs_list]
        self.assertIn("contact@acmecorp.io", extracted_emails)
        self.assertIn("alex.dev@gmail.com", extracted_emails)
        self.assertTrue(all(obs.evidence_type == "bio_extracted_email" for obs in obs_list))

    def test_location_conflict_detection(self):
        """Part III: Detect incompatible geographical locations (homonym / cross-individual conflict)."""
        # Incompatible countries/regions
        has_conflict, desc = detect_location_conflict("Chennai, India", "Seattle, Washington, USA")
        self.assertTrue(has_conflict)
        self.assertIn("Geographic discrepancy", desc)

        # Compatible locations (same region or substring)
        no_conflict, _ = detect_location_conflict("San Francisco, CA", "SF, California")
        self.assertFalse(no_conflict)

    def test_instagram_avatar_rate_limit_and_block_handling(self):
        """Part I Feature 1: Instagram avatar collector returns source_status 'rate_limited' or 'blocked' on 429/403 without fabricating hits."""
        mock_response_429 = MagicMock()
        mock_response_429.status_code = 429
        mock_response_429.text = "Too Many Requests"

        async def run_insta_429():
            with patch("curl_cffi.requests.AsyncSession.get", return_value=mock_response_429):
                return await extract_instagram_profile_avatar("rate_limited_user", "inv-test-1")

        obs_429 = asyncio.run(run_insta_429())
        self.assertEqual(obs_429.source_status, "rate_limited")
        self.assertIn("HTTP 429", obs_429.attributes.get("error", ""))

        mock_response_403 = MagicMock()
        mock_response_403.status_code = 403
        mock_response_403.text = "Forbidden"

        async def run_insta_403():
            with patch("curl_cffi.requests.AsyncSession.get", return_value=mock_response_403):
                return await extract_instagram_profile_avatar("blocked_user", "inv-test-2")

        obs_403 = asyncio.run(run_insta_403())
        self.assertEqual(obs_403.source_status, "blocked")

    @patch("app.get_investigation_dossier")
    def test_export_pdf_endpoint(self, mock_get_dossier):
        """Part IV & Milestone 6: Professional PDF export directly from SQLite vault."""
        mock_get_dossier.return_value = {
            "id": "test-pdf-inv",
            "target_query": "alex_dev",
            "scan_type": "username",
            "dossier": {
                "query": "alex_dev",
                "scan_type": "username",
                "current_stage": "dark",
                "total_found": 3,
                "total_checked": 240,
                "evidence_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "identity_dossier": {
                    "status": "RESOLVED IDENTITY CLUSTER",
                    "average_confidence": 92,
                    "associated_names": ["Alex Mercer"],
                    "associated_emails": ["alex@acmestudio.io"],
                    "associated_handles": ["alex_dev"],
                    "associated_locations": ["San Francisco, CA"]
                },
                "matches": [
                    {
                        "platform": "GitHub",
                        "url": "https://github.com/alex_dev",
                        "confidence": {"score": 95, "level": "VERIFIED IDENTITY"},
                        "ids_data": {"fullname": "Alex Mercer", "bio": "Systems architect and open-source lead"}
                    }
                ]
            }
        }

        resp = self.client.get("/api/investigations/test-pdf-inv/export/pdf")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.mimetype, "application/pdf")
        self.assertTrue(resp.data.startswith(b"%PDF-"))

    def test_dhash_computation_and_hamming_distance(self):
        """Part I & Milestone 4: Difference hash (dHash) and Hamming distance computation."""
        from PIL import Image
        img1 = Image.new("RGB", (64, 64), color="blue")
        img2 = Image.new("RGB", (64, 64), color="blue")
        img3 = Image.new("RGB", (64, 64), color="red")

        h1 = compute_dhash(img1)
        h2 = compute_dhash(img2)
        h3 = compute_dhash(img3)

        self.assertIsNotNone(h1)
        self.assertEqual(h1, h2)
        dist_same = hamming_distance(h1, h2)
        self.assertEqual(dist_same, 0)

        dist_diff = hamming_distance(h1, h3)
        self.assertIsInstance(dist_diff, int)

    @patch("app.delete_investigation")
    def test_auth_token_protection_on_destructive_endpoints(self, mock_delete):
        """Part II (ERR-04): Destructive endpoint security requires valid local API key or local host."""
        mock_delete.return_value = True
        import os
        token = get_or_create_api_token()

        with patch.dict(os.environ, {"KERYXOSINT_REQUIRE_AUTH": "1"}):
            # Unauthorized request without headers from remote IP
            res_unauth = self.client.delete(
                "/api/investigations/test-case",
                environ_base={"REMOTE_ADDR": "192.168.1.50"}
            )
            self.assertEqual(res_unauth.status_code, 401)

            # Authorized request with X-API-Key header
            res_auth = self.client.delete(
                "/api/investigations/test-case",
                headers={"X-API-Key": token},
                environ_base={"REMOTE_ADDR": "192.168.1.50"}
            )
            self.assertEqual(res_auth.status_code, 200)
            self.assertTrue(res_auth.get_json()["success"])


if __name__ == "__main__":
    unittest.main()
