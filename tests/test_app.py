import unittest
from unittest.mock import patch
from app import app
from telecom import parse_and_classify_phone
from resolution import calculate_confidence_score, resolve_entities
from temporal import analyze_temporal_footprint
from image_hasher import compute_dhash, hamming_distance
from cert_transparency import extract_domain
from database import save_investigation, list_investigations, get_investigation_dossier, delete_investigation
from ai_briefing import generate_about_briefing


class TestKeryxOSINTApp(unittest.TestCase):
    def setUp(self):
        app.config["TESTING"] = True
        self.client = app.test_client()

    def test_index_route(self):
        """Test that the dashboard homepage renders successfully."""
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"KeryxOSINT", response.data)

    def test_health_check(self):
        """Test GET /api/health returns 200 with standalone mode and capabilities."""
        response = self.client.get("/api/health")
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data["status"], "healthy")
        self.assertEqual(data["mode"], "standalone-local")
        self.assertTrue(data["capabilities"]["line_type_intelligence"])
        self.assertTrue(data["capabilities"]["entity_resolution_engine"])
        self.assertTrue(data["capabilities"]["git_commit_forensics"])
        self.assertTrue(data["capabilities"]["temporal_timezone_estimation"])
        self.assertTrue(data["capabilities"]["persistent_sqlite_vault"])

    def test_search_missing_username(self):
        """Test POST /api/search with empty body returns 400."""
        response = self.client.post("/api/search", json={})
        self.assertEqual(response.status_code, 400)
        data = response.get_json()
        self.assertIn("error", data)

    def test_search_whitespace_username(self):
        """Test POST /api/search with whitespace username returns 400."""
        response = self.client.post("/api/search", json={"username": "   "})
        self.assertEqual(response.status_code, 400)
        data = response.get_json()
        self.assertIn("error", data)

    @patch("app.start_scan")
    def test_search_valid_username(self, mock_start):
        """Test POST /api/search submits task and returns 202."""
        mock_start.return_value = ("mock-uuid-1234", "username")
        response = self.client.post("/api/search", json={"username": "test_user"})
        self.assertEqual(response.status_code, 202)
        data = response.get_json()
        self.assertEqual(data["task_id"], "mock-uuid-1234")
        self.assertEqual(data["status"], "Scan initiated")
        mock_start.assert_called_once_with("test_user", "auto")

    @patch("app.get_scan_status")
    def test_status_pending(self, mock_status):
        """Test GET /api/status/<id> when task is pending."""
        mock_status.return_value = {
            "task_id": "mock-uuid-1234",
            "state": "PENDING",
            "status": "Queued in local thread pool...",
            "result": None,
            "error": None
        }
        response = self.client.get("/api/status/mock-uuid-1234")
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data["state"], "PENDING")

    @patch("app.get_scan_status")
    def test_status_success(self, mock_status):
        """Test GET /api/status/<id> when task completed."""
        mock_status.return_value = {
            "task_id": "mock-uuid-1234",
            "state": "SUCCESS",
            "status": "Scan completed successfully.",
            "result": {
                "username": "test_user",
                "total_found": 1,
                "matches": [
                    {
                        "platform": "GitHub",
                        "url": "https://github.com/test_user",
                        "http_status": 200,
                        "ids_data": {}
                    }
                ]
            },
            "error": None
        }
        response = self.client.get("/api/status/mock-uuid-1234")
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data["state"], "SUCCESS")
        self.assertEqual(data["result"]["total_found"], 1)

    @patch("app.get_scan_status")
    def test_status_not_found(self, mock_status):
        """Test GET /api/status/<id> returns 404 when task doesn't exist."""
        mock_status.return_value = {"state": "FAILURE", "error": "Task not found"}
        response = self.client.get("/api/status/non-existent-task")
        self.assertEqual(response.status_code, 404)

    @patch("app.cancel_scan")
    def test_cancel_task(self, mock_cancel):
        """Test POST /api/cancel/<id> aborts active scan."""
        mock_cancel.return_value = True
        response = self.client.post("/api/cancel/mock-uuid-1234")
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data["status"], "revoked")
        mock_cancel.assert_called_once_with("mock-uuid-1234")

    @patch("app.cancel_scan")
    def test_cancel_task_not_found(self, mock_cancel):
        """Test POST /api/cancel/<id> returns 404 for unknown task."""
        mock_cancel.return_value = False
        response = self.client.post("/api/cancel/unknown-id")
        self.assertEqual(response.status_code, 404)

    def test_telecom_line_type_intelligence(self):
        """Test that line type intelligence correctly identifies phone number metadata."""
        meta = parse_and_classify_phone("+14155552671")
        self.assertEqual(meta["country_code"], "+1")
        self.assertIn("line_type", meta)
        self.assertIn("risk_level", meta)
        self.assertTrue(meta["is_possible"])

    def test_entity_resolution_and_confidence(self):
        """Test that confidence scoring and entity resolution aggregate discovered attributes."""
        match = {
            "platform": "GitHub",
            "category": "Profile",
            "url": "https://github.com/alice_sec",
            "http_status": 200,
            "avatar": "https://avatars.githubusercontent.com/u/123",
            "ids_data": {
                "name": "Alice Developer",
                "location": "San Francisco",
                "bio": "Security researcher"
            }
        }
        score_info = calculate_confidence_score(match, "alice_sec")
        self.assertGreaterEqual(score_info["score"], 70)
        self.assertIn(score_info["level"], ("HIGH CONFIDENCE", "VERIFIED IDENTITY"))

        dossier = resolve_entities([match], "alice_sec", "username", extra_emails=["alice@custom.io"])
        self.assertIn("Alice Developer", dossier["associated_names"])
        self.assertIn("San Francisco", dossier["associated_locations"])
        self.assertIn("alice@custom.io", dossier["associated_emails"])

    def test_temporal_footprint(self):
        """Test 24hr activity distribution and timezone inference."""
        sample_timestamps = [
            "2026-11-20T14:10:00Z",
            "2026-11-20T15:20:00Z",
            "2026-11-21T16:00:00Z",
            "2026-11-21T17:45:00Z"
        ]
        res = analyze_temporal_footprint(sample_timestamps)
        self.assertTrue(res["has_data"])
        self.assertEqual(len(res["hourly_distribution"]), 24)
        self.assertIn("estimated_timezone", res)

    def test_image_hasher_hamming_distance(self):
        """Test difference hash distance calculation."""
        hash1 = "ffff0000ffff0000"
        hash2 = "ffff0000ffff0001"  # 1 bit difference
        dist = hamming_distance(hash1, hash2)
        self.assertEqual(dist, 1)

    def test_domain_extraction(self):
        """Test domain extraction from emails and URLs."""
        self.assertEqual(extract_domain("target@company.com"), "company.com")
        self.assertEqual(extract_domain("https://sub.portal.org/path"), "sub.portal.org")

    def test_database_persistence_and_api(self):
        """Test saving and retrieving investigation cases from SQLite."""
        test_id = "test-vault-uuid-999"
        mock_dossier = {"query": "target_x", "matches": [{"platform": "Reddit"}]}
        save_investigation(test_id, "target_x", "username", mock_dossier, "COMPLETED")

        item = get_investigation_dossier(test_id)
        self.assertIsNotNone(item)
        self.assertEqual(item["target_query"], "target_x")

        # Test GET /api/investigations endpoint
        resp = self.client.get("/api/investigations")
        self.assertEqual(resp.status_code, 200)
        cases = resp.get_json().get("investigations", [])
        self.assertTrue(any(c["id"] == test_id for c in cases))

        # Cleanup
        delete_investigation(test_id)

    def test_ai_briefing_generation(self):
        """Test that the AI briefing engine produces an authoritative ABOUT summary."""
        import asyncio
        briefing = asyncio.run(generate_about_briefing(
            "kalakkal karthikeyan",
            ids_data_samples=[{"platform": "GitHub", "company": "HollowBoat", "role": "Founder", "bio": "Founder of HollowBoat"}]
        ))
        self.assertTrue(briefing["has_briefing"])
        self.assertIn("HollowBoat", briefing["summary"])
        self.assertIn("Kalakkal Karthikeyan", briefing["title"])


if __name__ == "__main__":
    unittest.main()
