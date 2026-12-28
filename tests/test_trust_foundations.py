import os
import tempfile
import unittest

from app import app
from core.audit import get_audit_trail, record_audit_event
from core.evidence import (
    COLLECTOR_STATES,
    TRUST_TIERS,
    attach_provenance,
    make_evidence_id,
    normalize_collector_state,
)
from core.observability import (
    ERROR_CATEGORIES,
    MetricsRegistry,
    classify_error,
    sanitize_error_message,
)
from core.privacy import redact_dict, redact_dossier_for_export, redact_sensitive_text


class TestTrustFoundations(unittest.TestCase):
    def setUp(self):
        app.config["TESTING"] = True
        self.client = app.test_client()

    def test_evidence_provenance_and_idempotency(self):
        finding = {"platform": "GitHub", "url": "https://github.com/octocat", "found": True}
        ev1 = attach_provenance(finding, source="github_api", trust_tier="direct_evidence")
        ev2 = attach_provenance(finding, source="github_api", trust_tier="direct_evidence")

        self.assertEqual(ev1["evidence_id"], ev2["evidence_id"])
        self.assertTrue(ev1["evidence_id"].startswith("ev_"))
        self.assertIn(ev1["trust_tier"], TRUST_TIERS)
        self.assertEqual(ev1["status"], "success")
        self.assertEqual(ev1["source_url"], "https://github.com/octocat")
        self.assertNotIn("evidence_id", finding)

    def test_failed_source_not_marked_negative(self):
        self.assertEqual(normalize_collector_state(False, http_status=429), "rate_limited")
        self.assertEqual(normalize_collector_state(False, error="Read timed out"), "unavailable")
        self.assertEqual(normalize_collector_state(False, error="JSON decode error"), "error")
        self.assertEqual(normalize_collector_state(False), "empty")
        for st in ("success", "empty", "unavailable", "rate_limited", "error"):
            self.assertIn(st, COLLECTOR_STATES)

    def test_error_taxonomy_and_sanitization(self):
        self.assertEqual(classify_error("Request timed out after 8s"), "timeout")
        self.assertEqual(classify_error("HTTP 429", status_code=429), "rate_limit")
        self.assertEqual(classify_error("TLS handshake failed"), "tls")
        self.assertIn(classify_error(None), ERROR_CATEGORIES)

        raw = "GET https://alice:s3cr3t@api.example.com/v1?api_key=AIzaSyDummyKey12345 failed Bearer eyJhbGciOiJIUzI1NiJ9"
        clean = sanitize_error_message(raw)
        self.assertNotIn("s3cr3t", clean)
        self.assertNotIn("AIzaSyDummyKey12345", clean)
        self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", clean)

    def test_metrics_registry_snapshot(self):
        reg = MetricsRegistry()
        reg.record_collector_run("rdap_lookup", 42.5, "success", result_count=1)
        reg.record_collector_run("dork_probe", 110.0, "rate_limited", result_count=0, error_category="rate_limit")
        snap = reg.snapshot()
        self.assertEqual(snap["total_runs"], 2)
        self.assertEqual(snap["success_count"], 1)
        self.assertEqual(snap["rate_limited_count"], 1)
        self.assertEqual(snap["error_breakdown"]["rate_limit"], 1)

    def test_privacy_redaction_and_export(self):
        text = "Cookie: sessionid=abc123xyz; Authorization: Bearer my_secret_token_999"
        red = redact_sensitive_text(text)
        self.assertNotIn("abc123xyz", red)
        self.assertNotIn("my_secret_token_999", red)

        dossier = {
            "target": "alice",
            "api_key": "ghp_supersecret123456",
            "associated_emails": ["alice.dev@example.com"],
            "associated_phones": ["+14155552671"],
        }
        exported = redact_dossier_for_export(dossier, redact_emails=True, redact_phones=True)
        self.assertNotIn("ghp_supersecret123456", str(exported))
        self.assertNotIn("alice.dev@example.com", str(exported))
        self.assertNotIn("2671" if False else "+14155552671", str(exported))
        # Original unmutated
        self.assertEqual(dossier["api_key"], "ghp_supersecret123456")

    def test_audit_trail_temp_db_and_endpoints(self):
        fd, tmp_db = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        try:
            row_id = record_audit_event(
                "test-case-99",
                "exclude_item",
                target_type="match",
                target_value="https://example.com/noise",
                details={"reason": "false_positive"},
                db_path=tmp_db,
            )
            self.assertGreater(row_id, 0)
            events = get_audit_trail("test-case-99", db_path=tmp_db)
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["action"], "exclude_item")
            self.assertEqual(events[0]["details"]["reason"], "false_positive")
        finally:
            if os.path.exists(tmp_db):
                os.remove(tmp_db)

        m_resp = self.client.get("/api/metrics")
        self.assertEqual(m_resp.status_code, 200)
        self.assertIn("total_runs", m_resp.get_json())

        a_resp = self.client.get("/api/scan/test-case-nonexistent/audit")
        self.assertEqual(a_resp.status_code, 200)
        self.assertEqual(a_resp.get_json()["events"], [])


if __name__ == "__main__":
    unittest.main()
