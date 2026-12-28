import io
import os
import sys
import tempfile
import unittest
import zipfile

from app import app
from core.cache import PublicResponseCache
from core.collision import detect_target_collisions, summarize_coverage
from core.governance import (
    check_consent_requirement,
    find_expired_cases,
    get_case_retention,
    purge_expired_cases,
    set_case_retention,
)
from core.net_safety import (
    check_redirect_safety,
    is_private_or_reserved_ip,
    validate_and_normalize_target,
    validate_outbound_url,
)
from core.network_policy import DEFAULT_NETWORK_POLICY, SourceRateLimiter, retry_with_backoff
from core.safe_exec import (
    bounded_read_bytes,
    inspect_zip_safety,
    safe_json_loads,
    safe_run_subprocess,
)


class TestMaster10Pct(unittest.TestCase):
    def setUp(self):
        app.config["TESTING"] = True
        self.client = app.test_client()

    def test_input_validation_and_ssrf_defense(self):
        ok = validate_and_normalize_target("email", "  Alice.Dev@Example.COM ")
        self.assertTrue(ok["valid"])
        self.assertEqual(ok["original_value"], "  Alice.Dev@Example.COM ")
        self.assertEqual(ok["normalized_value"], "alice.dev@example.com")

        bad = validate_and_normalize_target("domain", "not a valid domain!!\x00")
        self.assertFalse(bad["valid"])

        self.assertTrue(is_private_or_reserved_ip("127.0.0.1"))
        self.assertTrue(is_private_or_reserved_ip("169.254.169.254"))
        self.assertFalse(is_private_or_reserved_ip("8.8.8.8"))

        self.assertFalse(validate_outbound_url("http://169.254.169.254/latest/meta-data")[0])
        self.assertFalse(validate_outbound_url("file:///etc/passwd")[0])
        self.assertFalse(validate_outbound_url("https://user:pass@example.com")[0])
        self.assertTrue(validate_outbound_url("https://api.github.com/users/octocat")[0])

        self.assertFalse(check_redirect_safety(["https://example.com", "http://127.0.0.1/admin"])[0])
        self.assertFalse(check_redirect_safety(["https://a.com", "https://b.com", "https://c.com", "https://d.com", "https://e.com"], max_hops=3)[0])

    def test_network_policy_retry_and_rate_limiter(self):
        self.assertEqual(DEFAULT_NETWORK_POLICY.max_redirects, 3)
        limiter = SourceRateLimiter()
        self.assertFalse(limiter.is_in_cooldown("github.com"))
        limiter.mark_rate_limited("github.com", cooldown_seconds=5.0)
        self.assertTrue(limiter.is_in_cooldown("github.com"))
        limiter.record_request("pypi.org")
        self.assertEqual(limiter.status()["request_counts"]["pypi.org"], 1)

        attempts = {"n": 0}

        def flaky():
            attempts["n"] += 1
            if attempts["n"] < 2:
                raise TimeoutError("transient")
            return "ok"

        self.assertEqual(retry_with_backoff(flaky, max_retries=2, base_delay=0.001, max_delay=0.01), "ok")
        self.assertEqual(attempts["n"], 2)

        with self.assertRaises(ValueError):
            retry_with_backoff(lambda: (_ for _ in ()).throw(ValueError("bad input")), max_retries=2, base_delay=0.001)

    def test_parser_and_subprocess_safety(self):
        with self.assertRaises(ValueError):
            bounded_read_bytes(b"a" * 100, max_bytes=10)
        with self.assertRaises(ValueError):
            safe_json_loads('{"k": "value"}', max_bytes=5)
        self.assertEqual(safe_json_loads('{"k": 1}', max_bytes=100)["k"], 1)

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("../../evil.txt", "pwned")
        safe, reason = inspect_zip_safety(buf.getvalue())
        self.assertFalse(safe)
        self.assertIn("unsafe zip member", reason.lower())

        with self.assertRaises(ValueError):
            safe_run_subprocess("echo hello")  # type: ignore[arg-type]

        res = safe_run_subprocess([sys.executable, "-c", "print('safe_ok')"], timeout=5.0)
        self.assertEqual(res["returncode"], 0)
        self.assertIn("safe_ok", res["stdout"])
        self.assertFalse(res["timed_out"])

    def test_ttl_cache_redaction_and_expiry(self):
        cache = PublicResponseCache(max_entries=10, default_ttl_seconds=60)
        cache.set("github", "octocat", {"login": "octocat", "api_key": "ghp_secret123"}, ttl_seconds=60)
        hit = cache.get("github", "octocat")
        self.assertIsNotNone(hit)
        self.assertNotIn("ghp_secret123", str(hit))
        self.assertEqual(cache.stats()["hits"], 1)

        cache.set("rdap", "expired.com", {"ok": True}, ttl_seconds=-1)
        self.assertGreaterEqual(cache.purge_expired(), 1)
        self.assertIsNone(cache.get("rdap", "expired.com"))

    def test_collision_detection_and_coverage_summary(self):
        matches = [
            {"platform": "GitHub", "url": "https://github.com/smith", "ids_data": {"name": "John Smith", "email": "smith@gmail.com"}},
            {"platform": "GitLab", "url": "https://gitlab.com/smith", "ids_data": {"name": "Jane Smith"}},
        ]
        col = detect_target_collisions(matches, "smith", scan_type="surname")
        self.assertTrue(col["has_collisions"])
        types = {w["type"] for w in col["warnings"]}
        self.assertIn("common_name_collision", types)
        self.assertIn("generic_domain_collision", types)

        cov = summarize_coverage([
            {"module": "rdap", "found": True, "error": None},
            {"module": "dork1", "found": False, "error": "HTTP 429 rate limited"},
            {"module": "whois", "found": False, "error": "Read timed out"},
            {"module": "npm", "found": False, "error": None},
        ])
        self.assertEqual(cov["counts"]["success"], 1)
        self.assertEqual(cov["counts"]["rate_limited"], 1)
        self.assertEqual(cov["counts"]["unavailable"], 1)
        self.assertEqual(cov["counts"]["empty"], 1)
        self.assertTrue(len(cov["limitations"]) >= 1)

    def test_consent_retention_and_flask_endpoints(self):
        c1 = check_consent_requirement("surname", consent_acknowledged=False, enforce=True)
        self.assertTrue(c1["requires_consent"])
        self.assertFalse(c1["allowed"])

        c2 = check_consent_requirement("surname", consent_acknowledged=True, enforce=True)
        self.assertTrue(c2["allowed"])

        fd, tmp_db = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        try:
            pol = set_case_retention("case-ret-1", 30, db_path=tmp_db)
            self.assertEqual(pol["retention_days"], 30)
            self.assertEqual(get_case_retention("case-ret-1", db_path=tmp_db)["retention_days"], 30)
            expired = find_expired_cases(now_iso="2099-01-01T00:00:00+00:00", db_path=tmp_db)
            self.assertIn("case-ret-1", expired)
            purged = purge_expired_cases(now_iso="2099-01-01T00:00:00+00:00", db_path=tmp_db)
            self.assertIn("case-ret-1", purged)
            self.assertIsNone(get_case_retention("case-ret-1", db_path=tmp_db))
        finally:
            if os.path.exists(tmp_db):
                os.remove(tmp_db)

        self.assertEqual(self.client.get("/api/cache/stats").status_code, 200)
        self.assertEqual(self.client.get("/api/rate-limits").status_code, 200)
        resp = self.client.post("/api/consent/check", json={"type": "person", "consent_acknowledged": False, "enforce": True})
        self.assertEqual(resp.status_code, 200)
        self.assertFalse(resp.get_json()["allowed"])


if __name__ == "__main__":
    unittest.main()
