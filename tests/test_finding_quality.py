import unittest
from unittest.mock import patch

from core.evidence import observation_integrity, seal_observations
from core.finding_quality import batch_outcome, eligible_spec, response_status
from modules.lmstudio_analyst import build_compact_report_context, generate_optional_ai_brief


class FindingQualityTests(unittest.TestCase):
    def setUp(self):
        self.record = {
            "module": "example", "url": "https://example.org/a",
            "found": True, "data": {"title": "Source excerpt"},
        }

    def test_missing_http_status_is_unknown(self):
        self.assertIsNone(response_status(self.record))
        self.assertEqual(batch_outcome(self.record), "success")
        for status, expected in [("429", "rate_limited"), (403, "blocked"), (503, "unavailable")]:
            self.assertEqual(batch_outcome(dict(self.record, http_status=status)), expected)

    def test_generated_and_empty_fields_do_not_establish_a_match(self):
        for data in ({}, {"http_status": 200}, {"matches": [None, ""]},
                     {"count": 1, "query": "x", "results": ["x"]}, {"pivot_usernames": ["x"]}):
            self.assertEqual(batch_outcome(dict(self.record, data=data)), "inconclusive")
        self.assertEqual(batch_outcome({"found": False}), "empty")
        self.assertEqual(batch_outcome(dict(self.record, negative_control="matched")), "inconclusive")

    def test_exclude_indirect_checks(self):
        for kind in ("dork", "links", "head"):
            self.assertFalse(eligible_spec({"kind": kind}))
        self.assertFalse(eligible_spec({"mode": "dork"}))
        self.assertTrue(eligible_spec({"kind": "json"}))

    def test_pins_and_duplicates(self):
        cards = [self.record, dict(self.record, url=self.record["url"] + "#fragment")]
        context = build_compact_report_context(cards, "sample", pinned_cards=[self.record])
        self.assertEqual(len(context["observations"]), 1)
        self.assertTrue(context["observations"][0]["pinned"])
        context = build_compact_report_context([dict(self.record, is_dismissed=True)], "sample",
                                               pinned_cards=[self.record])
        self.assertEqual(context["observations"], [])

    @patch("modules.lmstudio_analyst.get_active_lmstudio_model", return_value="local")
    @patch("modules.lmstudio_analyst.requests.post")
    def test_brief_rejects_unknown_sources(self, post, model):
        post.return_value.status_code = 200
        for citation, expected in [("[E1]", True), ("[E2]", False), ("", False)]:
            content = f"Source excerpt {citation}\n\nUncertain.\n\nCheck pending."
            post.return_value.json.return_value = {"choices": [{"message": {"content": content}}]}
            result = generate_optional_ai_brief([self.record], "sample")
            self.assertEqual(result["available"], expected)

    def test_large_dossier_filters_duplicates_and_dismissals(self):
        cards = [self.record] * 300 + [dict(self.record, is_dismissed=True, url=self.record["url"] + "#x")]
        self.assertEqual(build_compact_report_context(cards, "sample")["observations"], [])

    @patch.dict("os.environ", {"KERYXOSINT_REVIEW_MODEL": "reviewer"})
    @patch("modules.lmstudio_analyst.get_active_lmstudio_model", return_value="draft")
    @patch("modules.lmstudio_analyst.requests.post")
    def test_optional_review_uses_a_separate_model(self, post, model):
        post.return_value.status_code = 200
        content = "Excerpt [E1]\n\nUncertain.\n\nReview pending."
        post.return_value.json.return_value = {"choices": [{"message": {"content": content}}]}
        result = generate_optional_ai_brief([self.record], "sample")
        self.assertTrue(result["available"])
        self.assertEqual([call.kwargs["json"]["model"] for call in post.call_args_list], ["draft", "reviewer"])

    def test_snapshot_integrity_tracks_content_and_preserves_review_actions(self):
        case = {"query": "sample", "matches": [self.record]}
        self.assertEqual(observation_integrity(case), "unknown")
        seal_observations(case)
        self.record.update(is_pinned=True, is_dismissed=False)
        self.assertEqual(observation_integrity(case), "consistent")
        self.record["data"]["title"] = "Changed"
        self.assertEqual(observation_integrity(case), "mismatch")

    def test_contradictory_response_is_quarantined(self):
        for data in [{"status_code": 403}, {"http_status": 204}, {"exists": False},
                     {"negative_control": {"found": True}}, {"status": "failed"}]:
            card = dict(self.record, http_status=200, data={**self.record["data"], **data})
            self.assertNotEqual(batch_outcome(card), "success")
            self.assertFalse(build_compact_report_context([card], "sample")["observations"])

    def test_context_respects_utf8_budget(self):
        import json
        cards = [dict(self.record, url=f"https://example.org/{i}/" + "x" * 1200) for i in range(100)]
        context = build_compact_report_context(cards, "sample")
        self.assertTrue(context["observations"])
        self.assertLess(len(json.dumps(context, ensure_ascii=False).encode("utf-8")), 17000)

    def test_failed_control_wins_in_either_order(self):
        from modules.free_batch_01 import normalize_batch_results
        failed = dict(self.record, negative_control={"found": True})
        for pair in ([failed, self.record], [self.record, failed]):
            rows = normalize_batch_results(pair, "sample")
            self.assertEqual(len(rows), 1)
            self.assertFalse(rows[0]["found"])
            self.assertEqual(rows[0]["source_status"], "inconclusive")
            self.assertTrue(rows[0]["control_matched"])

    def test_reference_validation_and_order(self):
        from modules.lmstudio_analyst import resolve_references
        context = {"observations": [{"id": "E1"}, {"id": "E2"}]}
        rows = resolve_references("One [E2, E1] two [E2]", context)
        self.assertEqual([row["id"] for row in rows], ["E2", "E1"])
        self.assertIsNone(resolve_references("One [E1, E7]", context))
        self.assertIsNone(resolve_references("One [E1]", {"observations": [{"id": "E1"}] * 2}))

    @patch("modules.lmstudio_analyst.get_active_lmstudio_model", return_value="local")
    @patch("modules.lmstudio_analyst.requests.post")
    def test_chat_rejects_unknown_source(self, post, model):
        from modules.lmstudio_analyst import chat_with_lmstudio_report
        post.return_value.status_code = 200
        post.return_value.json.return_value = {"choices": [{"message": {"content": "Claim [E9]"}}]}
        result = chat_with_lmstudio_report("sample", {"observations": [{"id": "E1"}]}, "", [])
        self.assertFalse(result["available"])

    def test_metadata_only_records_never_enter_the_brief(self):
        for data in [{"search_results": [{"url": "https://example.org"}]},
                     {"source": "Example", "links": ["https://example.org"]},
                     {"note": "ok", "found": True}, {"items": [{"count": 1, "success": True}]}]:
            self.assertEqual(batch_outcome(dict(self.record, data=data)), "inconclusive")
            legacy = {"platform": "sample", "url": self.record["url"], "ids_data": data}
            self.assertFalse(build_compact_report_context([legacy], "sample")["observations"])

    def test_malformed_card_does_not_break_a_batch(self):
        from modules.free_batch_01 import normalize_batch_results
        records = [dict(self.record, module="broken", evidence_type=[]), self.record]
        rows = normalize_batch_results(records, "sample")
        self.assertEqual([r["source_status"] for r in rows], ["inconclusive", "success"])
        context = build_compact_report_context(records, "sample")
        self.assertEqual([r["source"] for r in context["observations"]], ["example"])

    def test_sample_exposes_coverage_limits(self):
        records = [dict(self.record, url=f"https://example.org/{i}") for i in range(45)]
        sample = build_compact_report_context(records, "fixture")
        self.assertEqual(sample["selection"], {
            "input_records": 45, "included_records": 30,
            "sources_with_timestamps": 0, "unique_hosts": 1,
        })
