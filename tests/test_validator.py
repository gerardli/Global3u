import json
import os
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))
import validate_lines as validator


class TestIdentityAndLiveness(unittest.TestCase):
    def test_wrong_channel_mismatch_reachable(self):
        ocr = {"available": True, "text": "TVBS NEWS", "clocks": [], "dates": []}
        self.assertEqual(validator.check_identity("凤凰香港台", ocr), "mismatch")

    def test_expected_channel_match(self):
        ocr = {"available": True, "text": "TVBS NEWS", "clocks": [], "dates": []}
        self.assertEqual(validator.check_identity("TVBS新闻台", ocr), "match")

    def test_shared_phoenix_brand_is_not_exact_channel_match(self):
        generic = {"available": True, "text": "凤凰", "clocks": [], "dates": []}
        other_feed = {"available": True, "text": "凤凰资讯", "clocks": [], "dates": []}
        self.assertEqual(validator.check_identity("凤凰香港台", generic), "unknown")
        self.assertEqual(validator.check_identity("凤凰香港台", other_feed), "mismatch")

    def test_old_year_suspect(self):
        ocr = {"available": True, "text": "TVBS NEWS 2025", "clocks": [], "dates": ["2025"]}
        result = validator.liveness(
            "TVBS新闻台", ocr, "2026-12-15T03:19:00+00:00"
        )
        self.assertEqual(result["verdict"], "loop_or_old_suspect")

    def test_repeated_visual_cycle_suspect(self):
        ocr = {"available": True, "text": "TVBS NEWS", "clocks": [], "dates": []}
        result = validator.liveness(
            "TVBS新闻台", ocr, "2026-12-15T03:19:00+00:00",
            loop_period_seconds=3,
        )
        self.assertEqual(result["verdict"], "loop_or_old_suspect")

    def test_clock_logo_alone_not_live(self):
        ocr = {"available": True, "text": "凤凰 11:19", "clocks": ["11:19"], "dates": []}
        result = validator.liveness(
            "凤凰香港台", ocr, "2026-12-15T03:19:00+00:00"
        )
        self.assertEqual(result["verdict"], "inconclusive")

    def test_live_with_pdt_corroboration(self):
        ocr = {"available": True, "text": "凤凰 11:19", "clocks": ["11:19"], "dates": []}
        result = validator.liveness(
            "凤凰香港台", ocr, "2026-12-15T03:19:00+00:00",
            manifest_pdt="2026-12-15T03:18:30+00:00",
        )
        self.assertEqual(result["verdict"], "live_likely")

    def test_single_failures_never_eliminate(self):
        for classification in ("http_403", "http_404", "connect_error:TimeoutError"):
            status, _confidence, _reason = validator.verdict({
                "L1_preflight": {"ok": False, "class": classification}
            })
            self.assertNotEqual(status, "confirmed_dead")

    def test_verdicts_are_from_declared_set(self):
        cases = [
            {"L1_preflight": {"class": "http_403"}},
            {"L1_preflight": {"class": "http_404"}},
            {"L1_preflight": {"class": "port_not_allowed"}},
            {"L1_preflight": {"class": "x"}, "L2_probe": {"ok": True},
             "L3_decode": {"ok": False, "timed_out": True, "frames": 0}},
            {"L1_preflight": {"class": "x"}, "L2_probe": {"ok": True},
             "L3_decode": {"ok": True, "black_events": 1, "frame_luma": [0, 0]}},
        ]
        for record in cases:
            status, _confidence, _reason = validator.verdict(record)
            self.assertIn(status, validator.VERDICT_STATUSES)


class TestDesensitization(unittest.TestCase):
    def test_sanitizer_removes_raw_fields_recursively(self):
        record = {
            "url": "https://example.test/live.m3u8?token=secret",
            "L5_ocr": {"text": "raw OCR", "clocks": ["12:30"]},
            "L2_probe": {"error_tail": "https://example.test/secret"},
            "metadata": {"Cookie": "secret-cookie"},
            "why_sampled": "token=sample-secret",
        }
        cleaned = validator.sanitize_record(record)
        serialized = json.dumps(cleaned)
        for forbidden in ("https://", "raw OCR", "secret-cookie", "sample-secret", "error_tail", '"text"'):
            self.assertNotIn(forbidden, serialized)
        self.assertIn("url_sha256", cleaned)
        self.assertEqual(cleaned["L5_ocr"]["clocks"], ["12:30"])

    def test_samples_fixed_11(self):
        samples_path = pathlib.Path(__file__).parent.parent / "samples.json"
        if not samples_path.exists():
            if os.environ.get("IPTV_REQUIRE_REPO_SAMPLES") == "1":
                self.fail("samples.json is required in the repository CI workspace")
            self.skipTest("samples.json intentionally excluded from audit package")
        with samples_path.open(encoding="utf-8") as file:
            samples = json.load(file)["samples"]
        self.assertEqual(len(samples), 11)

    def test_samples_reference_existing_registry_lines(self):
        root = pathlib.Path(__file__).parent.parent
        samples_path = root / "samples.json"
        registry_path = root / "channel_registry.json"
        if not samples_path.exists() or not registry_path.exists():
            if os.environ.get("IPTV_REQUIRE_REPO_SAMPLES") == "1":
                self.fail("samples.json and channel_registry.json are required in repository CI")
            self.skipTest("registry/sample files intentionally excluded from audit package")
        with samples_path.open(encoding="utf-8") as file:
            samples = json.load(file)["samples"]
        with registry_path.open(encoding="utf-8") as file:
            registry = json.load(file)
        channels = {item["channel"]: item for item in registry}
        pairs = [(item["channel"], item["rank"]) for item in samples]
        self.assertEqual(len(pairs), len(set(pairs)), "duplicate sample channel/rank pair")
        for channel, rank in pairs:
            self.assertIn(channel, channels)
            self.assertIn(rank, [line["rank"] for line in channels[channel]["lines"]])

    def test_five_controlled_samples(self):
        with tempfile.TemporaryDirectory() as directory:
            results = validator.selftest(directory)
        old = results["old_loop"]
        self.assertTrue(old["ocr_available"])
        self.assertEqual(old["ocr_years"], ["2025"])
        self.assertIn("on_screen_year_is_old", old["liveness_reasons"])
        self.assertIn("repeated_visual_cycle_3s", old["liveness_reasons"])
        self.assertEqual(old["final_verdict"], "loop_or_old_suspect")
        self.assertTrue(results["_all_pass"], results["_checks"])
        for name in ("normal", "black", "freeze", "wrong_channel", "old_loop"):
            self.assertIn(name, results)
        self.assertEqual(results["wrong_channel"]["identity"], "mismatch")
        self.assertEqual(results["old_loop"]["liveness"], "loop_or_old_suspect")
        self.assertEqual(results["old_loop"]["loop_period_seconds"], 3)


if __name__ == "__main__":
    unittest.main()
