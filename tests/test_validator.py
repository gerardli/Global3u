import json, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))
import validate_lines as v

class TestIdentityAndLiveness(unittest.TestCase):
    def test_wrong_channel_mismatch_reachable(self):
        ocr = {"available": True, "text": "OTHER CHANNEL NEWS", "clocks": [], "dates": []}
        self.assertEqual(v.check_identity("凤凰香港台", ocr), "mismatch")
        rec = {"L1_preflight": {"ok": True}, "L2_probe": {"ok": True},
               "L3_decode": {"ok": True, "frame_diff_mean": [5], "frame_luma": [60]},
               "L5_identity": "mismatch"}
        self.assertEqual(v.verdict(rec), ("content_mismatch", 0.8))
    def test_old_loop(self):
        ocr = {"available": True, "text": "TVBS NEWS 2025年 09:13",
               "clocks": ["09:13"], "dates": ["2025年"]}
        self.assertEqual(v.liveness("TVBS新闻台", ocr, "2026-12-15T03:19:00+00:00")["verdict"],
                         "loop_or_old_suspect")
    def test_clock_logo_alone_not_live(self):
        ocr = {"available": True, "text": "凤凰 11:19", "clocks": ["11:19"], "dates": []}
        self.assertEqual(v.liveness("凤凰香港台", ocr, "2026-12-15T03:19:00+00:00")["verdict"],
                         "inconclusive")
    def test_live_with_pdt_corroboration(self):
        ocr = {"available": True, "text": "凤凰 11:19", "clocks": ["11:19"], "dates": []}
        r = v.liveness("凤凰香港台", ocr, "2026-12-15T03:19:00+00:00",
                       manifest_pdt="2026-12-15T03:18:30+00:00")
        self.assertEqual(r["verdict"], "live_likely")
    def test_single_failures_never_eliminate(self):
        for cls in ("http_403", "http_404", "connect_error:TimeoutError"):
            verdict, _ = v.verdict({"L1_preflight": {"ok": False, "class": cls}})
            self.assertNotEqual(verdict, "confirmed_dead")

class TestDesensitization(unittest.TestCase):
    def test_no_sensitive_fields_in_source_output_paths(self):
        src = (pathlib.Path(__file__).parent.parent / "validate_lines.py").read_text()
        self.assertNotIn("error_tail", src)
        self.assertNotIn("ocr_text_head", src)
        self.assertIn('r.pop("url"', src)
    def test_samples_fixed_11(self):
        samples = json.load(open(pathlib.Path(__file__).parent.parent / "samples.json"))["samples"]
        self.assertEqual(len(samples), 11)

class TestSelftestSamples(unittest.TestCase):
    def test_five_controlled_samples(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            results = v.selftest(d)
        self.assertTrue(results["_all_pass"], results["_checks"])
        for name in ("normal", "black", "freeze", "wrong_channel", "old_loop"):
            self.assertIn(name, results)

if __name__ == "__main__":
    unittest.main()
