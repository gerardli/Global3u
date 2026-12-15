"""Offline contract tests. No registry URL is opened by these tests."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import quality_records as q
import validate_lines as v


def offline_row(sample, line):
    # Simulate only the boundary returning a response; no resolver, socket or media call.
    error = "http_404" if q.port_allowed(sample["port"], sample["scheme"]) else "port_not_allowed"
    response = {"ok": False, "class": error}
    if error == "http_404":
        response["status"] = 404
    with mock.patch.object(v, "preflight", return_value=response):
        return q.make_record(sample, line, v.validate_one(sample, line))


class TestQuality(unittest.TestCase):
    def test_fixed_and_remaining_form_exact_partition(self):
        groups = [q.load_inputs(i) for i in range(7)]
        samples = [s for group in groups for s, _ in group]
        self.assertEqual([len(g) for g in groups], [11, 14, 14, 14, 14, 14, 12])
        self.assertEqual({s["sample_id"] for s in samples}, set(range(1, 94)))
        self.assertEqual(len({s["url_sha256"] for s in samples}), 93)
        self.assertEqual(len({s["channel"] for s in samples}), 37)
        self.assertEqual([s["fixed11_index"] for s in samples[:11]], list(range(1, 12)))
        self.assertTrue(all(s["fixed11_index"] is None for s in samples[11:]))
        self.assertEqual(sum(not q.port_allowed(s["port"], s["scheme"]) for s in samples), 22)
        self.assertTrue(all(s["channel"] in v.LOGO_TOKENS for s in samples))
        with self.assertRaises(ValueError):
            q.load_inputs(7)

    def test_policy_before_any_dns_or_http(self):
        sample, line = q.load_inputs(0)[3]
        self.assertEqual(sample["port"], 8800)
        with mock.patch.object(v, "require_proxy"), mock.patch.object(
                v, "host_is_public", side_effect=AssertionError("unexpected_resolution")), \
                mock.patch.object(v, "probe", side_effect=AssertionError("unexpected_probe")):
            row = q.make_record(sample, line, v.validate_one(sample, line))
        q.check_record(row, sample)
        self.assertFalse(row["counts_as_line_failure"])
        self.assertEqual(row["disposition"], "security_policy_rejected")
        self.assertFalse(row["L2_probe"] or row["L3_decode"])

    def test_artifact_round_trip_and_corruption(self):
        for i in range(7):
            rows = [offline_row(*pair) for pair in q.load_inputs(i)]
            with tempfile.TemporaryDirectory() as tmp:
                q.publish(tmp, i, rows)
                self.assertTrue(q.check_folder(tmp, i) == rows)
                path = Path(tmp) / "records.json"
                original = path.read_bytes()
                self.assertNotIn(b"://", original)
                path.write_bytes(original + b" ")
                with self.assertRaises(ValueError):
                    q.check_folder(tmp, i)
                path.write_bytes(original)
                (Path(tmp) / "unexpected").touch()
                with self.assertRaises(ValueError):
                    q.check_folder(tmp, i)
        with self.assertRaises(ValueError):
            q.verify(rows[::-1], 6)

    def test_untrusted_fields_blocked_before_publication(self):
        rows = [offline_row(*pair) for pair in q.load_inputs(0)]
        for fields, value in [
            (("L1_preflight", "content_type"), "untrusted"),
            (("L1_preflight", "class"), "https://example.invalid"),
            (("L1_preflight", "status"), "untrusted"),
            (("L5_liveness", "reasons"), ["free-text"]),
            (("L3_decode", "stderr"), "untrusted"),
            (("identity_evidence", "text"), "untrusted"),
            (("tested_at",), "untrusted"),
            (("verdict_reason",), "untrusted"),
            (("url_sha256",), "untrusted"),
            (("elimination_grounds",), True),
        ]:
            attack = copy.deepcopy(rows)
            obj = attack[0]
            for field in fields[:-1]:
                obj = obj[field]
            obj[fields[-1]] = value
            with tempfile.TemporaryDirectory() as tmp:
                with self.assertRaises(ValueError):
                    q.publish(tmp, 0, attack)
                self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_successful_decode_retains_diagnostics_only(self):
        sample, line = q.load_inputs(0)[0]
        video = {"codec": "h264", "width": 1280, "height": 720, "fps": "25/1"}
        probe = {"ok": True, "seconds": 2, "timed_out": False, "error_class": None, "video": video}
        decode = {"ok": True, "seconds": 12.8, "decoded_seconds": 12.0, "error_class": None,
                  "frames": 12, "target_met": True, "timed_out": False, "black_events": 0,
                  "freeze_events": 0, "frame_luma": [120]*12, "frame_diff_mean": [10]*11,
                  "loop_period_seconds": None, "mean_volume_db": -40, "frame_stats_available": True}
        def capture(*args, images, require_full):
            self.assertTrue(require_full)
            images.extend(range(12))
            return decode
        with mock.patch.object(v, "preflight", return_value={"ok": True, "status": 200}), \
                mock.patch.object(v, "probe", return_value=probe), \
                mock.patch.object(v, "decode", side_effect=capture), \
                mock.patch.object(v, "ocr_frame", return_value={"available": True,
                                                               "text": "凤凰香港 mock-only"}):
            row = q.make_record(sample, line, v.validate_one(sample, line))
        q.check_record(row, sample)
        self.assertEqual(row["verdict"], "ok")
        self.assertNotIn("mock-only", json.dumps(row))
        self.assertEqual(row["identity_evidence"]["matches"], 3)
        partial = copy.deepcopy(row)
        partial["identity_evidence"].update(matches=2, available=False)
        event = partial["identity_evidence"]["ocr_observations"][2]
        event["status"] = "timeout"
        partial["verdict"], partial["confidence"], partial["verdict_reason"] = v.verdict(partial)
        self.assertEqual(partial["verdict"], "unknown")
        q.check_record(partial, sample)
        self.assertIn("ocr_unavailable", q.detector_issues([partial]))
        event["status"] = "untrusted"
        with self.assertRaises(ValueError):
            q.check_record(partial, sample)
        row["L2_probe"]["video"]["codec"] = "unexpected"
        with self.assertRaises(ValueError):
            q.check_record(row, sample)

    def test_all_classification_paths(self):
        probe = {"ok": True}
        complete = {"ok": True, "target_met": True}
        good = {"L2_probe": probe, "L3_decode": complete, "L5_channel_identity": "match"}
        cases = [
            (good, "ok"),
            (dict(good, L3_decode={"ok": True, "timed_out": True}), "decode_incomplete"),
            (dict(good, L3_decode={"error_class": "unsupported_codec"}), "compat"),
            ({"L1_preflight": {"class": "http_403"}}, "geo_or_egress"),
            (dict(good, L5_channel_identity="mismatch"), "content_mismatch"),
            (dict(good, L5_liveness={"verdict": "loop_or_old_suspect"}), "loop_or_old_suspect"),
            ({"L1_preflight": {"class": "http_403", "proxy_error": "connection_failed"}}, "unknown"),
        ]
        for rec, expected in cases:
            self.assertEqual(v.verdict(rec)[0], expected)
        self.assertEqual({expected for _, expected in cases}, v.VERDICT_STATUSES)

    def test_shared_channel_brands_and_conflicts(self):
        def check(channel, text):
            return v.check_identity(channel, {"available": True, "text": text})
        self.assertEqual(check("CCTV-1", "CCTV-11"), "mismatch")
        self.assertEqual(check("CCTV-1", "CCTV"), "unknown")
        self.assertEqual(check("CCTV-5", "CCTV5+"), "unknown")
        self.assertEqual(check("CCTV-13", "CCTV 13"), "match")
        self.assertEqual(check("CNBC 印尼版", "CNBC"), "unknown")
        self.assertEqual(check("CNBC 印尼版", "CNBC Indonesia"), "match")
        with mock.patch.object(v, "ocr_frame", side_effect=[
            {"available": True, "text": s} for s in ("CCTV 13", "CCTV 13", "CCTV 11")
        ]):
            result = v.inspect_frames("CCTV-13", range(12), "2026-12-15T00:00:00+00:00", None, None)
        self.assertEqual(result[0], "unknown")

    def test_fixed_gate_detects_anomalies_independent_of_verdict(self):
        clean = {"L2_probe": {"ok": True}, "L3_decode": {"frames": 12, "target_met": True,
                 "timed_out": False, "ok": True, "decoded_seconds": 12.0, "error_class": None,
                 "frame_stats_available": True}, "identity_evidence": {"available": True},
                 "verdict": "unknown"}
        self.assertEqual(q.detector_issues([clean]), [])
        expired = copy.deepcopy(clean)
        expired["L3_decode"].update(timed_out=True, ok=False, error_class="timeout")
        self.assertIn("timeout_after_target", q.detector_issues([expired]))
        expired["L3_decode"].update(frames=4, target_met=False)
        self.assertIn("repeated_wall_timeout", q.detector_issues([expired, expired]))
        expired["L3_decode"]["frame_stats_available"] = False
        self.assertIn("frame_stats_unavailable", q.detector_issues([expired]))

    def test_timeout_cannot_mask_missing_tls(self):
        import subprocess
        with mock.patch.object(v, "PROXY_URL", "http://127.0.0.1:1"), \
                mock.patch.object(v, "_tls_policy", return_value=("MOCK_ONLY", __file__)), \
                mock.patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired("ffmpeg", 1)):
            with self.assertRaisesRegex(RuntimeError, "gnutls_policy_not_loaded"):
                v.run(["ffmpeg", "-version"], 1)

    def test_nonstandard_response_is_bounded(self):
        self.assertEqual(v.http_error(699), "http_nonstandard")
        self.assertTrue(q.check_error(v.http_error(699)))
        response = mock.MagicMock()
        response.__enter__.return_value = response
        response.status = 200
        response.geturl.return_value = "https://fixture.test/index.m3u8"
        response.read.side_effect = [b"#EXTM3U\n#EXT-X-MEDIA-SEQUENCE:" + b"9"*400, b""]
        with mock.patch.object(v, "require_proxy"), mock.patch.object(v, "host_is_public", return_value=(True, "ok")), \
                mock.patch.object(v, "PROXY_URL", "http://127.0.0.1:1"), \
                mock.patch.object(v.urllib.request, "build_opener") as handler:
            handler.return_value.open.return_value = response
            self.assertIsNone(v.preflight(response.geturl())["media_sequence"])
