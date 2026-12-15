"""Exercise the two overlapping OCR workloads with local in-memory fixtures."""
import concurrent.futures
import io
import json
import pathlib
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from PIL import Image, ImageDraw, ImageFont

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import quality_records as q
import validate_lines as v
from test_quality_records import offline_row


def panel(channel):
    image = Image.new("RGB", (960, 540), "#293954")
    draw = ImageDraw.Draw(image)
    draw.rectangle((10, 10, 246, 58), fill="#004d95")
    draw.text((18, 12), channel, font=ImageFont.load_default(size=35), fill="white")
    font = ImageFont.load_default(size=16)
    for i in range(20):
        for j in range(7):
            x, y = 12 + j * 136, 76 + i * 22
            draw.rectangle((x-1, y-2, x+124, y+17), fill="#eef4f5" if (i+j) % 2 else "#becbdb")
            draw.text((x+1, y), f"Q{i*7+j:02}  {2056+i*13*j:04}.{22+j:02}", font=font, fill="#263d57")
    out = io.BytesIO()
    image.save(out, format="JPEG", quality=91)
    return out.getvalue()


class TestOcrBudget(unittest.TestCase):
    def test_concurrent_real_ocr(self):
        channels = [("Sky News", panel("SKY NEWS")), ("France 24 English", panel("FRANCE 24"))]
        run = subprocess.run
        sync = threading.Barrier(2)

        def controlled(cmd, **kw):
            self.assertEqual(cmd[0], "tesseract")
            self.assertEqual(kw["timeout"], 30)
            self.assertEqual(kw["env"]["OMP_THREAD_LIMIT"], "1")
            self.assertEqual(kw["env"]["OMP_NUM_THREADS"], "1")
            if baseline:
                kw["env"].pop("OMP_NUM_THREADS")
                kw["env"].pop("OMP_THREAD_LIMIT")
            return run(cmd, **kw)

        def read(pair):
            channel, data = pair
            sync.wait(timeout=10)
            start = time.monotonic()
            result = v.ocr_frame(io.BytesIO(data))
            return (round((time.monotonic() - start)*1000), result.get("error", "ok"),
                    v.check_identity(channel, result))

        with mock.patch.object(subprocess, "run", controlled), \
                concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            # A/B reference only. The original 30 s process deadline is unchanged.
            for baseline in (True, False):
                metrics = list(pool.map(read, channels))
                for index, (ms, status, identity) in enumerate(metrics):
                    print("OCR_BUDGET", "default" if baseline else "single", index, ms, status, identity)
                    if not baseline:
                        self.assertEqual(status, "ok")
                        self.assertEqual(identity, "match")
                        self.assertLess(ms, 30000)

    def test_failure_diagnostics_and_gate(self):
        image = panel("SKY NEWS")
        cases = [(subprocess.TimeoutExpired("tesseract", 30), "timeout"),
                 (OSError("fixture"), "ocr_io_error")]
        for exc, why in cases:
            with mock.patch.object(subprocess, "run", side_effect=exc):
                _, evidence, _ = v.inspect_frames("Sky News", [io.BytesIO(image) for _ in range(12)],
                                                  "2026-12-15T00:00:00+00:00", None, None)
            self.assertFalse(evidence["available"])
            self.assertEqual([e["status"] for e in evidence["ocr_observations"]], [why]*3)
            self.assertNotIn("fixture", json.dumps(evidence))
            row = {"L2_probe": {"ok": True}, "L3_decode": {
                "frames": 12, "target_met": True, "ok": True, "decoded_seconds": 12,
                "timed_out": False, "frame_stats_available": True, "error_class": None},
                "identity_evidence": evidence}
            self.assertIn("ocr_unavailable", q.detector_issues([row]))

    def test_only_unresolved_ocr_positions(self):
        selected = q.load_inputs(q.parse_batch("ocr"))
        all_fixed = [s for s, _ in q.load_inputs(0)]
        self.assertEqual([s["fixed11_index"] for s, _ in selected], [7, 9])
        for s, _ in selected:
            self.assertEqual(dict(s, batch=0), all_fixed[s["fixed11_index"] - 1])
        with self.assertRaises(ValueError):
            q.parse_batch("7,9")
        with tempfile.TemporaryDirectory() as directory:
            rows = [offline_row(*p) for p in selected]
            q.publish(directory, "ocr", rows)
            self.assertEqual(q.check_folder(directory, "ocr"), rows)
            with self.assertRaises(ValueError):
                q.check_folder(directory, 0)
            with self.assertRaises(ValueError):
                q.verify(rows[::-1], "ocr")
            rows[0]["identity_evidence"]["ocr_observations"] = [{"ms": 0, "status": "untrusted"}]
            with self.assertRaises(ValueError):
                q.verify(rows, "ocr")
