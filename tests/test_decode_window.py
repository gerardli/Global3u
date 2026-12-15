"""Regression coverage for 1 fps sampling of continuously paced inputs."""
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import validate_lines as v


class TestWindow(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = pathlib.Path(tmp.name) / "fixture.ts"

    def sample(self, video, audio=0, *, paced=True, timeout=None, full=True):
        command = ["ffmpeg", "-v", "error", "-f", "lavfi", "-i",
                   f"testsrc2=size=320x180:rate=10:duration={video}"]
        if audio:
            command += ["-f", "lavfi", "-i", f"sine=frequency=440:duration={audio}", "-c:a", "aac"]
        subprocess.run(command + ["-c:v", "libx264", "-preset", "ultrafast",
                                   "-f", "mpegts", "-y", str(self.path)],
                       capture_output=True, timeout=30, check=True)
        original = v.run

        def run(cmd, deadline):
            self.assertEqual(deadline, 45)
            i = cmd.index("-i")
            self.assertEqual(cmd[i-2:i], ["-t", "12"])
            if paced:
                cmd.insert(i, "-re")
            return original(cmd, timeout or deadline)

        with mock.patch.object(v, "run", run):
            rec = v.decode(str(self.path), self.path.parent, "test", require_full=full)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])
        print("WINDOW", video, audio, rec["seconds"], rec["decoded_seconds"],
              rec["frames"], rec["error_class"])
        return rec

    def assert_window(self, r):
        self.assertTrue(r["ok"], r)
        self.assertTrue(r["target_met"])
        self.assertEqual(r["frames"], 12)
        self.assertFalse(r["timed_out"])
        self.assertAlmostEqual(r["decoded_seconds"], 12, delta=0.25)
        self.assertLess(r["seconds"], 30)

    def test_live_audio_video(self):
        self.assert_window(self.sample(55, 55))

    def test_live_silent(self):
        self.assert_window(self.sample(55))

    def test_audio_outlasts_video(self):
        self.assert_window(self.sample(12, 55))

    def test_finite_short_file(self):
        r = self.sample(3, 3, paced=False, full=False)
        self.assertTrue(r["ok"])
        self.assertEqual(r["frames"], 3)
        self.assertFalse(r["target_met"])

    def test_short_video_not_hidden_by_audio(self):
        r = self.sample(3, 55, paced=False)
        self.assertFalse(r["ok"])
        self.assertFalse(r["timed_out"])
        self.assertEqual(r["frames"], 3)
        self.assertEqual(r["error_class"], "insufficient_frames")

    def test_missing_seconds_cannot_be_filled_with_duplicate_frames(self):
        subprocess.run([
            "ffmpeg", "-v", "error", "-f", "lavfi", "-i",
            "testsrc2=size=320x180:rate=10:duration=15",
            "-vf", "select='not(between(t,4,5.99))'", "-fps_mode", "passthrough",
            "-c:v", "libx264", "-preset", "ultrafast", "-f", "mpegts", "-y", str(self.path)
        ], capture_output=True, timeout=30, check=True)
        r = v.decode(str(self.path), require_full=True)
        self.assertAlmostEqual(r["decoded_seconds"], 12, delta=0.25)
        self.assertEqual(r["frames"], 10)
        self.assertFalse(r["ok"])
        self.assertFalse(r["target_met"])
        self.assertEqual(r["error_class"], "insufficient_frames")

    def test_process_deadline_keeps_partial_evidence(self):
        r = self.sample(55, 55, timeout=5)
        self.assertTrue(r["timed_out"])
        self.assertFalse(r["ok"])
        self.assertEqual(r["error_class"], "timeout")
        self.assertLess(r["frames"], 12)
        self.assertEqual(v.verdict({"L2_probe": {"ok": True}, "L3_decode": r})[0],
                         "decode_incomplete")
