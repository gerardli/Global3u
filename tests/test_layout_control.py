"""One-run comparison for the original single-line layout on ubuntu-24.04."""
import json
import pathlib
import subprocess
import tempfile
import unittest

import validate_lines as validator


def legacy_label(phase):
    return (f"drawtext=text='TVBS NEWS 2025 {phase}':fontsize=76:fontcolor=white:"
            "box=1:boxcolor=black@1.0:x=18:y=h/2")


class LayoutControl(unittest.TestCase):
    def test_original_layout(self):
        with tempfile.TemporaryDirectory() as folder:
            self.compare(pathlib.Path(folder))

    def compare(self, root):
        output = root / "control.mp4"
        command = ["ffmpeg", "-v", "error", "-y"]
        colors = ("red", "green", "blue", "red", "green", "blue")
        for color in colors:
            command += ["-f", "lavfi", "-i",
                        f"color=c={color}:s=640x360:r=25:d=1"]
        filters = []
        for index, phase in enumerate(("A", "B", "C", "A", "B", "C")):
            filters.append(
                f"[{index}:v]{legacy_label(phase)}[v{index}]"
            )
        labels = "".join(f"[v{i}]" for i in range(6))
        filters.append(f"{labels}concat=n=6:v=1:a=0,format=yuv420p[v]")
        command += [
            "-filter_complex", ";".join(filters), "-map", "[v]",
            "-t", "6", "-c:v", "libx264", "-pix_fmt", "yuv420p", str(output),
        ]
        subprocess.run(command, check=True, timeout=60, capture_output=True)
        decoded = validator.decode(str(output), root, "control")
        self.assertTrue(decoded["ok"])
        frame = root / "control_4.jpg"
        ocr = validator.ocr_frame(frame)
        live = validator.liveness("TVBS新闻台", ocr, "2026-12-15T03:19:00+00:00",
                                  loop_period_seconds=decoded.get("loop_period_seconds"))
        from PIL import Image
        with Image.open(frame) as image:
            edge = image.convert("L").crop((319, 91, 320, 115))
            clipped = edge.getextrema()[0] < 20
        print(json.dumps({"original_layout": {
            "ocr_available": ocr["available"], "years": ocr.get("dates", []),
            "box_reaches_right_edge": clipped,
            "loop": decoded.get("loop_period_seconds"), "liveness": live["verdict"],
        }}))
