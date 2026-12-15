"""Controlled network-layer tests. All destinations are localhost only."""
import http.server
import pathlib
import socket
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))
import validate_lines as validator
from egress_proxy import EgressProxy


class HitRecorder(http.server.BaseHTTPRequestHandler):
    hits = []

    def do_GET(self):
        type(self).hits.append(self.path)
        body = b"\x47" + b"\x00" * 187
        self.send_response(200)
        self.send_header("Content-Type", "video/mp2t")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


class TestFfmpegGoesThroughProxy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), HitRecorder)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)

    def setUp(self):
        HitRecorder.hits = []
        validator.PROXY_URL = None

    def tearDown(self):
        validator.PROXY_URL = None

    def test_remote_preflight_fails_closed_without_proxy(self):
        with self.assertRaisesRegex(RuntimeError, "egress_proxy_not_configured"):
            validator.preflight("http://127.0.0.1/stream.m3u8")
        self.assertEqual(HitRecorder.hits, [])

    def test_remote_ffprobe_fails_closed_without_proxy(self):
        with self.assertRaisesRegex(RuntimeError, "egress_proxy_not_configured"):
            validator.probe(f"http://127.0.0.1:{self.port}/stream.ts")
        self.assertEqual(HitRecorder.hits, [])

    def test_remote_ffmpeg_fails_closed_without_proxy(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(RuntimeError, "egress_proxy_not_configured"):
                validator.decode(
                    f"http://127.0.0.1:{self.port}/stream.ts",
                    pathlib.Path(directory), "no_proxy",
                )
        self.assertEqual(HitRecorder.hits, [])

    def test_ffprobe_loopback_blocked_at_proxy(self):
        with EgressProxy() as proxy:
            validator.PROXY_URL = proxy.url
            try:
                record = validator.probe(f"http://127.0.0.1:{self.port}/stream.ts")
            finally:
                validator.PROXY_URL = None
        self.assertFalse(record["ok"])
        self.assertEqual(HitRecorder.hits, [], "ffprobe reached loopback directly")
        import egress_proxy
        self.assertGreaterEqual(egress_proxy.AUDIT["reject:non_public_ip"], 2)

    def test_hls_child_loopback_blocked_at_proxy(self):
        playlist = (
            "#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:4\n"
            "#EXTINF:4.0,\n"
            f"http://127.0.0.1:{self.port}/segment.ts\n"
            "#EXT-X-ENDLIST\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            playlist_path = pathlib.Path(directory) / "evil.m3u8"
            playlist_path.write_text(playlist, encoding="utf-8")
            with EgressProxy() as proxy:
                validator.PROXY_URL = proxy.url
                try:
                    record = validator.decode(str(playlist_path), pathlib.Path(directory), "evil")
                finally:
                    validator.PROXY_URL = None
        self.assertFalse(record["ok"])
        self.assertEqual(HitRecorder.hits, [], "ffmpeg fetched HLS child directly")
        import egress_proxy
        self.assertGreaterEqual(egress_proxy.AUDIT["reject:non_public_ip"], 2)


if __name__ == "__main__":
    unittest.main()
