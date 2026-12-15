"""Controlled HLS egress tests. No public stream sources are contacted."""
import http.server
import pathlib
import socket
import subprocess
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))
import egress_proxy
import validate_lines as validator

HITS = []
SEGMENT_BYTES = b"\x47" + b"\x00" * 187


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        HITS.append(self.path)
        port = self.server.server_address[1]
        routes = {
            "/master.m3u8": (
                "#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-STREAM-INF:BANDWIDTH=800000\n"
                "variant.m3u8\n",
                "application/vnd.apple.mpegurl",
            ),
            "/variant.m3u8": (
                "#EXTM3U\n#EXT-X-TARGETDURATION:4\n#EXT-X-MEDIA-SEQUENCE:0\n"
                "#EXTINF:4,\nseg0.ts\n#EXTINF:4,\nseg1.ts\n#EXT-X-ENDLIST\n",
                "application/vnd.apple.mpegurl",
            ),
            "/evil-segment.m3u8": (
                "#EXTM3U\n#EXT-X-TARGETDURATION:4\n#EXTINF:4,\n"
                f"http://127.0.0.1:{port}/seg0.ts\n#EXT-X-ENDLIST\n",
                "application/vnd.apple.mpegurl",
            ),
            "/evil-metadata.m3u8": (
                "#EXTM3U\n#EXT-X-TARGETDURATION:4\n#EXTINF:4,\n"
                "http://169.254.169.254/latest/meta-data/segment.ts\n#EXT-X-ENDLIST\n",
                "application/vnd.apple.mpegurl",
            ),
            "/evil-key.m3u8": (
                "#EXTM3U\n#EXT-X-TARGETDURATION:4\n"
                '#EXT-X-KEY:METHOD=AES-128,URI="http://10.0.0.9/key.bin"\n'
                "#EXTINF:4,\nseg0.ts\n#EXT-X-ENDLIST\n",
                "application/vnd.apple.mpegurl",
            ),
        }

        if self.path == "/evil-redirect.m3u8":
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{port}/variant.m3u8")
            self.end_headers()
            return

        if self.path in ("/seg0.ts", "/seg1.ts"):
            data = SEGMENT_BYTES
            self.send_response(200)
            self.send_header("Content-Type", "video/mp2t")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return

        if self.path in routes:
            body, content_type = routes[self.path]
            data = body.encode()
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return

        self.send_response(404)
        self.end_headers()


class TestHlsE2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        global SEGMENT_BYTES
        with tempfile.TemporaryDirectory() as directory:
            segment = pathlib.Path(directory) / "segment.ts"
            subprocess.run(
                [
                    "ffmpeg", "-v", "error", "-f", "lavfi", "-i",
                    "testsrc2=size=320x180:rate=25:duration=2",
                    "-f", "lavfi", "-i", "sine=frequency=440:duration=2",
                    "-t", "2", "-c:v", "libx264", "-c:a", "aac",
                    "-f", "mpegts", "-y", str(segment),
                ],
                check=True,
                capture_output=True,
            )
            SEGMENT_BYTES = segment.read_bytes()

        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.original_resolve = egress_proxy.resolve_public

        def fake_resolve(host):
            if host == "public.test":
                # A controlled local test origin standing in for a public host.
                return socket.AF_INET, "127.0.0.1"
            return cls.original_resolve(host)

        egress_proxy.resolve_public = fake_resolve
        egress_proxy.EXTRA_PORT_REASONS[cls.port] = "controlled local HLS test server"

    @classmethod
    def tearDownClass(cls):
        egress_proxy.resolve_public = cls.original_resolve
        egress_proxy.EXTRA_PORT_REASONS.pop(cls.port, None)
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)

    def setUp(self):
        HITS.clear()
        egress_proxy.AUDIT.clear()
        validator.PROXY_URL = None

    def tearDown(self):
        validator.PROXY_URL = None

    def probe_via_proxy(self, path):
        with egress_proxy.EgressProxy() as proxy:
            validator.PROXY_URL = proxy.url
            try:
                return validator.probe(f"http://public.test:{self.port}{path}")
            finally:
                validator.PROXY_URL = None

    def test_normal_hls_works_through_proxy(self):
        record = self.probe_via_proxy("/master.m3u8")
        self.assertTrue(record["ok"], record)
        self.assertIn("/variant.m3u8", HITS)
        self.assertTrue(any(path.startswith("/seg") for path in HITS), HITS)

    def test_redirect_to_loopback_blocked(self):
        record = self.probe_via_proxy("/evil-redirect.m3u8")
        self.assertFalse(record["ok"])
        self.assertNotIn("/variant.m3u8", HITS)
        self.assertGreaterEqual(egress_proxy.AUDIT["reject:non_public_ip"], 2)

    def test_segment_private_ip_blocked(self):
        record = self.probe_via_proxy("/evil-segment.m3u8")
        self.assertFalse(record["ok"])
        self.assertNotIn("/seg0.ts", HITS)
        self.assertGreaterEqual(egress_proxy.AUDIT["reject:non_public_ip"], 2)

    def test_segment_metadata_blocked(self):
        with egress_proxy.EgressProxy() as proxy, tempfile.TemporaryDirectory() as directory:
            validator.PROXY_URL = proxy.url
            try:
                record = validator.decode(
                    f"http://public.test:{self.port}/evil-metadata.m3u8",
                    pathlib.Path(directory), "evil_metadata",
                )
            finally:
                validator.PROXY_URL = None
        self.assertFalse(record["ok"])
        self.assertGreaterEqual(egress_proxy.AUDIT["reject:non_public_ip"], 2)

    def test_key_private_ip_blocked(self):
        record = self.probe_via_proxy("/evil-key.m3u8")
        self.assertFalse(record["ok"])
        self.assertGreaterEqual(egress_proxy.AUDIT["reject:non_public_ip"], 2)

    def test_ffprobe_loopback_input_blocked(self):
        with egress_proxy.EgressProxy() as proxy:
            validator.PROXY_URL = proxy.url
            try:
                record = validator.probe(f"http://127.0.0.1:{self.port}/master.m3u8")
            finally:
                validator.PROXY_URL = None
        self.assertFalse(record["ok"])
        self.assertEqual(HITS, [])
        self.assertGreaterEqual(egress_proxy.AUDIT["reject:non_public_ip"], 2)

    def test_connect_non_allowed_port_blocked(self):
        with egress_proxy.EgressProxy() as proxy:
            with socket.create_connection(("127.0.0.1", proxy.port), timeout=5) as sock:
                sock.sendall(
                    b"CONNECT public.test:8443 HTTP/1.1\r\nHost: public.test:8443\r\n\r\n"
                )
                self.assertIn(b"403", sock.recv(256))
        self.assertEqual(egress_proxy.AUDIT["reject:port_not_allowed"], 1)

    def test_dns_result_is_pinned_once(self):
        calls = []
        original = egress_proxy.resolve_public
        previous_reason = egress_proxy.EXTRA_PORT_REASONS.get(self.port)
        egress_proxy.EXTRA_PORT_REASONS[self.port] = "controlled pinning test"

        def resolver(host):
            calls.append(host)
            return socket.AF_INET, "127.0.0.1"

        try:
            with egress_proxy.EgressProxy():
                handler = egress_proxy._Handler.__new__(egress_proxy._Handler)
                egress_proxy.resolve_public = resolver
                upstream = handler._connect_pinned("public.test", self.port)
                upstream.close()
            self.assertEqual(calls, ["public.test"])
        finally:
            egress_proxy.resolve_public = original
            if previous_reason is None:
                egress_proxy.EXTRA_PORT_REASONS.pop(self.port, None)
            else:
                egress_proxy.EXTRA_PORT_REASONS[self.port] = previous_reason


if __name__ == "__main__":
    unittest.main()
