"""Only controlled local origins. The Linux job must run the real netns launcher."""
import contextlib
import hashlib
import http.server
import json
import os
import pathlib
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.request
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import egress_proxy as proxy
import isolated_runner


def media():
    plain = subprocess.run([
        "ffmpeg", "-v", "error", "-f", "lavfi", "-i", "testsrc2=s=320x180:r=25:d=3",
        "-c:v", "libx264", "-f", "mpegts", "pipe:1",
    ], check=True, capture_output=True).stdout
    # A throwaway synthetic HLS key. Only binary pipes and RAM carry key material.
    seed = os.urandom(24).hex().encode()
    derived = hashlib.pbkdf2_hmac("sha256", seed, b"", 10000, 32)
    r, w = os.pipe()
    with os.fdopen(w, "wb") as writer:
        writer.write(seed + b"\n")
    with os.fdopen(r, "rb") as reader:
        cipher = subprocess.run([
            "openssl", "enc", "-aes-128-cbc", "-pbkdf2", "-nosalt", "-pass",
            f"fd:{reader.fileno()}",
        ], pass_fds=(r,), input=plain, capture_output=True, check=True).stdout
    return plain, cipher, derived[:16], derived[16:].hex()


def tls_context(cert):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    r, w = os.pipe()
    with os.fdopen(r, "rb"), os.fdopen(w, "wb") as writer:
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=origin.test", "-addext", "subjectAltName=DNS:origin.test",
            "-keyout", f"/dev/fd/{w}", "-out", str(cert),
        ], pass_fds=(w,), check=True, capture_output=True)
        writer.close()
        ctx.load_cert_chain(str(cert), f"/dev/fd/{r}")
    return ctx


class Origin(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.hits.append(self.path)
        if self.headers.get("Host", "").split(":")[0] == "wrong.test":
            self.server.hits.append("wrong_host_request")
        port = self.server.trap_port
        bad = f"http://127.0.0.1:{port}/forbidden"
        if self.path in ("/start", "/redirect"):
            self.send_response(302)
            self.send_header("Location", "/master.m3u8" if self.path == "/start" else bad)
            self.end_headers()
            return
        plain, cipher, key, iv = self.server.media
        if self.path in ("/truncated.ts", "/live.flv"):
            # Source closes while advertising more bytes. The FLV signature
            # alone is sufficient for preflight, never a playback confirmation.
            part = plain[:len(plain) // 2] if self.path.endswith(".ts") else b"FLV" + bytes(4093)
            self.send_response(200)
            self.send_header("Content-Length", str(8 * 1024 * 1024))
            self.end_headers()
            self.wfile.write(part)
            return
        media_header = "#EXTM3U\n#EXT-X-TARGETDURATION:3\n"
        key_tag = f'#EXT-X-KEY:METHOD=AES-128,URI="key.bin",IV=0x{iv}\n'
        segment = "#EXTINF:3,\npart.ts\n#EXT-X-ENDLIST\n"
        routes = {
            "/master.m3u8": "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=800000\nlevel.m3u8\n",
            "/level.m3u8": media_header + key_tag + segment,
            "/bad-key.m3u8": media_header + key_tag.replace("key.bin", bad) + segment,
            "/bad-seg.m3u8": media_header + segment.replace("part.ts", bad + ".ts"),
            "/part.ts": cipher, "/key.bin": key, "/plain.ts": plain,
        }
        for label, endpoint in getattr(self.server, "targets", {}).items():
            routes[f"/{label}-variant.m3u8"] = routes["/master.m3u8"].replace(
                "level.m3u8", endpoint + "/level.m3u8")
            for name, part in (("key", "key.bin"), ("segment", "part.ts")):
                routes[f"/{label}-{name}.m3u8"] = routes["/level.m3u8"].replace(
                    part, endpoint + "/" + part)
        data = routes.get(self.path)
        if data is None:
            self.send_error(404)
            return
        self.send_response(200)
        if isinstance(data, str):
            self.send_header("Content-Type", "application/vnd.apple.mpegurl")
            data = data.encode()
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@contextlib.contextmanager
def serve(payload, tls=None):
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin) as server:
        server.media, server.hits = payload, []
        if tls:
            server.socket = tls.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


class TestNetns(unittest.TestCase):
    def test_egress(self):
        with tempfile.TemporaryDirectory() as folder:
            cert = pathlib.Path(folder) / "ca.pem"
            payload = media()
            other = pathlib.Path(folder) / "untrusted.pem"
            with (serve(payload) as http, serve(payload, tls_context(cert)) as https,
                  serve(payload, tls_context(other)) as untrusted):
                https.targets = http.targets = {
                    "wrong": f"https://wrong.test:{https.server_port}",
                    "untrusted": f"https://origin.test:{untrusted.server_port}",
                    "valid": f"https://origin.test:{https.server_port}",
                }
                self.exercise(http, https, untrusted, cert)

    def exercise(self, http, https, untrusted, cert):
        http.trap_port = https.trap_port = untrusted.trap_port = http.server_port
        # Positive control for the exact direct URL used inside the namespace.
        direct = f"http://127.0.0.1:{http.server_port}/plain.ts"
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(direct, timeout=5) as r:
            self.assertEqual(r.status, 200)
            r.read()
        for cmd in (["ffprobe", "-v", "error", direct],
                    ["ffmpeg", "-v", "error", "-i", direct, "-f", "null", "-"]):
            subprocess.run(cmd, env={"PATH": os.environ["PATH"]}, check=True,
                           capture_output=True, timeout=10)
        self.assertGreaterEqual(http.hits.count("/plain.ts"), 3)
        http.hits.clear()
        original = proxy.resolve_public
        rebind = []

        def controlled(host):
            if host in ("origin.test", "wrong.test"):
                return socket.AF_INET, "127.0.0.1"
            if host == "rebind.test":
                rebind.append(1)
                if len(rebind) == 1:
                    original("8.8.8.8")  # Classification only, never a dial target.
                    return socket.AF_INET, "127.0.0.1"
            # Literal non-public addresses only. Never use external DNS.
            return original("127.0.0.1")

        client = str(pathlib.Path(__file__).with_name("network_client.py").resolve())
        args = [str(http.server_port), str(https.server_port), str(cert), str(untrusted.server_port)]
        ports = {s.server_port: "loopback fixture" for s in (http, https, untrusted)}
        proxy.AUDIT.clear()
        with mock.patch.object(proxy, "resolve_public", controlled), \
                mock.patch.dict(proxy.EXTRA_PORT_REASONS, ports):
            if sys.platform == "linux":
                result = isolated_runner.run_isolated(args, test_client=client, timeout=120)
            else:
                self.assertNotIn("GITHUB_ACTIONS", os.environ)
                with self.assertRaisesRegex(RuntimeError, "unprivileged_linux"):
                    isolated_runner.run_isolated([])
                with proxy.EgressProxy() as local:
                    result = subprocess.run([sys.executable, "-I", client, local.url, *args],
                                            capture_output=True, check=True, timeout=120).stdout
        checks = json.loads(result)
        print("ISOLATION", json.dumps(checks, sort_keys=True), flush=True)
        required = {"network_cutoff", "partial_decode", "flv_header", "rebind_denied", "missing_policy_decode", "missing_policy_probe"}
        if sys.platform == "linux":
            required.update({"lo_only", "unix_denied", "AF_INET", "AF_INET6",
                             "ffmpeg_direct_denied", "ffprobe_direct_denied", "urllib_direct_denied"})
        for scheme in ("http", "https"):
            required.update(scheme + suffix for suffix in
                            ("_probe_hls", "_decode_hls", "_redirect_preflight", "_media_preflight"))
        tls_keys = {f"tls_{label}_preflight" for label in ("valid", "wrong", "untrusted")}
        parts = ["root"] + [f"{s}_{p}" for s in ("http", "https")
                            for p in ("variant", "segment", "key")]
        tls_keys.update(f"tls_{label}_{part}_{client}"
                        for label in ("valid", "wrong", "untrusted") for part in parts
                        for client in ("probe", "decode"))
        self.assertTrue((required | tls_keys).issubset(checks))
        print("TLS checks", sum(checks[k] for k in tls_keys), "/", len(tls_keys))
        for name, success in checks.items():
            self.assertTrue(success, name)
        self.assertEqual(untrusted.hits, [])
        self.assertIn("/truncated.ts", http.hits)
        self.assertIn("/live.flv", http.hits)
        self.assertEqual(len(rebind), 2)
        for origin in (http, https):
            for path in ("/start", "/master.m3u8", "/level.m3u8", "/key.bin", "/part.ts"):
                self.assertIn(path, origin.hits)
            for path in ("/redirect", "/bad-key.m3u8", "/bad-seg.m3u8"):
                self.assertGreaterEqual(origin.hits.count(path), 3)
            self.assertNotIn("/policy-missing.ts", origin.hits)
            self.assertNotIn("wrong_host_request", origin.hits)
            self.assertNotIn("/plain.ts", origin.hits)
            self.assertFalse(any(p.startswith("/forbidden") for p in origin.hits))
        self.assertGreaterEqual(proxy.AUDIT["reject:non_public_ip"], 14)
        print("NETWORK", json.dumps(dict(proxy.AUDIT), sort_keys=True))
