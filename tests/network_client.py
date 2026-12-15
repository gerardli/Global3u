"""Child of the same isolation launcher used by the validator."""
import json
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import urllib.request
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import egress_proxy
import validate_lines as v

proxy, http, https, cert, untrusted = sys.argv[1:]
v.PROXY_URL = proxy
os.environ["SSL_CERT_FILE"] = cert
egress_proxy.EXTRA_PORT_REASONS.update({int(p): "fixture" for p in (http, https, untrusted)})
checks = {}
direct = f"http://127.0.0.1:{http}/plain.ts"
if sys.platform == "linux":
    checks["lo_only"] = [n for _, n in socket.if_nameindex()] == ["lo"]
    try:
        with socket.socket(socket.AF_UNIX):
            checks["unix_denied"] = False
    except PermissionError:
        checks["unix_denied"] = True
    for family, address in [(socket.AF_INET, "192.0.2.1"), (socket.AF_INET6, "2001:db8::1")]:
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as sock:
                sock.connect((address, 53))  # Route lookup only, no packet sent.
            checks[family.name] = False
        except OSError:
            checks[family.name] = True
    for program in ("ffmpeg", "ffprobe"):
        cmd = [program, "-v", "error"]
        if program == "ffmpeg":
            cmd += ["-i", direct, "-f", "null", "-"]
        else:
            cmd += [direct]
        proc = subprocess.run(cmd, capture_output=True, timeout=10,
                              env={"PATH": "/usr/bin:/bin", "NO_PROXY": "*"})
        checks[program + "_direct_denied"] = (proc.returncode != 0 and
                                             b"Connection refused" in proc.stderr)
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(direct, timeout=3):
            checks["urllib_direct_denied"] = False
    except urllib.error.URLError as exc:
        checks["urllib_direct_denied"] = isinstance(exc.reason, ConnectionRefusedError)

with tempfile.TemporaryDirectory() as folder:
    for scheme, port in (("http", http), ("https", https)):
        base = f"{scheme}://origin.test:{port}"
        os.environ["NO_PROXY"] = os.environ["no_proxy"] = "*"
        record = v.preflight(base + "/start")
        checks[scheme + "_redirect_preflight"] = record.get("variants") == 1 and record["ok"]
        url = base + "/master.m3u8"
        checks[scheme + "_media_preflight"] = v.preflight(base + "/level.m3u8").get("segments") == 1
        probe = v.probe(url)
        checks[scheme + "_probe_hls"] = probe["ok"] and "video" in probe
        decode = v.decode(url, folder, scheme)
        checks[scheme + "_decode_hls"] = decode["ok"] and decode["frames"] >= 2
        for path in ("/redirect", "/bad-key.m3u8", "/bad-seg.m3u8"):
            checks[scheme + path + "_preflight_denied"] = not v.preflight(base + path)["ok"]
            checks[scheme + path + "_probe_denied"] = not v.probe(base + path)["ok"]
            checks[scheme + path + "_decode_denied"] = not v.decode(base + path, folder, "bad")["ok"]
    interrupted = v.decode(f"http://origin.test:{http}/truncated.ts", require_full=True)
    checks["network_cutoff"] = not interrupted["ok"] and interrupted["error_class"] in (
        "network_interrupted", "insufficient_frames", "decode_failed", "invalid_media")
    checks["flv_header"] = v.preflight(f"http://origin.test:{http}/live.flv").get("kind") == "flv_stream"
    partial = v.validate_one({"channel": "CCTV-1"}, {"url": f"https://origin.test:{https}/master.m3u8"})
    checks["partial_decode"] = (
        partial["L3_decode"]["error_class"] == "insufficient_frames"
        and partial["verdict"] == "decode_incomplete" and partial["identity_evidence"]["checked"] > 0)
    # Simulate a loader ignoring the policy, without editing a real library.
    guarded = f"http://origin.test:{http}/policy-missing.ts"
    with mock.patch.object(v, "_tls_policy", return_value=("UNUSED_TEST_VARIABLE", cert)):
        for name, client in (("probe", v.probe), ("decode", lambda u: v.decode(u, folder, "absent"))):
            try:
                client(guarded)
                checks["missing_policy_" + name] = False
            except RuntimeError as exc:
                checks["missing_policy_" + name] = str(exc) == "gnutls_policy_not_loaded"
    for label, target in (("wrong", f"wrong.test:{https}"), ("untrusted", f"origin.test:{untrusted}"),
                          ("valid", f"origin.test:{https}")):
        allowed = label == "valid"
        top = f"https://{target}/master.m3u8"
        checks[f"tls_{label}_preflight"] = v.preflight(top)["ok"] == allowed
        urls = {"root": top}
        for scheme, port in (("http", http), ("https", https)):
            for part in ("variant", "key", "segment"):
                urls[f"{scheme}_{part}"] = f"{scheme}://origin.test:{port}/{label}-{part}.m3u8"
        for part, url in urls.items():
            checks[f"tls_{label}_{part}_probe"] = v.probe(url)["ok"] == allowed
            checks[f"tls_{label}_{part}_decode"] = v.decode(url, folder, "tls")["ok"] == allowed
checks["rebind_denied"] = v.preflight(f"http://rebind.test:{http}/forbidden").get("class") == "http_403"
print(json.dumps(checks))
