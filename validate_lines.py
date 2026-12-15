#!/usr/bin/env python3
"""Layered IPTV validator. Real network access is fail-closed behind EgressProxy.

The offline self-test creates synthetic media only. A successful decode is not
proof that a channel is live or that a particular television can play it.
"""
from __future__ import annotations

import argparse
import io
import ssl
import http.client
import concurrent.futures
import datetime
import hashlib
import json
import os
import pathlib
import re
import shutil
import socket
import subprocess
import time
import sys
import tempfile
import functools
import threading
import urllib.error
import urllib.request
from urllib.parse import urljoin, urlparse

UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120 Safari/537.36"
MAX_MANIFEST = 2 * 1024 * 1024
MAX_REDIRECTS = 3
PROXY_URL = None

VERDICT_STATUSES = {
    "ok", "decode_incomplete", "compat", "geo_or_egress",
    "content_mismatch", "loop_or_old_suspect", "unknown",
}
SENSITIVE_KEYS = {
    "url", "text", "error_tail", "stderr", "stdout", "cookie",
    "authorization", "proxy_authorization", "token", "password",
    "secret", "credential", "raw_ocr",
}


def require_proxy():
    """Fail closed and neutralize environment-based proxy bypass variables."""
    if not PROXY_URL:
        raise RuntimeError("egress_proxy_not_configured")
    parsed = urlparse(PROXY_URL)
    if parsed.scheme != "http" or parsed.hostname not in ("127.0.0.1", "::1") or not parsed.port:
        raise RuntimeError("egress_proxy_invalid_endpoint")
    os.environ.update({
        "http_proxy": PROXY_URL, "https_proxy": PROXY_URL,
        "HTTP_PROXY": PROXY_URL, "HTTPS_PROXY": PROXY_URL,
        "no_proxy": "", "NO_PROXY": "", "all_proxy": "", "ALL_PROXY": "",
    })
    return PROXY_URL


PROXY_ERRORS = {"non_public_ip", "invalid_host", "dns_empty", "dns_fail",
                "invalid_dns_answer", "port_not_allowed", "network_timeout",
                "connection_failed", "proxy_error"}
POLICY_ERRORS = {"non_public_ip", "invalid_host", "port_not_allowed", "invalid_port",
                 "userinfo_not_allowed", "bad_scheme", "child_target_rejected",
                 "too_many_redirects", "manifest_too_large", "protocol_rejected",
                 "invalid_dns_answer", "target_rejected"}


def host_is_public(host):
    """Check every target through the proxy; clients have no DNS route."""
    if not host or any(ord(c) <= 32 or ord(c) == 127 for c in host):
        return False, "invalid_host"
    proxy = urlparse(require_proxy())
    try:
        with socket.create_connection((proxy.hostname, proxy.port), timeout=15) as sock:
            sock.sendall(b"CHECK " + host.encode("idna") + b" HTTP/1.1\r\n\r\n")
            with sock.makefile("rb") as response:
                if response.readline(256).startswith(b"HTTP/1.1 204 "):
                    return True, "ok"
                reason = http.client.parse_headers(response).get("X-Global3u-Error")
                if reason in PROXY_ERRORS:
                    return False, reason
    except (OSError, UnicodeError):
        return False, "dns_fail"
    return False, "target_rejected"


class GuardedRedirect(urllib.request.HTTPRedirectHandler):
    def __init__(self):
        self.hops = 0

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.hops += 1
        if self.hops > MAX_REDIRECTS:
            raise urllib.error.URLError("too_many_redirects")
        parsed = urlparse(newurl)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise urllib.error.URLError("bad_scheme")
        if parsed.username is not None or parsed.password is not None:
            raise urllib.error.URLError("userinfo_not_allowed")
        try:
            redirect_port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except ValueError as exc:
            raise urllib.error.URLError("invalid_port") from exc
        from egress_proxy import port_allowed
        if not port_allowed(redirect_port, parsed.scheme):
            raise urllib.error.URLError("port_not_allowed")
        ok, why = host_is_public(parsed.hostname)
        if not ok:
            raise urllib.error.URLError(why)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def http_error(status):
    return f"http_{status}" if 100 <= status <= 599 else "http_nonstandard"


def preflight(url):
    """L1: manifest preflight. Remote access is impossible without the proxy."""
    require_proxy()
    t0 = time.time()
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return {"ok": False, "class": "bad_scheme"}
    if parsed.username is not None or parsed.password is not None:
        return {"ok": False, "class": "userinfo_not_allowed"}
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError:
        return {"ok": False, "class": "invalid_port"}

    from egress_proxy import port_allowed
    if not port_allowed(port, parsed.scheme):
        return {"ok": False, "class": "port_not_allowed"}

    ok, why = host_is_public(parsed.hostname)
    if not ok:
        return {"ok": False, "class": why}

    handlers = [
        GuardedRedirect(),
        urllib.request.ProxyHandler({"http": PROXY_URL, "https": PROXY_URL}),
    ]
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    status = None
    try:
        with opener.open(req, timeout=15) as response:
            status = response.status
            url = response.geturl()
            # Continuous FLV/TS inputs are not oversized manifests. Read only
            # the signature; keep the original hard size limit for playlists.
            body = response.read(4096)
            if body.startswith(b"FLV"):
                kind = "flv_stream"
            elif len(body) >= 377 and body[0] == body[188] == body[376] == 0x47:
                kind = "mpegts"
            else:
                kind = "unknown_payload"
                body += response.read(MAX_MANIFEST + 1 - len(body))
    except urllib.error.HTTPError as exc:
        marker = exc.headers.get("X-Global3u-Error")
        exc.close()
        return {"ok": False, "class": http_error(exc.code), "status": exc.code,
                "proxy_error": marker if marker in PROXY_ERRORS else None,
                "seconds": round(time.time() - t0, 2)}
    except (OSError, ValueError, http.client.HTTPException) as exc:
        cause = getattr(exc, "reason", exc)
        why = "connection_failed"
        if isinstance(cause, str) and cause in POLICY_ERRORS | PROXY_ERRORS:
            why = cause
        elif isinstance(cause, ssl.SSLCertVerificationError):
            why = "tls_certificate_rejected"
        elif isinstance(cause, ssl.SSLError):
            why = "tls_error"
        elif isinstance(cause, TimeoutError):
            why = "network_timeout"
        elif isinstance(cause, (http.client.RemoteDisconnected, http.client.IncompleteRead,
                                ConnectionResetError)):
            why = "network_interrupted"
        elif isinstance(cause, ConnectionRefusedError):
            why = "connection_refused"
        elif isinstance(cause, ValueError):
            why = "invalid_target"
        return {"ok": False, "class": why, "status": status,
                "seconds": round(time.time() - t0, 2)}

    rec = {"ok": status == 200, "status": status, "kind": kind,
           "bytes_read": len(body), "seconds": round(time.time() - t0, 2)}
    if status != 200:
        rec["class"] = http_error(status)
    if kind in ("flv_stream", "mpegts"):
        return rec
    if len(body) > MAX_MANIFEST:
        rec.update(ok=False, **{"class": "manifest_too_large"})
        return rec

    text = body.decode("utf-8", "ignore")
    if "#EXTM3U" in text[:4096]:
        rec["kind"] = "hls_playlist"
        child_urls = set()
        for line in text.splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                child_urls.add(urljoin(url, line))
            for match in re.finditer(r'URI=(?:"([^"]+)"|([^,\s]+))', line):
                child_urls.add(urljoin(url, match.group(1) or match.group(2)))

        rejected = 0
        host_checks = {}
        for child_url in sorted(child_urls):
            child = urlparse(child_url)
            if child.scheme not in ("http", "https") or not child.hostname:
                rejected += 1
                continue
            if child.username is not None or child.password is not None:
                rejected += 1
                continue
            try:
                child_port = child.port or (443 if child.scheme == "https" else 80)
            except ValueError:
                rejected += 1
                continue
            if not port_allowed(child_port, child.scheme):
                rejected += 1
                continue
            if child.hostname not in host_checks:
                host_checks[child.hostname] = host_is_public(child.hostname)
            ok_child, reason = host_checks[child.hostname]
            if not ok_child:
                rec["child_error"] = reason
                rejected += 1

        rec["child_url_count"] = len(child_urls)
        rec["rejected_child_count"] = rejected
        if rejected:
            rec.update(ok=False, **{"class": "child_target_rejected"})
            return rec

        rec["variants"] = text.count("#EXT-X-STREAM-INF")
        rec["segments"] = text.count("#EXTINF")
        sequence = re.search(r"#EXT-X-MEDIA-SEQUENCE:(\d+)", text)
        sequence = int(sequence[1]) if sequence and len(sequence[1]) <= 19 else None
        rec["media_sequence"] = sequence if sequence is not None and sequence < 2**63 else None
        pdts = re.findall(r"#EXT-X-PROGRAM-DATE-TIME:(\S+)", text)
        rec["program_date_time"] = pdts[-1] if pdts else None
    return rec


TLS_MARKER = b"global3u-gnutls-policy-ready\n"
_TLS_LOCK = threading.Lock()


@functools.lru_cache(maxsize=1)
def _tls_policy():
    # Build only for the media children. Never change the parent or system
    # loader environment. Hold a private temporary directory for this run.
    import atexit
    directory = tempfile.TemporaryDirectory()
    atexit.register(directory.cleanup)
    source = pathlib.Path(__file__).resolve().with_name("tls_policy.c")
    lib = pathlib.Path(directory.name) / "tls_policy.so"
    if sys.platform == "darwin":
        flags = ["-dynamiclib", "-L/opt/homebrew/opt/gnutls/lib", "-lgnutls"]
        variable = "DYLD_INSERT_LIBRARIES"
    elif sys.platform == "linux":
        flags = ["-shared", "-Wl,-z,defs", "-l:libgnutls.so.30", "-ldl"]
        variable = "LD_PRELOAD"
    else:
        raise RuntimeError("unsupported_tls_platform")
    subprocess.run(["cc", "-fPIC", str(source), "-o", str(lib), *flags],
                   capture_output=True, check=True, timeout=30)
    for binary in ("ffprobe", "ffmpeg"):
        check = subprocess.run([binary, "-version"], capture_output=True,
                               timeout=10, env={**os.environ, variable: str(lib)})
        if (check.returncode or b"--enable-gnutls" not in check.stdout or
                TLS_MARKER not in check.stderr):
            raise RuntimeError("required_gnutls_policy_unavailable")
    return variable, str(lib)


def run(cmd, timeout):
    """Run a child process with inherited proxy bypass variables removed."""
    t0 = time.time()
    env = dict(os.environ)
    for key in (
        "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
        "http_proxy", "https_proxy", "all_proxy", "no_proxy",
        "FTP_PROXY", "ftp_proxy",
    ):
        env.pop(key, None)
    if PROXY_URL:
        endpoint = PROXY_URL
        if cmd[0] in ("ffmpeg", "ffprobe"):
            with _TLS_LOCK:
                variable, library = _tls_policy()
            if not os.path.isfile(library):
                raise RuntimeError("missing_gnutls_policy")
            env[variable] = library
            env["GLOBAL3U_TLS_PROXY"] = PROXY_URL
            endpoint = "http://127.0.0.1:1"
        env.update({
            "http_proxy": endpoint,
            "https_proxy": endpoint,
            "HTTP_PROXY": endpoint,
            "HTTPS_PROXY": endpoint,
            "no_proxy": "",
            "NO_PROXY": "",
            "all_proxy": "",
            "ALL_PROXY": "",
        })
    pipe_frames = "image2pipe" in cmd
    try:
        process = subprocess.run(cmd, capture_output=True, timeout=timeout, env=env)
        stderr = process.stderr.decode("utf-8", "replace")
        if PROXY_URL and cmd[0] in ("ffmpeg", "ffprobe") and TLS_MARKER.decode() not in stderr:
            raise RuntimeError("gnutls_policy_not_loaded")
        stdout = process.stdout if pipe_frames else process.stdout.decode("utf-8", "replace")
        return process.returncode, stdout, stderr, round(time.time() - t0, 2)
    except subprocess.TimeoutExpired as exc:
        if PROXY_URL and cmd[0] in ("ffmpeg", "ffprobe") and TLS_MARKER not in (exc.stderr or b""):
            raise RuntimeError("gnutls_policy_not_loaded") from None
        # Preserve only complete, in-memory images and transient progress for diagnostics.
        return (None, (exc.stdout or b"") if pipe_frames else "",
                (exc.stderr or b"").decode("utf-8", "replace"), round(time.time() - t0, 2))


def _network_options(url):
    if not url.startswith(("http://", "https://")):
        return []
    options = ["-user_agent", UA, "-rw_timeout", "15000000"]
    if url.startswith("http://"):
        # CLI rejects an unused TLS option for plain HTTP. The GnuTLS
        # policy still verifies HTTPS redirects and every HLS child.
        return options
    options += ["-tls_verify", "1"]
    if os.environ.get("SSL_CERT_FILE"):
        options += ["-ca_file", os.environ["SSL_CERT_FILE"]]
    return options


def media_error(rc, stderr, fallback):
    if rc is None:
        return "timeout"
    for pattern, label in (
        (r"Decoder .* not found|Unknown decoder|unsupported codec", "unsupported_codec"),
        (r"certificate|TLS fatal alert|handshake failed", "tls_error"),
        (r"Connection reset|stream ends prematurely|connection closed|partial file|broken pipe",
         "network_interrupted"),
        (r"Connection timed out|Operation timed out", "network_timeout"),
        (r"Connection refused", "connection_refused"),
        (r"Invalid data found", "invalid_media"),
        (r"matches no streams|does not contain any stream", "no_video"),
        (r"Protocol .* not on whitelist", "protocol_rejected"),
    ):
        if re.search(pattern, stderr, re.I):
            return label
    code = re.search(r"(?:HTTP error|Server returned) ([45][0-9]{2})", stderr)
    return "http_" + code[1] if code else fallback


def probe(url):
    """L2: ffprobe metadata. Remote URLs require the egress proxy."""
    if url.startswith(("http://", "https://")):
        require_proxy()
    whitelist = ["-protocol_whitelist", "http,https,httpproxy,tcp,tls,crypto"] if url.startswith("http") else []
    network = _network_options(url)
    rc, out, err, duration = run(
        ["ffprobe", "-v", "error"] + whitelist + network +
        ["-show_entries", "stream=codec_type,codec_name,width,height,avg_frame_rate,channels",
         "-of", "json", url],
        25,
    )
    rec = {"ok": rc == 0, "seconds": duration, "timed_out": rc is None, "error_class": None}
    if rc == 0:
        try:
            data = json.loads(out)
        except json.JSONDecodeError:
            return dict(rec, ok=False, error_class="invalid_probe_json")
        videos = [s for s in data.get("streams", []) if s.get("codec_type") == "video"]
        audios = [s for s in data.get("streams", []) if s.get("codec_type") == "audio"]
        if videos:
            video = videos[0]
            rec["video"] = {
                "codec": video.get("codec_name"),
                "width": video.get("width"),
                "height": video.get("height"),
                "fps": video.get("avg_frame_rate"),
            }
        else:
            rec.update(ok=False, error_class="no_video")
        if audios:
            audio = audios[0]
            rec["audio"] = {"codec": audio.get("codec_name"), "channels": audio.get("channels")}
    else:
        rec["error_class"] = media_error(rc, err, "probe_failed")
    return rec


def _image_array(path):
    import numpy as np
    from PIL import Image
    with Image.open(path) as image:
        return np.asarray(image.convert("L").resize((64, 36)), dtype=np.float32)


def detect_repeated_loop(frame_paths, repeat_threshold=1.5, phase_threshold=4.0):
    """Detect a short repeated visual cycle (at least two distinct repeated phases)."""
    if len(frame_paths) < 4:
        return None
    try:
        import numpy as np
        frames = [_image_array(path) for path in frame_paths]
    except Exception:
        return None

    count = len(frames)
    for period in range(2, min(6, count // 2) + 1):
        repeated = [
            float(np.abs(frames[i] - frames[i + period]).mean())
            for i in range(count - period)
        ]
        phases = [
            float(np.abs(frames[i] - frames[i + 1]).mean())
            for i in range(period - 1)
        ]
        distinct_phases = sum(value >= phase_threshold for value in phases)
        if (
            repeated and phases
            and max(repeated) <= repeat_threshold
            and distinct_phases >= 1
        ):
            return period
    return None


TARGET_SECONDS = 12
DECODE_TIMEOUT = 45


def decode(url, frame_dir=None, slug=None, *, images=None, require_full=False):
    """Bound the entire input, including audio and nullsink. Keep frames in RAM only.

    Short finite detector fixtures can end cleanly. Live validation additionally
    requires a full 12-frame window. The positional arguments are retained for
    callers of the original API, but no image files are created.
    """
    if url.startswith(("http://", "https://")):
        require_proxy()
    whitelist = ["-protocol_whitelist", "http,https,httpproxy,tcp,tls,crypto"] if url.startswith("http") else []
    command = (
        ["ffmpeg", "-nostdin", "-nostats", "-v", "info", "-progress", "pipe:2"] +
        whitelist + _network_options(url) +
        # FFmpeg 6 can hold the final video frames in its frame-thread queue
        # until demux EOF, even after input trim when only audio continues.
        ["-threads:v", "1", "-t", str(TARGET_SECONDS), "-i", url,
         "-t", str(TARGET_SECONDS), "-filter_complex",
         "[0:v]split[q][v];[q]scale=320:-2,blackdetect=d=1:pix_th=0.10,"
         "freezedetect=n=-60dB:d=3,nullsink;"
         # A look-ahead fps filter waits for the next video packet even when
         # audio has already reached 12 s. Keep the first real frame in each
         # elapsed second instead. Missing seconds cannot be filled by copies.
         "[v]select='isnan(prev_selected_t)+"
         "gt(floor(t-start_t+0.000001),floor(prev_selected_t-start_t+0.000001))',"
         "scale=w=960:h=540:force_original_aspect_ratio=decrease:force_divisible_by=2[frames]",
         "-map", "[frames]", "-frames:v", str(TARGET_SECONDS),
         "-fps_mode", "passthrough", "-c:v", "mjpeg", "-threads:v", "1", "-q:v", "3",
         "-f", "image2pipe", "pipe:1",
         "-map", "0:a?", "-t", str(TARGET_SECONDS), "-af", "volumedetect",
         "-stats_mux_pre", "pipe:2", "-stats_mux_pre_fmt", "window_pts={t}", "-f", "null", "-"]
    )
    rc, payload, stderr, duration = run(command, DECODE_TIMEOUT)
    # FFmpeg's MJPEG encoder emits back-to-back JPEGs. Exclude truncated tails.
    frames = [io.BytesIO(chunk + b"\xff\xd9") for chunk in payload.split(b"\xff\xd9")[:-1]
              if chunk.startswith(b"\xff\xd8")]
    if images is not None:
        images.extend(frames)
    progress = re.findall(r"^out_time_us=(\d+)", stderr, re.M)
    # FFmpeg 7 may report only the sparse JPEG output at progress=end.
    # Measure the full-rate null output (audio, or video for silent inputs).
    pts = re.findall(r"^window_pts=([0-9]{1,6}(?:[.][0-9]+)?)$", stderr, re.M)
    decoded = round(float(pts[-1]), 3) if pts else (
        round(int(progress[-1]) / 1e6, 3) if progress else None)
    complete = len(frames) == TARGET_SECONDS
    if rc != 0:
        error_class = media_error(rc, stderr, "decode_failed")
    elif re.search(r"stream ends prematurely|Connection reset by peer|partial file", stderr, re.I):
        error_class = "network_interrupted"
    elif len(frames) < 2 or (require_full and not complete):
        error_class = "insufficient_frames"
    else:
        error_class = None
    rec = {
        "ok": error_class is None,
        "seconds": duration,
        "frames": len(frames),
        "target_met": complete,
        "decoded_seconds": decoded,
        "timed_out": rc is None,
        "error_class": error_class,
        "black_events": len(re.findall(r"black_start", stderr)),
        "freeze_events": len(re.findall(r"freeze_start", stderr)),
        "frame_stats_available": bool(frames),
        "loop_period_seconds": None,
    }
    volume = re.search(r"mean_volume:\s*(-?[\d.]+) dB", stderr)
    rec["mean_volume_db"] = float(volume.group(1)) if volume else None

    if frames:
        try:
            import numpy as np
            arrays = [_image_array(path) for path in frames]
            rec["frame_luma"] = [round(float(array.mean()), 1) for array in arrays]
            rec["frame_diff_mean"] = [
                round(float(np.abs(arrays[i + 1] - arrays[i]).mean()), 2)
                for i in range(len(arrays) - 1)
            ]
            rec["loop_period_seconds"] = detect_repeated_loop(frames)
        except Exception:
            rec.update(frame_stats_available=False, ok=False, frame_luma=[], frame_diff_mean=[],
                       error_class=error_class or "frame_stats_error")
    return rec


def liveness(channel, ocr, tested_at_iso, manifest_pdt=None, loop_period_seconds=None):
    """Conservative freshness assessment; visual repetition is only a suspicion."""
    import datetime as dt

    reasons, score = [], 0
    tested = dt.datetime.fromisoformat(tested_at_iso)
    shanghai = tested.astimezone(dt.timezone(dt.timedelta(hours=8)))

    if ocr.get("available"):
        for clock in ocr.get("clocks", []):
            hour, minute = map(int, clock.split(":"))
            difference = abs((shanghai.hour * 60 + shanghai.minute) - (hour * 60 + minute))
            difference = min(difference, 1440 - difference)
            if difference <= 10:
                score += 2
                reasons.append("on_screen_clock_near_test_time")
            elif difference >= 60:
                score -= 2
                reasons.append("on_screen_clock_far_from_test_time")
            break

        years = [int(year) for year in ocr.get("dates", []) if str(year).isdigit()]
        if years and max(years) < shanghai.year:
            score -= 3
            reasons.append("on_screen_year_is_old")

        tokens = LOGO_TOKENS.get(channel, [])
        text = ocr.get("text", "").lower()
        if any(token.lower() in text for token in tokens):
            score += 1
            reasons.append("expected_logo_token_found")

    if manifest_pdt:
        try:
            pdt = dt.datetime.fromisoformat(manifest_pdt.replace("Z", "+00:00"))
            age = (tested - pdt).total_seconds()
            if -120 <= age <= 600:
                score += 2
                reasons.append("manifest_pdt_fresh")
            elif age > 3600:
                score -= 3
                reasons.append("manifest_pdt_stale")
        except (ValueError, TypeError, OverflowError):
            reasons.append("manifest_pdt_invalid")

    if loop_period_seconds:
        score -= 3
        reasons.append(f"repeated_visual_cycle_{loop_period_seconds}s")

    if score <= -2:
        verdict_value = "loop_or_old_suspect"
    elif score >= 4:
        verdict_value = "live_likely"
    else:
        verdict_value = "inconclusive"
    return {"verdict": verdict_value, "score": score, "reasons": reasons}


LOGO_TOKENS = {
    # Phoenix's generic bird/logo mark is shared by multiple feeds. Require
    # a channel-specific text mark; a generic "凤凰" hit is not enough.
    "凤凰香港台": ["鳳凰香港", "凤凰香港", "PHOENIX HONG KONG"],
    "凤凰资讯台": ["鳳凰資訊", "凤凰资讯", "PHOENIX INFO"],
    "凤凰中文台": ["鳳凰中文", "凤凰中文", "PHOENIX CHINESE"],
    **{f"CCTV-{n}": [f"CCTV-{n}", f"CCTV{n}", f"CCTV {n}"] for n in range(1, 16)},
    "TVBS新闻台": ["TVBS"],
    "东森新闻台": ["东森新闻", "東森新聞", "EBC NEWS"],
    "东森财经新闻台": ["东森财经", "東森財經"],
    "东森综合台": ["东森综合", "東森綜合"],
    "BBC News": ["BBC"],
    "CNN International": ["CNN"],
    "Sky News": ["SKY NEWS"],
    "NHK World Japan": ["NHK WORLD", "NHK"],
    "彭博 Bloomberg TV": ["BLOOMBERG"],
    "France 24 English": ["FRANCE 24"],
    "CNBC 印尼版": ["CNBC INDONESIA"],
    "CNBC 欧洲版": ["CNBC EUROPE"],
    "CNBC 亚洲版": ["CNBC ASIA"],
    "半岛电视台 Al Jazeera": ["AL JAZEERA", "الجزيرة"],
    "CNA 新加坡亚洲新闻台": ["CNA", "CHANNEL NEWSASIA"],
    "Yahoo Finance": ["YAHOO FINANCE", "YAHOO! FINANCE"],
    "Cheddar News": ["CHEDDAR"],
    "Fox Business": ["FOX BUSINESS"],
    "第一财经": ["第一财经", "YICAI"],
}
OTHER_TOKENS = [
    "BBC", "CNN", "TVBS", "NHK", "BLOOMBERG", "FRANCE 24",
    "CNBC", "CCTV", "PHOENIX HONG KONG", "PHOENIX INFO",
    "PHOENIX CHINESE", "凤凰香港", "凤凰资讯", "凤凰中文",
    "EBC", "YICAI",
]


def ocr_frame(path):
    """OCR one locally upscaled/contrasted frame; raw text stays transient."""
    if not shutil.which("tesseract"):
        return {"available": False, "error": "binary_missing"}
    import io
    from PIL import Image, ImageOps

    try:
        with Image.open(path) as image:
            processed = ImageOps.autocontrast(ImageOps.grayscale(image))
            processed = processed.resize(
                (processed.width * 2, processed.height * 2),
                Image.Resampling.LANCZOS,
            )
            buffer = io.BytesIO()
            processed.save(buffer, format="PNG")
        env = dict(os.environ)
        for key in (
            "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
            "http_proxy", "https_proxy", "all_proxy", "no_proxy",
        ):
            env.pop(key, None)
        # There are already two independent media workers. Avoid nesting
        # several OpenMP workers in each concurrent Tesseract process.
        env["OMP_THREAD_LIMIT"] = "1"
        env["OMP_NUM_THREADS"] = "1"
        process = subprocess.run(
            ["tesseract", "stdin", "stdout", "-l", "chi_sim+eng", "--psm", "11"],
            input=buffer.getvalue(), capture_output=True, timeout=30, env=env,
        )
    except subprocess.TimeoutExpired:
        return {"available": False, "error": "timeout"}
    except (ValueError, OSError, subprocess.SubprocessError):
        return {"available": False, "error": "ocr_io_error"}
    if process.returncode != 0:
        return {"available": False, "error": "ocr_process_failed"}
    text = process.stdout.decode("utf-8", "replace").strip()
    dates = re.findall(r"\b((?:19|20)\d{2})\b", text)
    return {
        "available": True,
        "text": text[:1000],
        "clocks": re.findall(r"\b([0-2]?\d:[0-5]\d)\b", text),
        "dates": dates,
    }


def check_identity(channel, ocr):
    if not ocr.get("available"):
        return "unknown"
    text = ocr.get("text", "").lower()
    expected_tokens = LOGO_TOKENS.get(channel, [])
    if not expected_tokens:
        return "unknown"
    # Shared brands are insufficient to identify the numbered/regional feed.
    if channel.startswith("CCTV-"):
        numbers = re.findall(r"(?<![a-z])cctv[ -]*(1[0-5]|[1-9])(?![0-9+])", text)
        if channel.split("-")[1] in numbers:
            return "match"
        if numbers:
            return "mismatch"
    else:
        for token in expected_tokens:
            pattern = re.escape(token.lower()).replace(r"\ ", r"\s*")
            if token.isascii():
                pattern = r"(?<![a-z])" + pattern + r"(?![a-z])"
            if re.search(pattern, text):
                return "match"
    if ((channel.startswith("CCTV-") and "cctv" in text) or
            (channel.startswith("CNBC") and "cnbc" in text) or
            (channel.startswith("东森") and "ebc" in text)):
        return "unknown"
    return "mismatch" if any(t.lower() in text for t in OTHER_TOKENS) else "unknown"


def inspect_frames(channel, frames, tested_at, manifest_pdt, loop):
    if not frames:
        return ("unknown", {"available": False, "checked": 0, "matches": 0, "mismatches": 0,
                            "ocr_observations": []},
                {"verdict": "inconclusive", "score": 0, "reasons": ["no_frames"]})
    # Avoid promoting an incidental name in a single news caption.
    indices = sorted({len(frames) // 6, len(frames) // 2, len(frames) * 5 // 6})
    samples, observations = [], []
    for i in indices:
        start = time.monotonic()
        sample = ocr_frame(frames[i])
        samples.append(sample)
        observations.append({"ms": round((time.monotonic() - start) * 1000),
                             "status": "ok" if sample["available"] else sample["error"]})
    identities = [check_identity(channel, ocr) for ocr in samples]
    hits, conflicts = identities.count("match"), identities.count("mismatch")
    identity = "unknown"
    if hits >= 2 and not conflicts:
        identity = "match"
    elif conflicts >= 2 and not hits:
        identity = "mismatch"
    evidence = {"available": all(o.get("available") for o in samples), "ocr_observations": observations,
                "checked": len(samples), "matches": hits, "mismatches": conflicts}
    live = liveness(channel, samples[len(samples) // 2], tested_at, manifest_pdt, loop)
    return identity, evidence, live


def verdict(rec):
    """Return (status, confidence, reason); a single run never eliminates a line."""
    l1 = rec.get("L1_preflight", {})
    l2 = rec.get("L2_probe", {})
    l3 = rec.get("L3_decode", {})

    # Partial windows retain all identity and freshness flags. Do not let
    # incidental OCR from an incomplete sample mask an incomplete decode.
    if l2.get("ok") and (l3.get("timed_out") or l3.get("error_class") == "insufficient_frames"):
        return "decode_incomplete", 0.4, "decode_did_not_complete"

    if rec.get("L5_channel_identity") == "mismatch":
        return "content_mismatch", 0.8, "other_channel_identity_positive"
    if rec.get("L5_liveness", {}).get("verdict") == "loop_or_old_suspect":
        return "loop_or_old_suspect", 0.7, "old_date_or_repeated_visual_cycle"

    if l3.get("ok") and not l3.get("timed_out") and l3.get("target_met", True):
        luma = l3.get("frame_luma", [])
        if l3.get("black_events", 0) > 0 and luma and max(luma) < 8:
            return "unknown", 0.6, "black_screen"
        diffs = l3.get("frame_diff_mean", [])
        if l3.get("freeze_events", 0) > 0 and diffs:
            tail = diffs[max(0, len(diffs) // 2):]
            if tail and max(tail) < 0.5:
                return "unknown", 0.6, "frozen_video"
        if rec.get("L5_channel_identity") != "match":
            return "unknown", 0.5, "channel_identity_unconfirmed"
        if rec.get("identity_evidence", {}).get("available") is False:
            return "unknown", 0.4, "ocr_incomplete"
        return "ok", 0.9, "decoded_and_channel_identity_matched"

    cls = l1.get("class", "")
    if l1.get("proxy_error"):
        return "unknown", 0.3, "proxy_rejected_or_unreachable"
    if cls in ("http_403", "http_451") or any(
        stage.get("error_class") in ("http_403", "http_451") for stage in (l2, l3)
    ):
        return "geo_or_egress", 0.5, "http_access_denied_not_proof_of_dead_line"
    if cls == "port_not_allowed":
        return "unknown", 0.3, "port_not_in_egress_allowlist"
    if "unsupported_codec" in (l2.get("error_class"), l3.get("error_class")):
        return "compat", 0.5, "validator_decoder_unavailable"
    if l2.get("ok"):
        if l3.get("frames", 0) >= 1 or l3.get("timed_out"):
            return "decode_incomplete", 0.4, "decode_did_not_complete"
        return "decode_incomplete", 0.3, "decode_failed_after_probe"
    return "unknown", 0.3, "insufficient_evidence"


def validate_one(sample, line):
    """No raw URL, OCR output, frame, HTTP header or process log in the record."""
    url = line["url"]
    tested = datetime.datetime.now(datetime.timezone.utc).isoformat()
    started = time.monotonic()
    try:
        pre = preflight(url)
    except (ValueError, UnicodeError):
        pre = {"ok": False, "class": "invalid_target"}
    pre["seconds"] = round(time.monotonic() - started, 2)
    pdt = pre.pop("program_date_time", None)
    record = {
        "tested_at": tested, "L1_preflight": pre,
        "L2_probe": {}, "L3_decode": {},
    }
    frames = []
    if pre["ok"]:
        record["L2_probe"] = probe(url)
        if record["L2_probe"]["ok"]:
            record["L3_decode"] = decode(url, images=frames, require_full=True)
    identity, evidence, live = inspect_frames(
        sample["channel"], frames, tested, pdt, record["L3_decode"].get("loop_period_seconds"))
    record.update(L5_channel_identity=identity, identity_evidence=evidence, L5_liveness=live)
    record["verdict"], record["confidence"], record["verdict_reason"] = verdict(record)
    return record


def _sanitize(value):
    if isinstance(value, dict):
        cleaned = {}
        for key, item in value.items():
            if str(key).lower() in SENSITIVE_KEYS:
                continue
            cleaned[key] = _sanitize(item)
        return cleaned
    if isinstance(value, list):
        return [_sanitize(item) for item in value]
    if isinstance(value, str):
        value = re.sub(r"https?://\S+", "[redacted-url]", value)
        value = re.sub(
            r"(?i)\b(cookie|token|auth|authorization|password|secret)=\S+",
            r"\1=[redacted]",
            value,
        )
        return value
    return value


def sanitize_record(record):
    raw_url = record.pop("url", "")
    record["url_sha256"] = hashlib.sha256(raw_url.encode()).hexdigest()[:16]
    return _sanitize(record)


def _validate_isolated(proxy_url):
    from quality_records import load_inputs, make_record, parse_batch, publish
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    parser.add_argument("--batch", required=True, type=parse_batch)
    args = parser.parse_args()
    selection = load_inputs(args.batch)
    global PROXY_URL
    PROXY_URL = proxy_url
    require_proxy()
    _tls_policy()

    def inspect(item):
        sample, line = item
        return make_record(sample, line, validate_one(sample, line))

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(inspect, selection))
    publish(args.out, args.batch, results)


def _drawtext(text, fontsize, y):
    escaped = text.replace("\\", r"\\").replace(":", r"\:").replace("'", r"\\'")
    return (
        f"drawtext=text='{escaped}':fontsize={fontsize}:fontcolor=white:"
        f"box=1:boxcolor=black@1.0:boxborderw=10:x=(w-text_w)/2:y={y}"
    )


def _generate_selftest_video(name, output):
    common = ["ffmpeg", "-v", "error", "-y"]
    if name == "normal":
        command = common + [
            "-f", "lavfi", "-i", "testsrc2=size=640x360:rate=25:duration=12",
            "-an", "-t", "12", str(output),
        ]
    elif name == "black":
        command = common + [
            "-f", "lavfi", "-i", "color=black:size=640x360:rate=25:duration=12",
            "-an", "-t", "12", str(output),
        ]
    elif name == "freeze":
        command = common + [
            "-f", "lavfi", "-i", "testsrc2=size=640x360:rate=25:duration=2",
            "-vf", "tpad=stop_mode=clone:stop_duration=10",
            "-an", "-t", "12", str(output),
        ]
    elif name == "wrong_channel":
        # Plain background + moving, high-contrast channel bug. The movement
        # prevents the detector from confusing this identity sample with freeze.
        command = common + [
            "-f", "lavfi", "-i", "color=c=gray:s=640x360:r=25:d=12",
            "-vf", "drawtext=text='TVBS':fontsize=100:fontcolor=black:"
                   "x=mod(t*80\\,w-text_w):y=(h-text_h)/2",
            "-an", "-t", "12", str(output),
        ]
    elif name == "old_loop":
        command = common.copy()
        colors = ("red", "green", "blue", "red", "green", "blue")
        for color in colors:
            command += ["-f", "lavfi", "-i",
                        f"color=c={color}:s=640x360:r=25:d=1"]
        filters = []
        for index, phase in enumerate(("A", "B", "C", "A", "B", "C")):
            filters.append(
                # Keep the year on its own line. Default font metrics differ
                # between platforms and a long line can clip its last digits.
                f"[{index}:v]{_drawtext('TVBS NEWS ' + phase, 58, 65)},"
                f"{_drawtext('2025', 88, 190)}[v{index}]"
            )
        labels = "".join(f"[v{i}]" for i in range(6))
        filters.append(f"{labels}concat=n=6:v=1:a=0,format=yuv420p[v]")
        command += [
            "-filter_complex", ";".join(filters), "-map", "[v]",
            "-t", "6", "-c:v", "libx264", "-pix_fmt", "yuv420p", str(output),
        ]
    else:
        raise ValueError("unknown_selftest_sample")
    rc, _out, _err, _duration = run(command, 60)
    if rc != 0 or not output.exists() or output.stat().st_size == 0:
        raise RuntimeError(f"selftest_video_generation_failed:{name}")


def selftest(out_dir):
    """Generate and inspect five local synthetic samples; never uses samples.json."""
    out = pathlib.Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    results = {}

    for name in ("normal", "black", "freeze", "wrong_channel", "old_loop"):
        video = out / f"selftest_{name}.mp4"
        _generate_selftest_video(name, video)
        frames = []
        decoded = decode(str(video), images=frames)
        if not decoded.get("ok"):
            raise RuntimeError(f"selftest_decode_failed:{name}")

        ocr = ocr_frame(frames[len(frames) // 2]) if frames else {"available": False}
        identity = check_identity(
            "凤凰香港台" if name == "wrong_channel" else "TVBS新闻台",
            ocr,
        ) if name in ("wrong_channel", "old_loop") else "not_applicable"
        liveness_result = (
            liveness(
                "TVBS新闻台", ocr, "2026-12-15T03:19:00+00:00",
                loop_period_seconds=decoded.get("loop_period_seconds"),
            )
            if name == "old_loop" else {"verdict": "not_tested", "score": 0, "reasons": []}
        )

        # Persist only structured fields; raw OCR text is deliberately omitted.
        results[name] = {
            "decode": decoded,
            "ocr_available": bool(ocr.get("available")),
            "identity": identity,
            "liveness": liveness_result["verdict"],
            "loop_period_seconds": decoded.get("loop_period_seconds"),
            "ocr_year_detected": bool(ocr.get("dates")),
            "ocr_expected_or_other_token_detected": (
                identity in ("match", "mismatch") if name == "wrong_channel" else None
            ),
        }

        if name == "old_loop":
            results[name].update({
                "ocr_years": sorted(set(ocr.get("dates", []))),
                "liveness_reasons": liveness_result["reasons"],
                "final_verdict": verdict({
                    "L3_decode": decoded, "L5_channel_identity": identity,
                    "L5_liveness": liveness_result,
                })[0],
            })

    old = results["old_loop"]
    print(json.dumps({"old_loop": old}, sort_keys=True))
    black = results["black"]["decode"]
    freeze = results["freeze"]["decode"]
    freeze_diffs = freeze.get("frame_diff_mean", [])
    freeze_tail = freeze_diffs[max(0, len(freeze_diffs) // 2):]
    checks = {
        "normal_not_black": results["normal"]["decode"]["black_events"] == 0,
        "black_detected": black["black_events"] > 0,
        "black_not_confused_with_freeze": (
            black["black_events"] > 0 and max(black.get("frame_luma", [99])) < 8
        ),
        "freeze_detected": (
            freeze["freeze_events"] > 0 and bool(freeze_tail) and max(freeze_tail) < 0.5
        ),
        "freeze_not_black": freeze["black_events"] == 0,
        "normal_frame_diff_high": max(
            results["normal"]["decode"].get("frame_diff_mean", [0])
        ) > 1,
        "wrong_channel_actual_ocr_mismatch": (
            results["wrong_channel"]["ocr_available"]
            and results["wrong_channel"]["identity"] == "mismatch"
        ),
        "old_loop_actual_ocr_and_visual_repeat": (
            results["old_loop"]["ocr_available"]
            and results["old_loop"]["ocr_year_detected"]
            and old["ocr_years"] == ["2025"]
            and "on_screen_year_is_old" in old["liveness_reasons"]
            and old["final_verdict"] == "loop_or_old_suspect"
            and results["old_loop"]["loop_period_seconds"] == 3
            and results["old_loop"]["liveness"] == "loop_or_old_suspect"
        ),
        "wrong_channel_not_frozen": results["wrong_channel"]["decode"]["freeze_events"] == 0,
        "old_loop_not_frozen": results["old_loop"]["decode"]["freeze_events"] == 0,
    }
    results["_checks"] = checks
    results["_all_pass"] = all(checks.values())
    (out / "selftest_results.json").write_text(
        json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(json.dumps(checks, indent=2))
    print("all_pass", results["_all_pass"])
    return results


if __name__ == "__main__":
    import sys
    if "--selftest" in sys.argv:
        result = selftest(sys.argv[sys.argv.index("--selftest") + 1])
        sys.exit(0 if result["_all_pass"] else 1)
    else:
        from isolated_runner import run_isolated
        run_isolated(sys.argv[1:])
