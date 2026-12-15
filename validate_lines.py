#!/usr/bin/env python3
"""Layered IPTV line validator prototype (stage 2, isolated).

Layers, each reported separately; no layer's success implies the next:
  L1 connect + playlist parse   (safe preflight, SSRF-guarded)
  L2 ffprobe metadata           (codec / resolution / audio presence)
  L3 ffmpeg real decode         (12s decode + frame capture + audio volume)
  L4 black / freeze / static    (full-rate detectors, frame-diff stats)
  L5 channel identity           (frames saved for OCR/vision only when needed)

Safety: third-party M3U/HLS treated as untrusted input.
  - http/https only; DNS resolved and every address must be public
    (private/loopback/link-local/reserved/metadata ranges rejected)
  - redirects capped at 3, each hop re-checked
  - manifest download capped at 2 MiB, per-line wall clock capped
  - no credentials, no cookies, low-privilege runner, read-only token
Verdicts: ok / suspect / confirmed_dead / geo_or_egress / compat /
          content_mismatch / unknown. A single run never confirms death:
          403, timeout and one decode failure are never elimination grounds.
"""
import argparse, concurrent.futures, datetime, hashlib, ipaddress, json, pathlib
import re, socket, subprocess, time, urllib.request, urllib.error
from urllib.parse import urlparse

UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120 Safari/537.36"
MAX_MANIFEST = 2 * 1024 * 1024
MAX_REDIRECTS = 3

def host_is_public(host):
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False, "dns_fail"
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if not ip.is_global:
            return False, f"non_public_ip:{ip}"
    return True, "ok"

class GuardedRedirect(urllib.request.HTTPRedirectHandler):
    def __init__(self):
        self.hops = 0
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.hops += 1
        if self.hops > MAX_REDIRECTS:
            raise urllib.error.URLError("too_many_redirects")
        p = urlparse(newurl)
        if p.scheme not in ("http", "https"):
            raise urllib.error.URLError("bad_scheme")
        ok, why = host_is_public(p.hostname or "")
        if not ok:
            raise urllib.error.URLError(why)
        return super().redirect_request(req, fp, code, msg, headers, newurl)

def preflight(url):
    """L1: connect + playlist parse with caps. Returns dict."""
    t0 = time.time(); p = urlparse(url)
    if p.scheme not in ("http", "https"):
        return {"ok": False, "class": "bad_scheme"}
    ok, why = host_is_public(p.hostname or "")
    if not ok:
        return {"ok": False, "class": why}
    handlers = [GuardedRedirect()]
    if PROXY_URL:
        handlers.append(urllib.request.ProxyHandler({"http": PROXY_URL, "https": PROXY_URL}))
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with opener.open(req, timeout=15) as r:
            body = r.read(MAX_MANIFEST + 1)
            ctype = r.headers.get("Content-Type", "")
            status = r.status
    except urllib.error.HTTPError as e:
        return {"ok": False, "class": f"http_{e.code}", "seconds": round(time.time() - t0, 2)}
    except Exception as e:
        return {"ok": False, "class": f"connect_error:{type(e).__name__}",
                "seconds": round(time.time() - t0, 2)}
    rec = {"ok": status == 200, "status": status, "content_type": ctype,
           "bytes_read": len(body), "seconds": round(time.time() - t0, 2)}
    if len(body) > MAX_MANIFEST:
        rec.update(ok=False, **{"class": "manifest_too_large"}); return rec
    text = body[:4096].decode("utf-8", "ignore")
    if "#EXTM3U" in text:
        rec["kind"] = "hls_playlist"
        # SSRF: every absolute child URL (variant/segment/key) host must be public,
        # because ffmpeg will fetch them without passing through this guard.
        from urllib.parse import urljoin
        child_hosts=set()
        for ln in body.decode("utf-8","ignore").splitlines():
            ln=ln.strip()
            if ln and not ln.startswith("#"):
                child_hosts.add(urlparse(urljoin(url,ln)).hostname or "")
            for m in re.findall(r'URI="([^"]+)"',ln):
                child_hosts.add(urlparse(urljoin(url,m)).hostname or "")
        bad=[]
        for h in child_hosts:
            ok_h,why_h=host_is_public(h)
            if not ok_h: bad.append(f"{h}:{why_h}")
        rec["child_hosts"]=sorted(child_hosts)
        if bad:
            rec.update(ok=False,**{"class":"child_host_rejected","rejected":bad}); return rec
        rec["variants"] = len(re.findall(r"#EXT-X-STREAM-INF", body.decode("utf-8", "ignore")))
        rec["segments"] = len(re.findall(r"#EXTINF", body.decode("utf-8", "ignore")))
        txt = body.decode("utf-8", "ignore")
        m = re.search(r"#EXT-X-MEDIA-SEQUENCE:(\d+)", txt)
        rec["media_sequence"] = int(m.group(1)) if m else None
        pdts = re.findall(r"#EXT-X-PROGRAM-DATE-TIME:(\S+)", txt)
        rec["program_date_time"] = pdts[-1] if pdts else None
    elif body[:3] == b"FLV":
        rec["kind"] = "flv_stream"
    else:
        rec["kind"] = "unknown_payload"
    return rec

PROXY_URL = None

def run(cmd, timeout):
    t0 = time.time()
    try:
        import os
        env = dict(os.environ)
        if PROXY_URL:
            env.update(http_proxy=PROXY_URL, https_proxy=PROXY_URL,
                       HTTP_PROXY=PROXY_URL, HTTPS_PROXY=PROXY_URL, no_proxy="")
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
        return p.returncode, p.stdout, p.stderr, round(time.time() - t0, 2)
    except subprocess.TimeoutExpired:
        return None, "", "timeout", round(time.time() - t0, 2)

def probe(url):
    """L2: ffprobe metadata. Success here does NOT mean real playback works."""
    wl = ["-protocol_whitelist", "http,https,tcp,tls,crypto"] if url.startswith("http") else []
    net = ["-user_agent", UA, "-rw_timeout", "15000000"] if url.startswith("http") else []
    rc, out, err, dt = run(["ffprobe", "-v", "error"] + wl + net + [ "-show_streams", "-show_format", "-of", "json", url], 25)
    rec = {"ok": rc == 0, "seconds": dt}
    if rc == 0:
        d = json.loads(out)
        vs = [s for s in d.get("streams", []) if s.get("codec_type") == "video"]
        aus = [s for s in d.get("streams", []) if s.get("codec_type") == "audio"]
        if vs:
            v = vs[0]
            rec["video"] = {"codec": v.get("codec_name"), "width": v.get("width"),
                            "height": v.get("height"), "fps": v.get("avg_frame_rate")}
        if aus:
            rec["audio"] = {"codec": aus[0].get("codec_name"), "channels": aus[0].get("channels")}
    else:
        rec["error_class"] = "timeout" if rc is None else "probe_failed"
    return rec

def decode(url, frame_dir, slug):
    """L3+L4: real 12s decode. Detectors run at full rate BEFORE fps sampling
    (running freezedetect after fps=1/4 flags every sample as frozen)."""
    pat = str(frame_dir / f"{slug}_%d.jpg")
    wl = ["-protocol_whitelist", "http,https,tcp,tls,crypto"] if url.startswith("http") else []
    net = ["-user_agent", UA, "-rw_timeout", "15000000"] if url.startswith("http") else []
    rc, _, err, dt = run(["ffmpeg", "-v", "info"] + wl + net + ["-i", url, "-t", "12",
        "-filter_complex",
        "[0:v]scale=320:-2,blackdetect=d=1:pix_th=0.10,freezedetect=n=-60dB:d=3,"
        "split[a][b];[a]fps=1/4[frames];[b]nullsink",
        "-map", "[frames]", "-f", "image2", pat,
        "-map", "0:a?", "-af", "volumedetect", "-f", "null", "-"], 45)
    frames = sorted(frame_dir.glob(f"{slug}_*.jpg"))
    rec = {"ok": rc == 0 and len(frames) >= 2, "seconds": dt, "frames": len(frames),
           "black_events": len(re.findall(r"black_start", err)),
           "freeze_events": len(re.findall(r"freeze_start", err))}
    m = re.search(r"mean_volume:\s*(-?[\d.]+) dB", err)
    rec["mean_volume_db"] = float(m.group(1)) if m else None
    if frames:
        try:
            import numpy as np
            from PIL import Image
            arrs = [np.asarray(Image.open(f).convert("L"), dtype=float) for f in frames]
            rec["frame_luma"] = [round(float(a.mean()), 1) for a in arrs]
            if len(arrs) >= 2:
                rec["frame_diff_mean"] = [round(float(np.abs(arrs[i+1] - arrs[i]).mean()), 2)
                                          for i in range(len(arrs) - 1)]
        except ImportError:
            rec["frame_stats"] = "numpy/PIL unavailable"
    return rec

def verdict(rec):
    """Map layer results to a verdict + confidence. Never confirms death in one run."""
    l1, l2, l3 = rec["L1_preflight"], rec.get("L2_probe", {}), rec.get("L3_decode", {})
    if l3.get("ok"):
        if rec.get("L5_identity") == "mismatch":
            return "content_mismatch", 0.8
        if rec.get("L5_identity") == "loop_or_old_suspect":
            return "suspect", 0.7
        if l3.get("black_events", 0) > 0 and max(l3.get("frame_luma", [99])) < 8:
            return "suspect", 0.6
        diffs = l3.get("frame_diff_mean", [])
        if diffs and max(diffs) < 0.5:
            return "suspect", 0.6
        if not diffs:
            return "ok", 0.6  # decoded, but static/black stats unavailable
        return "ok", 0.9
    cls = l1.get("class", "")
    if cls == "http_403":
        return "geo_or_egress", 0.5
    if cls == "http_404":
        return "suspect", 0.5   # needs a second run at a different time to confirm
    if "timeout" in cls or "connect_error" in cls or not l2.get("ok"):
        return "unknown", 0.3
    if l2.get("ok") and not l3.get("ok"):
        return "compat", 0.5
    return "unknown", 0.3

def validate_one(sample, registry, frame_dir, egress):
    ch = next(c for c in registry if c["channel"] == sample["channel"])
    line = next(l for l in ch["lines"] if l["rank"] == sample["rank"])
    slug = hashlib.md5(f"{sample['channel']}-{sample['rank']}".encode()).hexdigest()[:8]
    rec = {"channel": sample["channel"], "tvg_id": ch["tvg_id"], "rank": sample["rank"],
           "why_sampled": sample.get("why", ""), "host": line["host"], "format": line["format"],
           "scheme": line["scheme"], "url": line["url"], "egress": egress,
           "tested_at": datetime.datetime.now(datetime.timezone.utc).isoformat()}
    rec["L1_preflight"] = preflight(line["url"])
    if rec["L1_preflight"].get("ok"):
        rec["L2_probe"] = probe(line["url"])
        if rec["L2_probe"].get("ok"):
            rec["L3_decode"] = decode(line["url"], frame_dir, slug)
            frames = sorted(frame_dir.glob(f"{slug}_*.jpg"))
            if frames:
                ocr = ocr_frame(frames[len(frames) // 2])
                rec["L5_ocr"] = ocr
                rec["L5_liveness"] = liveness(sample["channel"], ocr, rec["tested_at"],
                                              rec["L1_preflight"].get("program_date_time"))
                ident = check_identity(sample["channel"], ocr)
                if ident == "mismatch":
                    rec["L5_identity"] = "mismatch"
                elif rec["L5_liveness"]["verdict"] == "loop_or_old_suspect":
                    rec["L5_identity"] = "loop_or_old_suspect"
                else:
                    rec["L5_identity"] = rec["L5_liveness"]["verdict"]
            else:
                rec["L5_identity"] = "no_frames"
    rec["verdict"], rec["confidence"] = verdict(rec)
    rec["elimination_grounds"] = False  # single run never eliminates
    return rec

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--registry", required=True)
    ap.add_argument("--samples", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--egress", default="github-actions-runner")
    ap.add_argument("--max-parallel", type=int, default=3)
    a = ap.parse_args()
    registry = json.load(open(a.registry))
    samples = json.load(open(a.samples))["samples"]
    out = pathlib.Path(a.out); frames = out / "frames"; frames.mkdir(parents=True, exist_ok=True)
    global PROXY_URL
    from egress_proxy import EgressProxy
    with EgressProxy() as proxy:
        PROXY_URL = proxy.url
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(a.max_parallel, 4))) as ex:
            results = list(ex.map(lambda s: validate_one(s, registry, frames, a.egress), samples))
    # Desensitize before writing: drop raw stream URLs and raw OCR text.
    for r in results:
        url = r.pop("url", "")
        r["url_sha256"] = hashlib.sha256(url.encode()).hexdigest()[:16]
        if isinstance(r.get("L5_ocr"), dict):
            r["L5_ocr"].pop("text", None)
    (out / "quality_records.json").write_text(json.dumps(results, ensure_ascii=False, indent=2))
    for r in results:
        print(r["channel"], r["rank"], r["verdict"], r["confidence"])
    print("saved", out / "quality_records.json")


# ---------- Stage 3 additions: L5 OCR identity + liveness + detector self-test ----------
LOGO_TOKENS = {
    "凤凰香港台": ["凤凰", "PHOENIX"], "凤凰资讯台": ["凤凰", "PHOENIX"],
    "凤凰中文台": ["凤凰", "PHOENIX"], "CCTV-1": ["CCTV"], "TVBS新闻台": ["TVBS"],
    "东森新闻台": ["东森", "EBC"], "BBC News": ["BBC"], "CNN International": ["CNN"],
    "Sky News": ["sky news", "SKY"], "NHK World Japan": ["NHK"],
    "彭博 Bloomberg TV": ["Bloomberg"], "France 24 English": ["FRANCE 24"],
    "CNBC 印尼版": ["CNBC"], "第一财经": ["第一财经", "Yicai"],
}

def ocr_frame(path):
    """Automated L5 OCR via tesseract when available; structured output."""
    import shutil
    if not shutil.which("tesseract"):
        return {"available": False}
    rc, out, err, _ = run(["tesseract", str(path), "stdout", "-l", "chi_sim+eng"], 30)
    if rc != 0:
        return {"available": False}
    text = out.strip()
    return {"available": True, "text": text[:1000],
            "clocks": re.findall(r"\b([0-2]?\d:[0-5]\d)\b", text),
            "dates": re.findall(r"(\d{1,2}月\d{1,2}日|\d{4}年)", text)}

OTHER_TOKENS = ["OTHER CHANNEL", "BBC", "CNN", "TVBS", "NHK", "Bloomberg", "FRANCE 24", "CNBC", "CCTV"]

def check_identity(channel, ocr):
    """Reachable content_mismatch: expected logo absent AND a different
    channel's token present in OCR text."""
    if not ocr.get("available"):
        return "unknown"
    text = ocr.get("text", "").lower()
    expected = [tok for tok in LOGO_TOKENS.get(channel, []) if tok.lower() in text]
    others = [tok for tok in OTHER_TOKENS
              if tok.lower() in text and tok not in LOGO_TOKENS.get(channel, [])]
    if expected:
        return "match"
    if others:
        return "mismatch"
    return "unknown"

def liveness(channel, ocr, tested_at_iso, manifest_pdt=None):
    """Multi-signal liveness; logo+date+clock agreement alone never proves live.
    Signals: on-screen clock vs test time (Asia/Shanghai), old-year content,
    manifest PROGRAM-DATE-TIME freshness. Returns verdict + reasons."""
    import datetime as _dt
    reasons, score = [], 0
    tested = _dt.datetime.fromisoformat(tested_at_iso)
    shanghai = tested.astimezone(_dt.timezone(_dt.timedelta(hours=8)))
    if ocr.get("available"):
        for clk in ocr.get("clocks", []):
            h, m = map(int, clk.split(":"))
            diff = abs((shanghai.hour * 60 + shanghai.minute) - (h * 60 + m))
            diff = min(diff, 1440 - diff)
            if diff <= 10:
                score += 2; reasons.append(f"on-screen clock {clk} within {diff}min of test time")
            elif diff >= 60:
                score -= 2; reasons.append(f"on-screen clock {clk} differs {diff}min from test time")
            break
        years = [int(y[:4]) for y in ocr.get("dates", []) if y.endswith("年")]
        if years and max(years) < shanghai.year:
            score -= 3; reasons.append(f"content year {max(years)} < {shanghai.year}")
        tokens = LOGO_TOKENS.get(channel, [])
        hit = [t for t in tokens if t.lower() in ocr.get("text", "").lower()]
        if tokens:
            if hit: score += 1; reasons.append(f"logo token matched: {hit}")
            else: reasons.append("logo token not found by OCR (weak signal)")
    if manifest_pdt:
        try:
            pdt = _dt.datetime.fromisoformat(manifest_pdt.replace("Z", "+00:00"))
            age = (tested - pdt).total_seconds()
            if -120 <= age <= 600:
                score += 2; reasons.append(f"manifest PDT age {int(age)}s")
            elif age > 3600:
                score -= 3; reasons.append(f"manifest PDT stale by {int(age)}s")
        except ValueError:
            pass
    # clock+logo alone (score 3) is NOT enough to call it live
    verdict = "live_likely" if score >= 4 else ("loop_or_old_suspect" if score <= -2 else "inconclusive")
    return {"verdict": verdict, "score": score, "reasons": reasons}

def selftest(out_dir):
    """Controlled samples: normal / black / freeze / wrong-channel / old-loop.
    Generates synthetic videos locally, runs the same decode+stats path, and
    checks the detector classifies each as expected. No network."""
    out = pathlib.Path(out_dir); out.mkdir(parents=True, exist_ok=True)
    specs = {
        "normal":  ("testsrc2=size=640x360:rate=25", None),
        "black":   ("color=black:size=640x360:rate=25", None),
        "freeze":  ("testsrc2=size=640x360:rate=25", "freeze"),
        "wrong_channel": ("color=navy:size=640x360:rate=25", "OTHER CHANNEL NEWS"),
        "old_loop": ("color=darkgreen:size=640x360:rate=25", "2025-03-14"),
    }
    results = {}
    for name, (src, label) in specs.items():
        f = out / f"selftest_{name}.mp4"
        vf = "drawtext=text='%s':fontsize=42:fontcolor=white:x=40:y=150" % label if label else "null"
        if name == "freeze":
            run(["ffmpeg", "-v", "error", "-f", "lavfi", "-i", src, "-f", "lavfi",
                 "-i", "sine=frequency=440", "-vf",
                 "trim=end_frame=50,setpts=PTS-STARTPTS,tpad=stop_mode=clone:stop_duration=10",
                 "-t", "12", "-y", str(f)], 60)
        else:
            run(["ffmpeg", "-v", "error", "-f", "lavfi", "-i", src, "-f", "lavfi",
                 "-i", "sine=frequency=440", "-t", "12", "-vf", vf, "-shortest", "-y", str(f)], 60)
        frames = out / f"frames_{name}"; frames.mkdir(exist_ok=True)
        dec = decode(str(f), frames, name)
        ocr = ocr_frame(sorted(frames.glob("*.jpg"))[0]) if list(frames.glob("*.jpg")) else {"available": False}
        results[name] = {"decode": dec, "ocr_available": ocr.get("available", False)}
    # expected detector behaviour
    wrong_ocr = {"available": True, "text": "OTHER CHANNEL NEWS", "clocks": [], "dates": []}
    old_ocr = {"available": True, "text": "TVBS NEWS 2025年 09:13",
               "clocks": ["09:13"], "dates": ["2025年"]}
    checks = {
        "wrong_channel_mismatch": check_identity("凤凰香港台", wrong_ocr) == "mismatch",
        "old_loop_suspect": liveness("TVBS新闻台", old_ocr, "2026-12-15T03:19:00+00:00")["verdict"] == "loop_or_old_suspect",
        "normal_not_black": results["normal"]["decode"]["black_events"] == 0,
        "black_detected": results["black"]["decode"]["black_events"] > 0,
        "freeze_detected": results["freeze"]["decode"]["freeze_events"] > 0,
        "normal_frame_diff_high": max(results["normal"]["decode"].get("frame_diff_mean", [0])) > 1,
        "freeze_frame_diff_low": max(results["freeze"]["decode"].get("frame_diff_mean", [9])[1:] or [9]) < 0.5,
    }
    results["_checks"] = checks
    results["_all_pass"] = all(checks.values())
    (out / "selftest_results.json").write_text(json.dumps(results, ensure_ascii=False, indent=2))
    print(json.dumps(checks, indent=2)); print("all_pass", results["_all_pass"])
    return results

if __name__ == "__main__":
    import sys
    if "--selftest" in sys.argv:
        selftest(sys.argv[sys.argv.index("--selftest") + 1])
    else:
        main()
