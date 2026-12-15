"""Pinned sample selections and allowlist for the only two uploaded JSON files."""
import argparse
import datetime as dt
import hashlib
import json
import math
from pathlib import Path
import re
from urllib.parse import urlsplit

from egress_proxy import port_allowed
import validate_lines as v

ROOT = Path(__file__).resolve().parent
PIN = {
    "samples.json": "69f20a44d757570256e0914cc2f087852fba3692bf6452a7dea0c9bfd196f0f5",
    "samples_all93.json": "6f1786cdbfc69f8b95c30f1a5b8f66349983a93b73003db4786ac043696d3dd8",
    "channel_registry.json": "12422824c62862782232323f4a1fd63693e294c24fd9e64e81f199e89aa52651",
}
BATCH_SIZE = 14
# Only these fixed positions had decoded frames but incomplete OCR in
# run 49564893366. The frozen registry and fixed order pin both URLs.
OCR_RESUME = (7, 9)
EGRESS = "github-actions-runner"
ERRORS = v.PROXY_ERRORS | v.POLICY_ERRORS | {
    "network_interrupted", "invalid_target", "connection_refused", "tls_certificate_rejected",
    "tls_error", "unsupported_codec", "probe_failed", "invalid_probe_json", "invalid_media",
    "http_nonstandard", "no_video", "insufficient_frames", "decode_failed", "timeout", "frame_stats_error",
}
LIVE_REASONS = {
    "no_frames", "on_screen_clock_near_test_time", "on_screen_clock_far_from_test_time",
    "on_screen_year_is_old", "expected_logo_token_found", "manifest_pdt_fresh",
    "manifest_pdt_stale", "manifest_pdt_invalid",
    *(f"repeated_visual_cycle_{i}s" for i in range(2, 7)),
}
CODECS = {
    "h264", "hevc", "vp8", "vp9", "av1", "mpeg2video", "mpeg1video", "mpeg4", "flv1",
    "mjpeg", "aac", "mp3", "mp2", "ac3", "eac3", "vorbis", "opus", "flac", "pcm_s16le",
    "aac_latm", "dts", "other",
}


def require(condition, error="invalid_quality_record"):
    if not condition:
        raise ValueError(error)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def parse_batch(value):
    require(value in ("0", "1", "2", "3", "4", "5", "6", "ocr"), "invalid_batch")
    return value if value == "ocr" else int(value)


def load_inputs(batch, root=ROOT):
    """Batches 1-6 exclude all fixed pairs. The OCR follow-up has only two."""
    require((type(batch) is int and 0 <= batch <= 6) or batch == "ocr", "invalid_batch")
    data = {}
    for name, digest in PIN.items():
        raw = (root / name).read_bytes()
        require(sha(raw) == digest, "input_hash_mismatch")
        data[name] = json.loads(raw)
    registry = data["channel_registry.json"]
    lines = {(c["channel"], line["rank"]): line for c in registry for line in c["lines"]}
    all_pairs, fixed = [
        [(s["channel"], s["rank"]) for s in data[name]["samples"]]
        for name in ("samples_all93.json", "samples.json")
    ]
    require(len(registry) == 37 and len(lines) == len(all_pairs) == len(set(all_pairs)) == 93)
    require(set(all_pairs) == lines.keys() and len(fixed) == len(set(fixed)) == 11)
    require(set(fixed) <= lines.keys() and len({x["url"] for x in lines.values()}) == 93)
    require(urlsplit(lines[fixed[3]]["url"]).port == 8800 and not port_allowed(8800, "http"))
    rest = [pair for pair in all_pairs if pair not in fixed]
    if batch == "ocr":
        pairs = [fixed[i - 1] for i in OCR_RESUME]
    else:
        pairs = fixed if batch == 0 else rest[(batch - 1) * BATCH_SIZE:batch * BATCH_SIZE]
    selection = []
    for pair in pairs:
        line = lines[pair]
        parsed = urlsplit(line["url"])
        require(parsed.scheme == line["scheme"] and parsed.scheme in {"http", "https"})
        require(parsed.hostname and parsed.username is None and parsed.password is None)
        sample = {
            "sample_id": all_pairs.index(pair) + 1,
            "fixed11_index": fixed.index(pair) + 1 if pair in fixed else None,
            "batch": batch, "channel": pair[0], "rank": pair[1],
            "url_sha256": sha(line["url"].encode()),
            "scheme": parsed.scheme, "port": parsed.port or (443 if parsed.scheme == "https" else 80),
            "format": line["format"],
        }
        selection.append((sample, line))
    return selection


def make_record(sample, line, result):
    require(sample["url_sha256"] == sha(line["url"].encode()))
    pre = result["L1_preflight"]
    probe = result["L2_probe"]
    for key in ("video", "audio"):
        if key in probe and probe[key].get("codec") not in CODECS:
            probe[key]["codec"] = "other"
    error = pre.get("proxy_error") or pre.get("class")
    policy = error if error in v.POLICY_ERRORS else None
    if pre.get("child_error") in v.PROXY_ERRORS - v.POLICY_ERRORS:
        policy = None
    if any(result[k].get("error_class") == "protocol_rejected" for k in ("L2_probe", "L3_decode")):
        policy = "protocol_rejected"
    return {
        **sample, "egress": EGRESS, **result,
        "policy_reason": policy,
        "disposition": "security_policy_rejected" if policy else "evaluated",
        "counts_as_line_failure": False if policy else None,
        "elimination_grounds": False,
    }


def number(x):
    return type(x) in (int, float) and math.isfinite(x) and abs(x) < 1e8


def check_error(error):
    return error is None or error in ERRORS or bool(re.fullmatch(r"http_[1-5][0-9]{2}", error))


def check_record(row, sample, *, schema=2):
    keys = {"egress", "tested_at", "L1_preflight", "L2_probe", "L3_decode", "identity_evidence",
            "L5_channel_identity", "L5_liveness", "verdict", "confidence", "verdict_reason",
            "policy_reason", "disposition", "counts_as_line_failure", "elimination_grounds"}
    require(row.keys() == keys | sample.keys(), "unexpected_record_fields")
    require(all(row[k] == value for k, value in sample.items()), "sample_mismatch")
    require(row["egress"] == EGRESS and row["elimination_grounds"] is False)
    stamp = dt.datetime.fromisoformat(row["tested_at"])
    require(stamp.tzinfo == dt.timezone.utc and stamp.isoformat() == row["tested_at"])
    pre, probe, dec = (row[k] for k in ("L1_preflight", "L2_probe", "L3_decode"))
    require(pre.keys() <= {"status", "kind", "class", "ok", "seconds", "bytes_read", "variants",
                           "child_url_count", "rejected_child_count", "segments", "media_sequence",
                           "proxy_error", "child_error"})
    require(type(pre["ok"]) is bool and number(pre["seconds"]))
    require(pre.get("kind") in (None, "flv_stream", "mpegts", "hls_playlist", "unknown_payload"))
    require(check_error(pre.get("class")))
    for k in ("proxy_error", "child_error"):
        require(pre.get(k) is None or pre[k] in v.PROXY_ERRORS | v.POLICY_ERRORS)
    for k in ("status", "bytes_read", "variants", "child_url_count", "rejected_child_count",
              "segments", "media_sequence"):
        require(pre.get(k) is None or (type(pre[k]) is int and 0 <= pre[k] < 2**63))
    require((pre.get("status") == 200 and not pre.get("class")) if pre["ok"] else bool(pre.get("class")))
    require(isinstance(probe, dict) and isinstance(dec, dict))
    require(bool(probe) == pre["ok"] and bool(dec) == bool(probe.get("ok")))
    for stage in (probe, dec):
        if not stage:
            continue
        require(type(stage["ok"]) is bool and type(stage["timed_out"]) is bool)
        require(number(stage["seconds"]) and stage["seconds"] >= 0)
        require(check_error(stage["error_class"]) and stage["ok"] == (stage["error_class"] is None))
        require(stage["timed_out"] == (stage["error_class"] == "timeout"))
    common = {"ok", "timed_out", "seconds", "error_class"}
    require(probe.keys() <= common | {"video", "audio"})
    if probe.get("ok"):
        require("video" in probe)
    for k, fields in (("video", {"codec", "width", "height", "fps"}), ("audio", {"codec", "channels"})):
        if k not in probe:
            continue
        stream = probe[k]
        require(stream.keys() == fields and stream["codec"] in CODECS)
        for name in fields - {"codec", "fps"}:
            require(stream[name] is None or type(stream[name]) is int and 0 <= stream[name] <= 65536)
        require(stream.get("fps") is None or re.fullmatch(r"[0-9]{1,10}/[0-9]{1,10}", stream["fps"]))
    if dec:
        require(dec.keys() <= common | {"decoded_seconds", "frames", "target_met", "black_events",
                                        "freeze_events", "loop_period_seconds", "frame_stats_available",
                                        "frame_luma", "frame_diff_mean", "mean_volume_db"})
        for k in ("black_events", "freeze_events", "frames"):
            require(type(dec[k]) is int and 0 <= dec[k] <= 100000)
        for k in ("decoded_seconds", "mean_volume_db"):
            require(dec[k] is None or number(dec[k]))
        require(dec["frames"] <= v.TARGET_SECONDS)
        require(dec["target_met"] is (dec["frames"] == v.TARGET_SECONDS))
        require(type(dec["frame_stats_available"]) is bool)
        require(dec["loop_period_seconds"] in (None, 2, 3, 4, 5, 6))
        for k, n in (("frame_luma", dec["frames"]), ("frame_diff_mean", max(0, dec["frames"]-1))):
            a = dec.get(k, [])
            if not dec["frame_stats_available"]:
                n = 0
            require(isinstance(a, list) and len(a) == n and all(number(x) and 0 <= x <= 255 for x in a))
        if dec["ok"]:
            require(dec["target_met"] and dec["frame_stats_available"] and number(dec["decoded_seconds"]))
    evidence = row["identity_evidence"]
    fields = {"checked", "available", "matches", "mismatches"}
    if schema == 2:
        fields.add("ocr_observations")
        events = evidence.get("ocr_observations")
        require(type(events) is list and len(events) == evidence["checked"])
        for event in events:
            require(isinstance(event, dict) and event.keys() == {"ms", "status"})
            require(type(event["ms"]) is int and 0 <= event["ms"] < 900000)
            require(event["status"] in {"ok", "timeout", "binary_missing", "ocr_io_error",
                                        "ocr_process_failed"})
        require(evidence["available"] == (bool(events) and all(e["status"] == "ok" for e in events)))
        require(evidence["matches"] + evidence["mismatches"] <= sum(e["status"] == "ok" for e in events))
    require(schema in (1, 2) and evidence.keys() == fields)
    require(type(evidence["available"]) is bool)
    require(all(type(evidence[k]) is int and 0 <= evidence[k] <= 3 for k in ("checked", "matches", "mismatches")))
    require(evidence["matches"] + evidence["mismatches"] <= evidence["checked"])
    require(evidence["checked"] == min(dec.get("frames", 0), 3))
    ident = "unknown"
    if evidence["matches"] >= 2 and not evidence["mismatches"]:
        ident = "match"
    if evidence["mismatches"] >= 2 and not evidence["matches"]:
        ident = "mismatch"
    require(row["L5_channel_identity"] == ident)
    live = row["L5_liveness"]
    require(live.keys() == {"reasons", "verdict", "score"} and number(live["score"]))
    require(live["verdict"] in ("inconclusive", "live_likely", "loop_or_old_suspect"))
    require(isinstance(live["reasons"], list) and set(live["reasons"]) <= LIVE_REASONS)
    require((row["verdict"], row["confidence"], row["verdict_reason"]) == v.verdict(row))
    require(row["verdict"] in v.VERDICT_STATUSES)
    policy = row["policy_reason"]
    require(policy is None or policy in v.POLICY_ERRORS)
    if policy:
        require(policy in (pre.get("class"), pre.get("proxy_error"),
                           probe.get("error_class"), dec.get("error_class")))
    require(row["counts_as_line_failure"] is (False if policy else None))
    require(row["disposition"] == ("security_policy_rejected" if policy else "evaluated"))
    if not port_allowed(sample["port"], sample["scheme"]):
        require(policy == pre.get("class") == "port_not_allowed" and not probe and not dec
                and row["verdict"] == "unknown" and not pre["ok"], "port_policy_violation")


def verify(rows, batch, *, schema=2):
    selection = load_inputs(batch)
    require(len(rows) == len(selection), "record_count")
    for row, (sample, _) in zip(rows, selection):
        check_record(row, sample, schema=schema)


def detector_issues(rows):
    """Independent of the number of channel matches. No retry on ambiguity."""
    issues = set()
    windows = [r["L3_decode"] for r in rows if r["L3_decode"]]
    if not windows:
        issues.add("no_live_window_to_evaluate")
    if sum(d["timed_out"] for d in windows) >= 2:
        issues.add("repeated_wall_timeout")
    if sum(d["error_class"] == "insufficient_frames" and d["frames"] == 11
           for d in windows) >= 2:
        issues.add("repeated_short_window")
    for row in rows:
        probe, dec = row["L2_probe"], row["L3_decode"]
        if probe.get("error_class") == "invalid_probe_json":
            issues.add("probe_parse_error")
        if not dec:
            continue
        if dec["timed_out"] and dec["target_met"]:
            issues.add("timeout_after_target")
        if dec["frames"] and not dec["frame_stats_available"]:
            issues.add("frame_stats_unavailable")
        if dec["frames"] and not row["identity_evidence"]["available"]:
            issues.add("ocr_unavailable")
        if dec["ok"] and not 10.9 <= dec["decoded_seconds"] <= 13.0:
            issues.add("inconsistent_duration")
    return sorted(issues)


def metadata(payload, batch, *, schema=2):
    return {"schema": schema, "batch": batch, "inputs": PIN, "records_sha256": sha(payload),
            "record_count": len(load_inputs(batch)), "parallelism": 2, "application_retries": 0}


def publish(folder, batch, rows):
    verify(rows, batch)
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    require(not any(folder.iterdir()), "output_not_empty")
    payload = json.dumps(rows, ensure_ascii=False, allow_nan=False, indent=2).encode()
    (folder / "records.json").write_bytes(payload)
    (folder / "manifest.json").write_text(json.dumps(metadata(payload, batch), indent=2))


def verify_payload(payload, manifest, batch, *, schema=2):
    # Only an explicit historical read may select v1. Publication and the
    # runner-side check_folder() always require per-frame status and timing.
    require(schema == 2 or (schema == 1 and batch == 0), "invalid_schema")
    require(json.loads(manifest) == metadata(payload, batch, schema=schema), "output_manifest_mismatch")
    rows = json.loads(payload)
    verify(rows, batch, schema=schema)
    return rows


def check_folder(folder, batch):
    folder = Path(folder)
    require({p.name for p in folder.iterdir()} == {"records.json", "manifest.json"})
    return verify_payload((folder / "records.json").read_bytes(),
                          (folder / "manifest.json").read_bytes(), batch)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("batch", type=parse_batch)
    parser.add_argument("folder")
    args = parser.parse_args()
    checked = check_folder(args.folder, args.batch)
    print("Artifact checked", args.batch, len(checked))
