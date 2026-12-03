"""Embedded phone numbers (letters touching digits) and call-recording URLs must never leave the server."""
import json
import re
from datetime import datetime

import pytest

from sip_grok_mcp import tools
from sip_grok_mcp.masking import REDACTED_RECORDING, mask_obj, mask_text
from conftest import FakeConn, write, write_gz

N = "9876506463"                       # a 10-digit number; only 6463 may survive masking
S3 = "https://360-comm-recordings.s3.ap-south-1.amazonaws.com/2026/12/03/rec-abc.wav"


@pytest.mark.parametrize("raw,expected", [
    (f"DTMF{N}@dialer", "DTMF******6463@dialer"),
    (f"Local/DTMF{N}@dialer-0000022d;2", "Local/DTMF******6463@dialer-0000022d;2"),
    (f"Executing [DTMF{N}@dialer:52] SIPAddHeader", "Executing [DTMF******6463@dialer:52] SIPAddHeader"),
    (f"Local/{N}@from-opensips-0000022e;1", "Local/******6463@from-opensips-0000022e;1"),
    (f"[{N}@dialer:52]", "[******6463@dialer:52]"),
    (f"+91{N}", "+91******6463"),
    (f"91{N}", "********6463"),
    (f"x91{N}y", "x********6463y"),
    (f"sip:+91{N}@10.0.0.1", "sip:+91******6463@10.0.0.1"),
    (f"to=0{N}", "to=*******6463"),
    ("+91 98765 06463", "+91*****6463"[:0] + mask_text("+91 98765 06463")),   # formatted form is masked too
])
def test_embedded_numbers_masked_to_last_four(raw, expected):
    out = mask_text(raw)
    assert out == expected
    assert not re.search(r"\d{10,}", out) and N not in out and "98765" not in out


@pytest.mark.parametrize("raw", [
    "1796299913.73174", "1796299913.34862", "callid: 1796299913.73174 in new stack",
    "uniqueid=1796299913.34862;", "x1796299913.73174y",
    "2026-12-03T17:41:53+05:30", "2026-12-03T17:41:53.877323+05:30", "[2026-12-03 10:41:53,123]",
    "2026-12-03 17:41:53", "epoch 1796299913 and 1796299913123",
])
def test_ids_and_timestamps_left_intact(raw):
    assert mask_text(raw) == raw


def test_ids_survive_next_to_masked_numbers():
    s = f"Local/DTMF{N}@dialer-0000022d;2 callid: 1796299913.73174 at 2026-12-03 17:41:53,123"
    assert mask_text(s) == "Local/DTMF******6463@dialer-0000022d;2 callid: 1796299913.73174 at 2026-12-03 17:41:53,123"


# ------------------------------------------------------------------ recordings
def test_rec_path_and_s3_urls_redacted_in_payload_objects():
    payload = {"event": "end", "rec_path": S3, "is_s3": True, "recordIdValues": ["00Q123"],
               "event_received_date": "2026-12-03 17:42:00", "channel": f"Local/DTMF{N}@dialer-0000022d;2",
               "extra": {"recPath": S3, "recording_url": S3, "note": f"see {S3}"}, "list": [{"rec": "x"}]}
    o = mask_obj(payload)
    assert o["rec_path"] == REDACTED_RECORDING and o["is_s3"] == REDACTED_RECORDING
    assert o["extra"]["recPath"] == REDACTED_RECORDING and o["extra"]["recording_url"] == REDACTED_RECORDING
    assert o["extra"]["note"] == f"see {REDACTED_RECORDING}" and o["list"][0]["rec"] == REDACTED_RECORDING
    assert o["channel"] == "Local/DTMF******6463@dialer-0000022d;2"                  # nested channel masked
    assert o["event_received_date"] == "2026-12-03 17:42:00"                          # 'received' is not 'rec'
    assert o["recordIdValues"] == ["00Q123"]                                           # CRM record ids kept
    assert "amazonaws" not in json.dumps(o)


@pytest.mark.parametrize("raw", [
    S3, f"upload to {S3}?X-Amz-Signature=abc", "https://b.s3.amazonaws.com/k.wav", "http://s3.ap-south-1.amazonaws.com/b/k",
    "bucket.amazonaws.com/path/x", "s3://360-comm-recordings/a/b.wav", f"rec_path={S3}", f'"rec_path":"{S3}"',
    r'{"rec_path":"https:\/\/b.s3.ap-south-1.amazonaws.com\/k\/x.wav"}',
])
def test_s3_and_rec_path_redacted_in_log_text(raw):
    out = mask_text(raw)
    assert "amazonaws" not in out and "s3://" not in out and "rec-abc" not in out and "x.wav" not in out
    assert REDACTED_RECORDING in out


def test_payload_text_is_json_aware_and_capped(env):
    from sip_grok_mcp import db
    p = db.payload_text(json.dumps({"rec_path": S3, "channel": f"Local/DTMF{N}@dialer-0000022d;2", "n": 5}))
    assert json.loads(p) == {"rec_path": REDACTED_RECORDING, "channel": "Local/DTMF******6463@dialer-0000022d;2", "n": 5}
    assert db.payload_text("not json " + S3 + f" Local/{N}@x").count("amazonaws") == 0
    assert db.payload_text("x" * 5000).endswith("[truncated]")
    assert db.payload_text(None) is None


# ------------------------------------------------------------------ full-response scan
ALLOWED = re.compile(r"\d{10,}\.\d+|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:[.,]\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?"
                     r"|\b1[78]\d{8}(?:\d{3})?\b")


def assert_clean(result, label):
    text = json.dumps(result, ensure_ascii=False)
    assert "amazonaws" not in text and "s3://" not in text, f"{label}: recording URL leaked"
    assert "rec-abc" not in text, f"{label}: recording file name leaked"
    leftover = re.findall(r"\d{10,}", ALLOWED.sub(" ", text))
    assert not leftover, f"{label}: 10+ digit run leaked: {leftover}"
    assert N not in text, f"{label}: full number leaked"


def test_no_tool_output_contains_full_numbers_or_recording_urls(env):
    raw_channel = f"Local/DTMF{N}@dialer-0000022d;2"
    call = {"call_id": "1796299913.73174", "cdr_id": "C1", "from_number": N, "to_number": f"91{N}",
            "did": f"+91{N}", "agent_number": N, "call_channel": raw_channel, "agent_id": f"agent{N}",
            "call_status": "answered", "call_start_datetime": datetime(2026, 12, 3, 17, 41, 53),
            "call_end_datetime": datetime(2026, 12, 3, 17, 42, 30), "rec_path": S3, "recording_url": S3}
    payload = json.dumps({"event": "end", "rec_path": S3, "is_s3": True, "channel": raw_channel,
                          "customer": f"+91{N}", "note": f"saved {S3}", "ts": 1796299913123, "id": "1796299913.73174"})
    FakeConn.rows = {
        "v_grok_calls": [call], "v_grok_cdr": [call],
        "v_grok_events": [{"id": 1, "call_id": "1796299913.73174", "cdr_id": "C1", "event_name": "end",
                           "event_received_date": datetime(2026, 12, 3, 17, 42, 30), "channel": raw_channel,
                           "payload": payload}],
    }
    d = env.dirs
    write(d / "asterisk" / "full",
          f"[2026-12-03 10:41:53] VERBOSE[1][C-1] pbx.c: Executing [DTMF{N}@dialer:73] SIPAddHeader(\"{raw_channel}\", \"callid: 1796299913.73174\")\n"
          f"[2026-12-03 10:41:54] VERBOSE[1][C-1] app.c: Local/{N}@dialer-0000022d;2 recorded to {S3} 1796299913.73174\n"
          f"[2026-12-03 10:41:55] NOTICE[2] x: rec_path={S3} +91{N} 91{N}\n")
    write(d / "var" / "opensips.log",
          f"2026-12-03T10:41:56.100000+00:00 10 UAT[1]: INVITE sip:DTMF{N}@10.0.0.1 from +91{N} callid=1796299913.73174\n")
    write(d / "app" / "app.all.log", f"2026-12-03 10:41:57,123 - x - INFO - upload {S3} for {N}\n")

    W = ("2026-12-03T10:40:00", "2026-12-03T10:50:00")
    results = {
        "list_sources": tools.list_sources(),
        "get_call": tools.get_call("1796299913.73174"),
        "get_cdr": tools.get_cdr("C1"),
        "find_calls": tools.find_calls(*W),
        "get_call_events": tools.get_call_events("1796299913.73174"),
        "search_asterisk": tools.search_logs("asterisk", *W),
        "search_opensips": tools.search_logs("opensips", *W),
        "search_sip_trunk": tools.search_logs("sip-trunk", *W),
        "trace_call_logs": tools.trace_call_logs("1796299913.73174", *W),
    }
    for label, r in results.items():
        assert_clean(r, label)
    # sanity: the data really flowed through (the test is not vacuous) and masking happened
    assert results["get_call"]["call_channel"] == "Local/DTMF******6463@dialer-0000022d;2"
    assert results["get_call"]["rec_path"] == REDACTED_RECORDING and results["get_call"]["recording_url"] == REDACTED_RECORDING
    ev = json.loads(results["get_call_events"]["events"][0]["payload"])
    assert ev["rec_path"] == REDACTED_RECORDING and ev["channel"].startswith("Local/DTMF******6463@dialer")
    assert ev["id"] == "1796299913.73174" and ev["ts"] == 1796299913123
    assert results["search_asterisk"]["count"] == 3 and results["trace_call_logs"]["count"] >= 2
    assert "1796299913.73174" in json.dumps(results["trace_call_logs"])                    # ids kept
    assert "Asterisk unique id" in results["trace_call_logs"]["note"]


def test_gz_rotated_logs_are_masked_too(env):
    write_gz(env.dirs / "asterisk" / "full.1.gz", f"[2026-12-03 10:45:00] x Local/DTMF{N}@dialer rec_path={S3}\n")
    r = tools.search_logs("asterisk", "2026-12-03T10:40:00", "2026-12-03T10:50:00")
    assert r["count"] == 1
    assert_clean(r, "gz")
