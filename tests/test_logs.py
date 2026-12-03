import os
import time

import pytest
from mcp.server.fastmcp.exceptions import ToolError

from sip_grok_mcp import logs, tools
from conftest import write, write_gz

W = ("2026-12-03T10:00:00", "2026-12-03T11:00:00")
AST = """[2026-12-03 09:59:59] VERBOSE[1] pbx.c: before window
[2026-12-03 10:05:00] VERBOSE[2][C-1] pbx.c: Dial from +919876501234 password=hunter2
[2026-12-03 10:06:00] NOTICE[3] chan.c: Authorization: Digest username="u", response="cafebabe"
continuation line without a timestamp for 08046001234
[2026-12-03 10:30:00] VERBOSE[4] pbx.c: call 1764747123.45 hangup
[2026-12-03 11:00:00] VERBOSE[5] pbx.c: at the end boundary (excluded)
"""


def seed(env):
    write(env.dirs / "asterisk" / "full", AST)
    return env


def lines(r):
    return [x["line"] for x in r["lines"]]


def test_window_filtering_and_masking(env):
    seed(env)
    r = tools.search_logs("asterisk", *W)
    out = "\n".join(lines(r))
    assert r["count"] == 4 and "before window" not in out and "end boundary" not in out
    assert "+91******1234" in out and "hunter2" not in out and "cafebabe" not in out
    assert "*******1234" in out                                  # continuation line phone masked
    assert r["lines"][0]["file"] == "full" and "/" not in r["lines"][0]["file"]


def test_query_is_matched_against_masked_text_no_oracle(env):
    seed(env)
    assert tools.search_logs("asterisk", *W, query="hunter2")["count"] == 0       # raw secret: no match
    assert tools.search_logs("asterisk", *W, query="9876501234")["count"] == 0    # raw phone: no match
    assert tools.search_logs("asterisk", *W, query="[REDACTED]")["count"] >= 1    # masked form matches
    assert tools.search_logs("asterisk", *W, query="HANGUP")["count"] == 1        # case-insensitive


def test_rotated_and_gz_files_and_old_files_skipped(env):
    d = env.dirs / "asterisk"
    write(d / "full", "[2026-12-03 10:40:00] current\n")
    write_gz(d / "full.1.gz", "[2026-12-03 10:10:00] rotated gz line\n")
    write(d / "full.2", "[2026-11-01 10:10:00] ancient\n", mtime=time.time() - 40 * 86400)
    out = lines(tools.search_logs("asterisk", *W))
    assert out == ["[2026-12-03 10:10:00] rotated gz line", "[2026-12-03 10:40:00] current"]


def test_symlink_escape_traversal_binary_subdir_rejected(env, tmp_path):
    d = env.dirs / "asterisk"
    secret = tmp_path / "outside.txt"
    secret.write_text("[2026-12-03 10:10:00] TOP SECRET outside the allowlist\n")
    os.symlink(secret, d / "full")                                  # allowed NAME but escapes the dir
    (d / "sub").mkdir()
    write(d / "sub" / "full", "[2026-12-03 10:10:00] in subdir\n")  # subdirs not traversed
    (d / "messages").write_bytes(b"\x00\x01\x02 binary [2026-12-03 10:10:00]\n")  # binary skipped
    write(d / "other.txt", "[2026-12-03 10:10:00] not matching include\n")
    r = tools.search_logs("asterisk", *W)
    assert r["count"] == 0 and r["lines"] == []


def test_symlink_inside_dir_to_sibling_still_must_stay_in_dir(env):
    d = env.dirs / "asterisk"
    write(d / "real", "[2026-12-03 10:10:00] x\n")
    os.symlink(d / "real", d / "full")                              # resolves to 'real', which doesn't match include
    # realpath dirname == dir, so it is read; but only if its resolved file is a plain file inside the dir
    assert tools.search_logs("asterisk", *W)["count"] == 1


def test_limits_lines_and_output_and_scan(env):
    big = "".join(f"[2026-12-03 10:{i // 60:02d}:{i % 60:02d}] line {i}\n" for i in range(3000))
    write(env.dirs / "asterisk" / "full", big)
    r = tools.search_logs("asterisk", "2026-12-03T10:00:00", "2026-12-03T11:00:00", limit=500)
    assert r["count"] == 500 and r["truncated"] == "line_limit"
    with pytest.raises(ToolError):
        tools.search_logs("asterisk", *W, limit=501)
    env.log_max_output_bytes = 2000
    assert tools.search_logs("asterisk", *W, limit=500)["truncated"] == "size_limit"
    env.log_max_output_bytes = 2 * 1024 * 1024
    env.log_max_scan_bytes = 500
    assert tools.search_logs("asterisk", *W)["truncated"] == "scan_limit"


def test_long_lines_are_capped(env):
    write(env.dirs / "asterisk" / "full", "[2026-12-03 10:10:00] " + "A" * 9000 + "\n")
    assert len(tools.search_logs("asterisk", *W)["lines"][0]["line"]) == env.log_max_line_chars


def test_window_validation(env):
    seed(env)
    with pytest.raises(ToolError, match="too large"):
        tools.search_logs("asterisk", "2026-12-03T10:00:00", "2026-12-03T12:00:01")
    tools.search_logs("asterisk", "2026-12-03T10:00:00", "2026-12-03T12:00:00")     # exactly 2h ok
    for f, t in [("x", "y"), (W[1], W[0]), ("2026-12-03T10:00:00", "2026-12-03T10:00:00")]:
        with pytest.raises(ToolError):
            tools.search_logs("asterisk", f, t)


def test_unknown_service_and_disabled_and_no_path_leak(env):
    with pytest.raises(ToolError) as e:
        tools.search_logs("../../etc/passwd", *W)
    assert "/etc" not in str(e.value) and str(env.dirs) not in str(e.value)
    for bad in ("", "mysql", "ASTERISK", "asterisk/../x"):
        with pytest.raises(ToolError):
            tools.search_logs(bad, *W)
    env.enable_logs = False
    with pytest.raises(ToolError, match="disabled"):
        tools.search_logs("asterisk", *W)
    assert tools.list_sources()["logs"]["services"] == []


def test_query_validation(env):
    seed(env)
    for q in ("x" * 101, "a\x00b", "a\nb"):
        with pytest.raises(ToolError):
            tools.search_logs("asterisk", *W, query=q)


def test_binary_search_on_large_file(env):
    n = 20000
    body = "".join(f"[2026-12-03 {i // 3600:02d}:{(i % 3600) // 60:02d}:{i % 60:02d}] filler line number {i} xxxxxxxxxxxxxxxx\n"
                   for i in range(n))
    write(env.dirs / "asterisk" / "full", body)
    assert os.path.getsize(env.dirs / "asterisk" / "full") > 4 * 65536
    r = tools.search_logs("asterisk", "2026-12-03T04:00:00", "2026-12-03T04:00:10")
    assert [x["ts"][11:19] for x in r["lines"]] == [f"04:00:{s:02d}" for s in range(10)]
    assert r["scanned_bytes"] < os.path.getsize(env.dirs / "asterisk" / "full") / 2      # did not read from the start


def test_opensips_iso_and_app_formats(env):
    write(env.dirs / "var" / "opensips.log",
          "2026-12-03T10:10:00.123456+00:00 10 UAT_360[1]: REGISTER sip:bob@example.com callid=abc123\n"
          "2026-12-03T12:10:00.000000+00:00 10 UAT_360[1]: outside window\n")
    write(env.dirs / "app" / "app.all.log", "2026-12-03 10:20:00,333 - request_logger - INFO - GET /x token=abc\n")
    write(env.dirs / "app" / "client_auth.log", "2026-12-03 10:20:00,333 - SECRET excluded file\n")
    o = tools.search_logs("opensips", *W)
    assert o["count"] == 1 and "b***@example.com" in o["lines"][0]["line"]
    a = tools.search_logs("sip-trunk", *W)
    assert a["count"] == 1 and "token=[REDACTED]" in a["lines"][0]["line"] and a["lines"][0]["file"] == "app.all.log"


def test_journal_uses_fixed_argv_no_shell(env, monkeypatch):
    seen = {}

    class P:
        def __init__(self, argv, **kw):
            seen["argv"], seen["kw"] = argv, kw
            self.stdout = iter([b"2026-12-03T10:10:00+0000 host rtpengine[1]: WARNING: call from +919876501234\n"])
        def kill(self): pass
        def wait(self): pass
    monkeypatch.setattr(logs.subprocess, "Popen", P)
    r = tools.search_logs("rtpengine", *W)
    assert r["count"] == 1 and "+91******1234" in r["lines"][0]["line"]
    assert seen["argv"][:3] == ["journalctl", "-u", "ngcp-rtpengine-daemon"] and seen["kw"]["shell"] is False
    assert all(isinstance(a, str) for a in seen["argv"])


def test_trace_call_logs_raw_match_masked_output(env):
    write(env.dirs / "asterisk" / "full",
          "[2026-12-03 10:05:00] VERBOSE: uniqueid 1764747123.45 Dial +919876501234\n[2026-12-03 10:06:00] other call\n")
    write(env.dirs / "var" / "opensips.log",
          "2026-12-03T10:05:01+00:00 10 UAT[1]: INVITE callid=5fo2nd52en3avfvaaj2460@10.54.163.122 from sip:+919876501234@x\n")
    r = tools.trace_call_logs("5fo2nd52en3avfvaaj2460@10.54.163.122", *W)
    assert r["count"] == 1 and r["services"]["opensips"]["count"] == 1 and "+91******1234" in r["lines"][0]["line"]
    assert r["lines"][0]["service"] == "opensips"
    r2 = tools.trace_call_logs("1764747123.45", *W)
    assert r2["count"] == 1 and r2["lines"][0]["service"] == "asterisk"


def test_trace_rejects_phone_like_id_and_half_window(env):
    with pytest.raises(ToolError, match="phone"):
        tools.trace_call_logs("919876501234", *W)
    with pytest.raises(ToolError):                       # '+' is not even a valid call-id character
        tools.trace_call_logs("+919876501234", *W)
    with pytest.raises(ToolError):
        tools.trace_call_logs("abc", W[0], None)
