import asyncio
import json
import re
from pathlib import Path

import pytest
from mcp.server.fastmcp.exceptions import ToolError

from sip_grok_mcp import audit, logs, status, tools
from sip_grok_mcp.server import TOOL_NAMES, create_mcp
from conftest import read_audit, write

PKG = Path(__file__).resolve().parents[1] / "sip_grok_mcp"


def test_exactly_the_twelve_readonly_tools(env):
    names = [t.name for t in asyncio.run(create_mcp().list_tools())]
    assert sorted(names) == sorted(TOOL_NAMES) and len(names) == 12
    banned = re.compile(r"(write|update|delete|insert|drop|exec|run|shell|command|restart|stop|start|kill|send|"
                        r"set_|create|sql|query_db|read_file|open_file|cat)", re.I)
    assert not [n for n in names if banned.search(n)]


def test_no_tool_accepts_free_form_sql_command_or_path(env):
    for t in asyncio.run(create_mcp().list_tools()):
        for p in t.inputSchema.get("properties", {}):
            assert p not in {"sql", "command", "cmd", "path", "file", "filename", "shell", "args", "statement", "dir"}


def test_source_has_no_write_or_exec_primitives():
    src = {p.name: p.read_text() for p in PKG.glob("*.py")}
    for name, text in src.items():
        assert "shell=True" not in text and "os.system" not in text and "os.popen" not in text, name
        assert "eval(" not in text and "exec(" not in text.replace("cur.execute(", "").replace("execute(", ""), name
        if name != "audit.py":
            assert not re.search(r"open\([^)]*[\"'][wax]\+?b?[\"']", text), f"{name} opens a file for writing"
    for name, text in src.items():                                   # subprocess only in the two fixed-argv modules
        if "subprocess" in text:
            assert name in {"logs.py", "status.py"}
    assert 'argv = ["journalctl", "-u", unit,' in src["logs.py"]
    assert '["systemctl", "is-active", unit]' in src["status.py"]


def test_service_status_fixed_argv_and_no_control(env, monkeypatch):
    calls = []

    class R:
        stdout = "active\n"
    monkeypatch.setattr(status.subprocess, "run", lambda argv, **kw: (calls.append((argv, kw)), R())[1])
    write(env.dirs / "asterisk" / "full", "x\n")
    r = tools.service_status()["services"]
    assert {s["service"] for s in r} == {"asterisk", "opensips", "rtpengine", "sip-trunk"}
    assert all(a == ["systemctl", "is-active", a[2]] and kw["shell"] is False for a, kw in calls)
    assert {a[2] for a, _ in calls} == {"asterisk", "opensips", "ngcp-rtpengine-daemon"}   # units only from config
    ast = next(s for s in r if s["service"] == "asterisk")
    assert ast["process"] == "active" and ast["last_log_write"]
    assert next(s for s in r if s["service"] == "sip-trunk")["process"] == "not_systemd_managed"


def test_service_status_garbage_output_is_unknown(env, monkeypatch):
    class R:
        stdout = "rm -rf /\n"
    monkeypatch.setattr(status.subprocess, "run", lambda *a, **k: R())
    assert status.is_active("asterisk") == "unknown"


def test_list_sources(env):
    s = tools.list_sources()
    assert s["logs"]["services"] == ["asterisk", "opensips", "rtpengine", "sip-trunk"]
    assert s["database"]["views"] == ["v_grok_calls", "v_grok_cdr", "v_grok_events"]
    env.enable_db = False
    assert tools.list_sources()["database"] == {"enabled": False, "views": [], "find_calls_max_window_hours": 24}


def test_ticket_id_validation(env):
    from sip_grok_mcp import validation as v
    assert v.ticket("SIP-268") == "SIP-268" and v.ticket(None) is None
    for bad in ("SIP 268", "a;b", "x" * 33, "../x", 5):
        with pytest.raises(ToolError):
            v.ticket(bad)


def test_audit_line_for_tool_call(env):
    from sip_grok_mcp.server import _audited
    write(env.dirs / "asterisk" / "full", "[2026-12-03 10:05:00] hello\n")
    tok = audit.token_id.set("abcd1234")
    out = asyncio.run(_audited("search_logs", tools.search_logs)(
        service="asterisk", from_time="2026-12-03T10:00:00", to_time="2026-12-03T11:00:00",
        query="+919876501234", ticket_id="SIP-268"))
    audit.token_id.reset(tok)
    rec = read_audit(env)[-1]
    assert rec["tool"] == "search_logs" and rec["ticket_id"] == "SIP-268" and rec["result"] == "ok"
    assert rec["count"] == out["count"] == 0 and rec["token_id"] == "abcd1234" and "duration_ms" in rec
    assert "9876501234" not in json.dumps(rec) and "+91******1234" in json.dumps(rec)   # args masked


def test_audit_error_and_internal_errors_do_not_leak(env, monkeypatch):
    from sip_grok_mcp.server import _audited
    with pytest.raises(ToolError):
        asyncio.run(_audited("get_call", tools.get_call)(call_id="bad id", ticket_id="SIP-1"))
    assert read_audit(env)[-1]["result"].startswith("error: invalid call_id")

    def boom(**kw):
        raise RuntimeError("secret /etc/shadow SELECT * FROM x")
    with pytest.raises(ToolError) as e:
        asyncio.run(_audited("boom", boom)())
    assert str(e.value) == "internal error" and "shadow" not in read_audit(env)[-1]["result"]
    with pytest.raises(ToolError, match="ticket_id"):
        asyncio.run(_audited("get_call", tools.get_call)(call_id="x", ticket_id="bad ticket"))
