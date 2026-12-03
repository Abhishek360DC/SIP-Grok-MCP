"""VoIPmonitor read-only tools: kill switch, masking, limits, SQL safety, full-response scan."""
import asyncio
import json
import re
from datetime import datetime

import pytest
from mcp.server.fastmcp.exceptions import ToolError

from sip_grok_mcp import db, status, tools, voip
from sip_grok_mcp.server import TOOL_NAMES, create_mcp
from conftest import FakeConn

N = "9876506463"
CALLID = "737ca2884d0769993bf983a7701e0133@10.54.163.122:5070"      # Asterisk-side Call-ID shape (from dev)
S3 = "https://360-comm-recordings.s3.ap-south-1.amazonaws.com/2026/12/03/x.wav"
W = ("2026-12-03T17:00:00", "2026-12-03T18:00:00")

CDR = {"id": 261569, "calldate": datetime(2026, 12, 3, 17, 41, 58, 684000), "callend": datetime(2026, 12, 3, 17, 42, 23),
       "duration": 24.584, "connect_duration": 24.5, "progress_time": 1.2, "first_rtp_time": 1.4, "post_bye_delay": 0.1,
       "caller": N, "called": "+91" + N, "caller_last4": "6463", "called_last4": "6463",
       "sip_src": "10.54.163.122", "sip_dst": "public", "sip_dst_port": 5060, "whohanged": "callee", "bye": 1,
       "last_sip_response_num": 200, "last_sip_response": "OK", "reason_sip_cause": 200, "reason_sip_text": "Call completed",
       "reason_q850_cause": 16, "reason_q850_text": "Normal call clearing", "a_payload": 0, "b_payload": 8,
       "mos_min": 4.4, "a_mos_min": 4.4, "b_mos_min": 4.4, "a_mos_f1": 4.4, "a_mos_f2": 4.3, "a_mos_adapt": 4.4,
       "b_mos_f1": 4.4, "b_mos_f2": 4.3, "b_mos_adapt": 4.4, "a_avgjitter": 2.5, "b_avgjitter": 1.0, "a_maxjitter": 9,
       "b_maxjitter": 5, "a_received": 1200, "b_received": 1190, "a_lost": 0, "b_lost": 2, "a_loss_pct": 0.0,
       "b_loss_pct": 0.17, "loss_pct": 0.1, "a_avgdelay_ms": 12.0, "b_avgdelay_ms": 8.0, "a_rtcp_loss": 0,
       "b_rtcp_loss": 0, "a_rtcp_maxjitter": 3, "b_rtcp_maxjitter": 2, "a_rtcp_avgjitter": 1.0, "b_rtcp_avgjitter": 1.0,
       "a_rtcp_avgrtd_ms": 20.0, "b_rtcp_avgrtd_ms": 22.0, "a_last_rtp_from_end": 0.1, "b_last_rtp_from_end": 0.1,
       "a_rtp_src": "10.134.0.2", "b_rtp_src": "public", "response_time_100": 4, "response_time_xxx": 900,
       "max_retransmission_invite": 0, "id_sensor": 1}
NEXT = {"cdr_id": 261569, "calldate": CDR["calldate"], "sip_call_id": CALLID, "match_header": None}
RTP = [{"cdr_id": 261569, "stream_index": 0, "src": "10.134.0.2", "src_port": 20010, "dst": "public", "dst_port": 31466,
        "received": 1200, "loss": 0, "first_time": 1.4, "payload_type": 0, "max_jitter_ms": 9.0, "duration": 24.0}]


@pytest.fixture()
def vm(env):
    env.enable_voipmonitor = True
    FakeConn.rows = {
        "v_voip_cdr_next n JOIN": [{**CDR, "sip_call_id": CALLID}],
        "FROM v_voip_cdr c": [{**CDR, "sip_call_id": CALLID}],
        "FROM v_voip_cdr WHERE id": [CDR],
        "FROM v_voip_cdr_next WHERE": [NEXT],
        "FROM v_voip_cdr_rtp": RTP,
        "FROM v_voip_sip_history": [
            {"cdr_id": 261569, "calldate": CDR["calldate"], "time": 0, "request": "INVITE", "response": None, "response_num": None},
            {"cdr_id": 261569, "calldate": CDR["calldate"], "time": 85000, "request": None, "response": "Trying", "response_num": 100},
            {"cdr_id": 261569, "calldate": CDR["calldate"], "time": 1200000, "request": None, "response": "OK", "response_num": 200},
            {"cdr_id": 261569, "calldate": CDR["calldate"], "time": 24584000, "request": "BYE", "response": None, "response_num": None}],
        "FROM v_voip_sensors": [{"id_sensor": 1, "name": "sip-dev", "interface": "eth0", "timezone_name": "Asia/Kolkata", "disabled": 0}],
        "GROUP BY id_sensor": [{"id_sensor": 1, "last_cdr": datetime(2026, 12, 3, 22, 30), "cdrs_7d": 5000}],
        "FROM v_voip_sensor_log": [
            {"time": datetime(2026, 12, 3, 21, 0), "id_sensor": 1, "type": "warning", "subject": "swap", "message":
             f"swap in use; contact +91{N} api_key=abc123 {S3} Authorization: Digest response=\"cafebabe\"" + "x" * 900}],
        "MAX(calldate) AS newest": [{"newest": datetime(2026, 12, 3, 22, 30)}],
    }
    return env


# ------------------------------------------------------------------ registry / switch
def test_four_new_tools_registered_and_none_is_write_download_or_confirm(vm):
    names = [t.name for t in asyncio.run(create_mcp().list_tools())]
    new = {"voip_find_call", "voip_call_quality", "voip_sip_flow", "voip_sensor_status"}
    assert new <= set(names) and set(names) == set(TOOL_NAMES) and len(names) == 12
    banned = re.compile(r"(write|update|delete|insert|drop|exec|shell|restart|stop|start|kill|send|confirm|download|"
                        r"pcap|audio|record|upload|set_|create)", re.I)
    assert not [n for n in new if banned.search(n)]
    for t in asyncio.run(create_mcp().list_tools()):
        if t.name in new:
            assert not set(t.inputSchema.get("properties", {})) & {"sql", "path", "file", "url", "command", "pcap"}


def test_kill_switch_off_disables_every_voip_tool(env):
    assert env.enable_voipmonitor is False                      # off by default
    for fn, args in [(voip.voip_find_call, dict(sip_call_id=CALLID)), (voip.voip_call_quality, dict(cdr_id=1)),
                     (voip.voip_sip_flow, dict(cdr_id=1)), (voip.voip_sensor_status, {})]:
        with pytest.raises(ToolError, match="disabled"):
            fn(**args)
    assert not FakeConn.log and not FakeConn.conns               # nothing reached the database
    assert tools.list_sources()["voipmonitor"] == {"enabled": False, "views": [], "tools": []}
    assert all(s["service"] != "voipmonitor" for s in tools.service_status()["services"])


def test_list_sources_and_service_status_when_on(vm, monkeypatch):
    ls = tools.list_sources()["voipmonitor"]
    assert ls["enabled"] and "v_voip_cdr" in ls["views"] and "voip_sip_flow" in ls["tools"]
    monkeypatch.setattr(status.subprocess, "run", lambda *a, **k: type("R", (), {"stdout": "active\n"})())
    svc = next(s for s in tools.service_status()["services"] if s["service"] == "voipmonitor")
    assert svc["process"] == "active" and svc["last_cdr_time"].startswith("2026-12-03T22:30")


# ------------------------------------------------------------------ voip_find_call
def test_find_by_sip_call_id_keeps_the_call_id_intact_and_masks_numbers(vm):
    r = voip.voip_find_call(sip_call_id=CALLID)
    sql, params = [x for x in FakeConn.log if "v_voip_cdr_next n" in x[0]][-1]
    assert params == (CALLID, 10) and "%s" in sql and CALLID not in sql        # parameterised
    c = r["calls"][0]
    assert c["sip_call_id"] == CALLID                       # NOT turned into b***@host by the e-mail masker
    assert c["last_sip_response"] == "200 OK" and c["mos"]["min"] == 4.4 and c["id"] == 261569
    assert "caller" not in c or N not in json.dumps(c)


def test_find_by_window_and_last4(vm):
    r = voip.voip_find_call(from_time=W[0], to_time=W[1], number_last4="6463", limit=5)
    sql, params = [x for x in FakeConn.log if "FROM v_voip_cdr c" in x[0]][-1]
    assert "c.caller_last4 = %s" in sql and params[2:] == ("6463", "6463", 5) and r["count"] == 1


@pytest.mark.parametrize("kw", [
    dict(), dict(from_time=W[0]), dict(to_time=W[1]), dict(sip_call_id="a b"), dict(sip_call_id="x';DROP TABLE cdr;--"),
    dict(sip_call_id="a" * 256), dict(sip_call_id=CALLID, limit=21), dict(sip_call_id=CALLID, limit=0),
    dict(sip_call_id=CALLID, limit=True), dict(from_time=W[0], to_time=W[1], number_last4="12345"),
    dict(from_time="2026-12-03T00:00:00", to_time="2026-12-04T00:00:01"), dict(from_time=W[1], to_time=W[0]),
])
def test_find_validation(vm, kw):
    with pytest.raises(ToolError):
        voip.voip_find_call(**kw)
    assert not FakeConn.log


def test_find_window_exactly_24h_is_ok(vm):
    assert voip.voip_find_call(from_time="2026-12-03T00:00:00", to_time="2026-12-04T00:00:00")["count"] == 1


# ------------------------------------------------------------------ voip_call_quality
def test_call_quality_structure_and_codecs(vm):
    q = voip.voip_call_quality(261569)
    assert q["sip_call_id"] == CALLID and q["rtp_stream_count"] == 1 and q["rtp_streams"][0]["codec"] == "PCMU"
    assert q["caller_side"]["codec"] == "PCMU" and q["callee_side"]["codec"] == "PCMA"
    assert q["caller_side"]["mos_f1"] == 4.4 and q["callee_side"]["packets_lost"] == 2
    assert q["who_hung_up"] == "callee" and q["last_sip_response"] == "200 OK" and q["flags"] == []
    assert q["sip_endpoints"]["destination_ip"] == "public"                      # public IPs stay hidden
    assert FakeConn.conns and set(FakeConn.conns) == {"voip"}                    # only the VoIP profile was used


def test_call_quality_flags(vm):
    bad = {**CDR, "mos_min": 2.1, "b_loss_pct": 4.0, "a_avgjitter": 55.0, "a_last_rtp_from_end": 9.0,
           "max_retransmission_invite": 3}
    FakeConn.rows["FROM v_voip_cdr WHERE id"] = [bad]
    FakeConn.rows["FROM v_voip_cdr_rtp"] = []
    f = " ".join(voip.voip_call_quality(261569)["flags"])
    for needle in ("low_mos", "packet_loss_b", "high_jitter_a", "rtp_stopped_before_end_a", "invite_retransmissions",
                   "answered_but_no_rtp_stream"):
        assert needle in f


@pytest.mark.parametrize("bad", [0, -5, True, "1;DROP", "abc", 2**64, None, 1.5, ""])
def test_cdr_id_validation(vm, bad):
    for fn in (voip.voip_call_quality, voip.voip_sip_flow):
        with pytest.raises(ToolError):
            fn(bad)
    assert not FakeConn.log


def test_not_found(vm):
    FakeConn.rows["FROM v_voip_cdr WHERE id"] = []
    with pytest.raises(ToolError, match="not found"):
        voip.voip_call_quality("261569")                # digit strings are accepted


def test_db_error_does_not_leak(vm, monkeypatch):
    def boom():
        raise RuntimeError("Access denied for user 'grok_voip_ro'@'localhost' (using password: YES)")
    monkeypatch.setattr(db, "connect_voip", boom)
    with pytest.raises(ToolError) as e:
        voip.voip_call_quality(1)
    assert str(e.value) == "voipmonitor query failed"


# ------------------------------------------------------------------ voip_sip_flow
def test_sip_flow_ladder_and_no_raw_time(vm):
    f = voip.voip_sip_flow(261569)
    assert [s["message"] for s in f["steps"]] == ["INVITE", "100 Trying", "200 OK", "BYE"]
    assert [s["t_ms"] for s in f["steps"]] == [0, 85, 1200, 24584]
    assert [s["type"] for s in f["steps"]] == ["request", "response", "response", "request"]
    assert f["sip_call_id"] == CALLID and f["available"] and "headers" in f["note"]
    assert "time" not in json.dumps(f["steps"]).replace("t_ms", "")


def test_sip_flow_epoch_microsecond_times_become_offsets(vm):
    base = CDR["calldate"].replace(tzinfo=voip._tz()).timestamp()
    FakeConn.rows["FROM v_voip_sip_history"] = [
        {"cdr_id": 1, "calldate": CDR["calldate"], "time": int((base + 1.5) * 1e6), "request": "INVITE", "response": None, "response_num": None}]
    assert voip.voip_sip_flow(261569)["steps"][0]["t_ms"] == 1500


def test_sip_flow_empty_history_says_so(vm):
    FakeConn.rows["FROM v_voip_sip_history"] = []
    f = voip.voip_sip_flow(261569)
    assert f["available"] is False and f["count"] == 0 and "No SIP history" in f["note"]


# ------------------------------------------------------------------ voip_sensor_status
def test_sensor_status_merges_activity_and_masks_log(vm):
    r = voip.voip_sensor_status(limit=5)
    assert r["sensors"][0]["last_cdr"].startswith("2026-12-03T22:30") and r["sensors"][0]["cdrs_last_7d"] == 5000
    msg = r["recent_log"][0]["message"]
    assert "[REDACTED]" in msg and "+91******6463" in msg and N not in msg and "abc123" not in msg
    assert "amazonaws" not in msg and "cafebabe" not in msg and len(msg) <= voip.MSG_MAX
    assert "host" not in json.dumps(r["sensors"][0]) and "remote_mysql" not in json.dumps(r)
    with pytest.raises(ToolError):
        voip.voip_sensor_status(limit=21)


# ------------------------------------------------------------------ SQL safety
def test_voip_sql_is_select_only_parameterised_limited_and_view_only():
    stmts = [voip.SQL_FIND_BY_CALLID, voip.SQL_FIND_WINDOW.format(number=voip.SQL_FIND_NUMBER), voip.SQL_CDR,
             voip.SQL_NEXT, voip.SQL_RTP, voip.SQL_SIPHIST, voip.SQL_SENSORS, voip.SQL_LAST_CDR, voip.SQL_SENSOR_LOG,
             voip.SQL_NEWEST_CDR]
    for s in stmts:
        assert s.lstrip().upper().startswith("SELECT") and ";" not in s and "%s" in s
        for bad in ("INSERT", "UPDATE", "DELETE", "DROP", "ALTER", "CREATE", "GRANT", "TRUNCATE", "OUTFILE", "LOAD_FILE"):
            assert bad not in s.upper()
        assert "voipmonitor." not in s and "FROM v_voip_" in s            # only the masked views, never base tables
        assert "LIMIT" in s.upper() or s is voip.SQL_NEWEST_CDR or s is voip.SQL_CDR or s is voip.SQL_NEXT


def test_every_voip_statement_executed_is_setup_or_select(vm):
    voip.voip_call_quality(261569)
    sqls = [s for s, _ in FakeConn.log]
    assert sqls[0].startswith("SET SESSION max_statement_time") and "START TRANSACTION READ ONLY" in sqls
    setup = ("SET SESSION max_statement_time", "SET SESSION MAX_EXECUTION_TIME", "START TRANSACTION READ ONLY")
    others = [s for s in sqls if not s.startswith(setup)]
    assert others and all(s.upper().startswith("SELECT") for s in others)       # nothing but SELECTs besides session setup
    assert sum(s == "START TRANSACTION READ ONLY" for s in sqls) == len(others)   # every query ran in a read-only transaction


def test_view_sql_file_never_exposes_secrets_or_writes():
    from pathlib import Path
    sql = (Path(__file__).resolve().parents[1] / "sql" / "voip_001_views.sql").read_text()
    code = "\n".join(l for l in sql.splitlines() if not l.strip().startswith("--"))
    assert "remote_mysql" not in code and "auto_upgrade_email" not in code and "confirmed" not in code
    assert re.findall(r"(?i)\b(insert|update|delete|drop|alter|truncate)\b", code) == []
    assert code.count("CREATE OR REPLACE SQL SECURITY DEFINER VIEW grok_voip_views.") == 6
    user = (Path(__file__).resolve().parents[1] / "sql" / "voip_000_user.sql").read_text()
    assert "MAX_USER_CONNECTIONS 3" in user and "GRANT SELECT ON grok_voip_views.*" in user
    assert "'localhost'" in user and "%" not in user.replace("%", "", 0).split("IDENTIFIED")[0]


# ------------------------------------------------------------------ cross-link + full-response scan
def test_get_call_returns_opensips_call_id_unmangled(vm):
    FakeConn.rows["v_grok_calls"] = [{"call_id": "1796299913.73174", "cdr_id": "C1", "from_number": "******6463",
                                      "opensips_call_id": CALLID, "tid": "tid-123",
                                      "call_start_datetime": datetime(2026, 12, 3, 17, 41, 53)}]
    r = tools.get_call("1796299913.73174")
    assert r["opensips_call_id"] == CALLID and r["tid"] == "tid-123"
    # an id that is not Call-ID-shaped is masked instead of passed through
    FakeConn.rows["v_grok_calls"][0]["opensips_call_id"] = "a b c " + N
    assert N not in tools.get_call("1796299913.73174")["opensips_call_id"]


ALLOWED = re.compile(r"\d{10,}\.\d+|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:[.,]\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?"
                     r"|\b1[78]\d{8}(?:\d{3})?\b")


def test_full_response_scan_no_numbers_urls_pcap_or_audio(vm):
    FakeConn.rows["FROM v_voip_sip_history"][0]["request"] = "INVITE sip:+91" + N + "@x"
    outs = {"find_id": voip.voip_find_call(sip_call_id=CALLID), "find_win": voip.voip_find_call(from_time=W[0], to_time=W[1]),
            "quality": voip.voip_call_quality(261569), "flow": voip.voip_sip_flow(261569),
            "sensors": voip.voip_sensor_status(), "list": tools.list_sources(), "svc": {"v": voip.last_cdr_time()}}
    for label, r in outs.items():
        text = json.dumps(r, default=str)
        left = re.findall(r"\d{10,}", ALLOWED.sub(" ", text))
        assert not left, f"{label}: 10+ digit run leaked {left}"
        assert N not in text, f"{label}: full number leaked"
        assert "amazonaws" not in text and "s3://" not in text and ".wav" not in text and ".pcap" not in text.lower()
        assert "\\x00" not in text and "\x00" not in text
    assert CALLID in json.dumps(outs["quality"])                                  # ids/timestamps survive


def test_response_text_is_not_duplicated():
    assert voip._resp(200, "200 OK") == "200 OK" and voip._resp(200, "OK") == "200 OK"
    assert voip._resp(480, "480 Temporarily not available") == "480 Temporarily not available"
    assert voip._resp(0, None) == "none" and voip._resp(None, None) == "none" and voip._resp(486, None) == "486"


def test_find_call_does_not_double_the_response_number(vm):
    FakeConn.rows["v_voip_cdr_next n JOIN"] = [{**CDR, "last_sip_response": "200 OK", "sip_call_id": CALLID}]
    assert voip.voip_find_call(sip_call_id=CALLID)["calls"][0]["last_sip_response"] == "200 OK"


def test_sensor_status_falls_back_to_cdr_activity_when_sensors_table_is_empty(vm):
    FakeConn.rows["FROM v_voip_sensors"] = []
    r = voip.voip_sensor_status()
    assert r["count"] == 1 and r["sensors"][0]["id_sensor"] == 1 and r["sensors"][0]["cdrs_last_7d"] == 5000
    assert r["sensors"][0]["last_cdr"].startswith("2026-12-03T22:30") and "local sensor" in r["sensors"][0]["note"]
