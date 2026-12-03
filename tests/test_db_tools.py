import pytest
from mcp.server.fastmcp.exceptions import ToolError

from sip_grok_mcp import db, tools
from conftest import FakeConn

CALL = {"call_id": "1764747123.45", "from_number": "*********1234", "call_status": "answered",
        "call_start_datetime": __import__("datetime").datetime(2026, 12, 3, 10, 0, 0)}


def test_sql_constants_are_select_only_parameterised_limited():
    stmts = [db.SQL_GET_CALL, db.SQL_GET_CDR, db.SQL_EVENTS,
             db.SQL_FIND.format(number=db.SQL_FIND_NUMBER, status=db.SQL_FIND_STATUS)]
    for s in stmts:
        assert s.lstrip().upper().startswith("SELECT"), s
        assert ";" not in s and "%s" in s and "LIMIT" in s.upper()
        for bad in ("INSERT", "UPDATE", "DELETE", "DROP", "ALTER", "CREATE", "GRANT", "TRUNCATE", "INTO OUTFILE"):
            assert bad not in s.upper()


def test_every_executed_statement_is_setup_or_select(env):
    FakeConn.rows = {"v_grok_calls": [CALL]}
    tools.get_call("1764747123.45")
    sqls = [s for s, _ in FakeConn.log]
    assert sqls[0].startswith("SET SESSION max_statement_time")
    assert any(s == "START TRANSACTION READ ONLY" for s in sqls)
    after = sqls[sqls.index("START TRANSACTION READ ONLY") + 1:]
    assert after and all(s.upper().startswith("SELECT") for s in after)
    assert FakeConn.log[-1][1] == ("1764747123.45",)          # value travels as a parameter, not in the SQL
    assert "1764747123" not in FakeConn.log[-1][0]


def test_get_call_masks_and_serialises(env):
    FakeConn.rows = {"v_grok_calls": [{**CALL, "from_number": "9876501234", "password": "x"}]}
    r = tools.get_call("1764747123.45")
    assert r["from_number"] == "******1234" and r["call_start_datetime"] == "2026-12-03T10:00:00"
    assert r["password"] == "[REDACTED]"


def test_not_found_and_disabled(env):
    with pytest.raises(ToolError, match="not found"):
        tools.get_call("nope")
    env.enable_db = False
    with pytest.raises(ToolError, match="disabled"):
        tools.get_call("x")
    with pytest.raises(ToolError, match="disabled"):
        tools.find_calls("2026-12-03T10:00:00", "2026-12-03T11:00:00")


@pytest.mark.parametrize("bad", ["1' OR '1'='1", "a;DROP TABLE x", "a b", "", "x" * 129, "../../etc", None, 5])
def test_call_id_rejected(env, bad):
    with pytest.raises(ToolError):
        tools.get_call(bad)
    assert not FakeConn.log                                    # nothing reached the database


def test_find_calls_variants_and_limits(env):
    FakeConn.rows = {"v_grok_calls": [CALL]}
    r = tools.find_calls("2026-12-03T10:00:00", "2026-12-03T12:00:00", number_last4="1234", status="answered", limit=10)
    sql, params = FakeConn.log[-1]
    assert "from_last4 = %s" in sql and "call_status = %s" in sql
    assert params[2:] == ("1234", "1234", "answered", 10) and r["count"] == 1
    tools.find_calls("2026-12-03T10:00:00", "2026-12-03T12:00:00")
    assert "from_last4" not in FakeConn.log[-1][0] and FakeConn.log[-1][1][-1] == 50      # default limit 50


@pytest.mark.parametrize("kw", [
    dict(limit=51), dict(limit=0), dict(limit=True), dict(number_last4="12345"), dict(number_last4="12a4"),
    dict(status="x' OR 1=1 --"),
])
def test_find_calls_validation(env, kw):
    with pytest.raises(ToolError):
        tools.find_calls("2026-12-03T10:00:00", "2026-12-03T11:00:00", **kw)


def test_find_calls_window_max_24h_and_order(env):
    with pytest.raises(ToolError, match="too large"):
        tools.find_calls("2026-12-03T00:00:00", "2026-12-04T00:00:01")
    with pytest.raises(ToolError, match="after"):
        tools.find_calls("2026-12-03T10:00:00", "2026-12-03T09:00:00")
    with pytest.raises(ToolError):
        tools.find_calls("not-a-date", "2026-12-03T09:00:00")
    tools.find_calls("2026-12-03T00:00:00", "2026-12-04T00:00:00")          # exactly 24h is fine


def test_events_masked_capped_and_limited(env):
    FakeConn.rows = {"v_grok_events": [{"id": 1, "call_id": "c1", "event_name": "Hangup",
                                        "payload": '{"phone":"+919876501234","api_key":"abc","pad":"' + "x" * 5000 + '"}'}]}
    r = tools.get_call_events("c1", limit=5)
    p = r["events"][0]["payload"]
    assert "98765" not in p and "abc" not in p and p.endswith("[truncated]") and len(p) < 2100
    assert FakeConn.log[-1][1] == ("c1", 5)
    with pytest.raises(ToolError):
        tools.get_call_events("c1", limit=201)


def test_db_error_does_not_leak(env, monkeypatch):
    def boom():
        raise RuntimeError("Access denied for user 'grok_ro'@'localhost' (using password: YES) mysql.sock")
    monkeypatch.setattr(db, "connect", boom)
    with pytest.raises(ToolError) as e:
        tools.get_call("abc")
    assert str(e.value) == "database query failed"


def test_timeout_and_readonly_are_mandatory(env, monkeypatch):
    class NoRO(FakeConn):
        def execute(self, sql, params=None):
            if sql.startswith("START"):
                raise RuntimeError("nope")
            super().execute(sql, params)
    monkeypatch.setattr(db, "connect", lambda: NoRO())
    with pytest.raises(ToolError):
        tools.get_call("abc")
