"""Read-only database access. Every statement is a FIXED, parameterised SELECT against the
grok_views schema; session is READ ONLY with a statement timeout; LIMIT is always applied.
The DB user (grok_ro) additionally has SELECT on those views and nothing else."""
import json
import threading
from datetime import date, datetime
from decimal import Decimal

from .config import get_settings
from .masking import mask_obj, mask_text

_sem = threading.BoundedSemaphore(4)      # user cap is 5 connections (MAX_USER_CONNECTIONS)

# --- the complete list of statements this module may run ------------------------------
SQL_GET_CALL = "SELECT * FROM v_grok_calls WHERE call_id = %s ORDER BY call_start_datetime DESC LIMIT 1"
SQL_GET_CDR = "SELECT * FROM v_grok_cdr WHERE cdr_id = %s ORDER BY call_start_datetime DESC LIMIT 1"
SQL_EVENTS = ("SELECT id, call_id, cdr_id, event_name, call_direction, event_received_date, channel, payload "
              "FROM v_grok_events WHERE call_id = %s ORDER BY event_received_date, id LIMIT %s")
SQL_FIND = ("SELECT * FROM v_grok_calls WHERE call_start_datetime >= %s AND call_start_datetime < %s"
            "{number}{status} ORDER BY call_start_datetime DESC LIMIT %s")
SQL_FIND_NUMBER = " AND (from_last4 = %s OR to_last4 = %s)"
SQL_FIND_STATUS = " AND call_status = %s"
SESSION_SETUP = ("SET SESSION max_statement_time = {t}",          # MariaDB (seconds)
                 "SET SESSION MAX_EXECUTION_TIME = {ms}",         # MySQL (ms); one of the two applies
                 "START TRANSACTION READ ONLY")
PAYLOAD_MAX = 2000
# SIP Call-IDs look like "abc123@host:5070"; the e-mail masker would corrupt them, and they are ids, not secrets.
CALLID_COLUMNS = {"opensips_call_id", "sip_call_id"}
_CALLID_OK = __import__("re").compile(r"^[A-Za-z0-9._@:~+\-]{1,255}$")
RAW_COLUMNS = {"payload"}          # masked by payload_text() (JSON-aware); never returned raw


def _connect():
    import pymysql
    from pymysql.cursors import DictCursor
    s = get_settings()
    kw = dict(user=s.db_user, password=s.db_password, database=s.db_name, charset="utf8mb4",
              connect_timeout=5, read_timeout=s.db_timeout_s + 3, cursorclass=DictCursor, autocommit=False)
    if s.db_socket:
        kw["unix_socket"] = s.db_socket
    else:
        kw.update(host=s.db_host, port=s.db_port)
    return pymysql.connect(**kw)


connect = _connect   # tests replace this with a fake


def _connect_voip():
    """Separate, least-privilege connection for VoIPmonitor views (user grok_voip_ro, schema grok_voip_views)."""
    import pymysql
    from pymysql.cursors import DictCursor
    s = get_settings()
    kw = dict(user=s.voip_db_user, password=s.voip_db_password, database=s.voip_db_name, charset="utf8mb4",
              connect_timeout=5, read_timeout=s.db_timeout_s + 3, cursorclass=DictCursor, autocommit=False)
    if s.voip_db_socket:
        kw["unix_socket"] = s.voip_db_socket
    else:
        kw.update(host=s.voip_db_host, port=s.voip_db_port)
    return pymysql.connect(**kw)


connect_voip = _connect_voip   # tests replace this with a fake


def _jsonable(v):
    if isinstance(v, (datetime, date)):
        return v.isoformat()
    if isinstance(v, Decimal):
        return float(v)
    if isinstance(v, bytes):
        return v.decode("utf-8", "replace")
    return v


def query(sql: str, params: tuple, voip: bool = False) -> list[dict]:
    s = get_settings()
    with _sem:
        conn = (connect_voip if voip else connect)()
        try:
            cur = conn.cursor()
            ok = 0
            for stmt in SESSION_SETUP:
                try:
                    cur.execute(stmt.format(t=s.db_timeout_s, ms=s.db_timeout_s * 1000))
                    ok += 1
                except Exception:
                    if stmt.startswith("START"):
                        raise                   # read-only transaction is mandatory
            if ok < 2:
                raise RuntimeError("statement timeout could not be set")
            cur.execute(sql, params)
            rows = cur.fetchall()
            conn.rollback()
            out = []
            for r in rows:
                d = {k: _jsonable(v) for k, v in dict(r).items()}
                raw = {k: d.pop(k) for k in list(d) if k in RAW_COLUMNS}
                ids = {k: d.pop(k) for k in list(d) if k in CALLID_COLUMNS}
                d = mask_obj(d)
                d.update({k: payload_text(v) for k, v in raw.items()})   # fail-safe: always masked here
                d.update({k: (v if v is None or _CALLID_OK.match(str(v)) else mask_text(str(v)))
                          for k, v in ids.items()})
                out.append(d)
            return out
        finally:
            conn.close()


def payload_text(raw):
    """Webhook payload -> masked, capped text. JSON payloads are masked structurally (recording keys such as
    rec_path -> [REDACTED_RECORDING], phone keys, secret keys, nested "channel" fields), then the whole text
    is masked again (digit runs, S3 URLs, stringified JSON inside strings)."""
    if raw is None:
        return None
    s = str(raw)
    try:
        s = json.dumps(mask_obj(json.loads(s)), separators=(",", ":"), ensure_ascii=False)
    except (ValueError, TypeError):
        pass
    s = mask_text(s)
    return s if len(s) <= PAYLOAD_MAX else s[:PAYLOAD_MAX] + "...[truncated]"
