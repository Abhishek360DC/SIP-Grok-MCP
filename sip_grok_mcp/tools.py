"""Tool implementations (sync, validated, read-only). Registered by server.py."""
import re
from datetime import timedelta
from zoneinfo import ZoneInfo

from . import db, logs, status as status_mod, validation as v, voip
from .config import get_settings

VIEWS = ["v_grok_calls", "v_grok_cdr", "v_grok_events"]
_PHONE_LIKE = re.compile(r"^\+?\d{8,}$")
_ASTERISK_ID = re.compile(r"^\d{9,}\.\d+$")


def _need_db():
    if not get_settings().enable_db:
        v.fail("database access is disabled")


def _q(sql, params):
    try:
        return db.query(sql, params)
    except Exception:
        v.fail("database query failed")


def list_sources() -> dict:
    s = get_settings()
    return {
        "logs": {"enabled": s.enable_logs, "services": logs.enabled_services(),
                 "max_window_hours": s.log_max_window_s // 3600, "max_lines": s.log_max_lines},
        "database": {"enabled": s.enable_db, "views": VIEWS if s.enable_db else [],
                     "find_calls_max_window_hours": s.calls_max_window_s // 3600},
        "voipmonitor": voip.list_info(),
        "time_format": f"ISO-8601; times without an offset are read as {s.log_tz}",
    }


def get_call(call_id: str) -> dict:
    _need_db()
    rows = _q(db.SQL_GET_CALL, (v.call_id(call_id),))
    if not rows:
        v.fail("call not found")
    return rows[0]


def get_cdr(cdr_id: str) -> dict:
    _need_db()
    rows = _q(db.SQL_GET_CDR, (v.cdr_id(cdr_id),))
    if not rows:
        v.fail("cdr not found")
    return rows[0]


def find_calls(from_time: str, to_time: str, number_last4=None, status=None, limit=None) -> dict:
    _need_db()
    s = get_settings()
    frm, to = v.window(from_time, to_time, s.calls_max_window_s)
    n, st, lim = v.last4(number_last4), v.status(status), v.limit(limit, 50, 50)
    params = [v.to_naive(frm), v.to_naive(to)]
    sql = db.SQL_FIND.format(number=db.SQL_FIND_NUMBER if n else "", status=db.SQL_FIND_STATUS if st else "")
    if n:
        params += [n, n]
    if st:
        params.append(st)
    params.append(lim)
    rows = _q(sql, tuple(params))
    return {"count": len(rows), "calls": rows}


def get_call_events(call_id: str, limit=None) -> dict:
    _need_db()
    rows = _q(db.SQL_EVENTS, (v.call_id(call_id), v.limit(limit, 200, 200)))
    for r in rows:
        r["payload"] = db.payload_text(r.get("payload"))      # idempotent
    return {"count": len(rows), "events": rows}


def search_logs(service: str, from_time: str, to_time: str, query=None, limit=None) -> dict:
    s = get_settings()
    if not s.enable_logs:
        v.fail("log access is disabled")
    frm, to = v.window(from_time, to_time, s.log_max_window_s)
    return logs.search(service, frm, to, v.query_text(query), v.limit(limit, 200, s.log_max_lines))


def _trace_window(call_id, from_time, to_time):
    s = get_settings()
    if bool(from_time) != bool(to_time):
        v.fail("give both from_time and to_time, or neither")
    if from_time:
        return v.window(from_time, to_time, s.log_max_window_s)
    if s.enable_db:                                   # derive from the call's own times
        try:
            rows = db.query(db.SQL_GET_CALL, (call_id,))
        except Exception:
            rows = []
        if rows and rows[0].get("call_start_datetime"):
            from datetime import datetime
            tz = ZoneInfo(s.log_tz)
            start = datetime.fromisoformat(rows[0]["call_start_datetime"]).replace(tzinfo=tz)
            end_raw = rows[0].get("call_end_datetime")
            end = datetime.fromisoformat(end_raw).replace(tzinfo=tz) if end_raw else start + timedelta(minutes=10)
            frm, to = start - timedelta(minutes=2), end + timedelta(minutes=2)
            if (to - frm).total_seconds() > s.log_max_window_s:
                to = frm + timedelta(seconds=s.log_max_window_s)
            return frm, to
    to = v.now_utc()
    return to - timedelta(seconds=s.log_max_window_s), to


def trace_call_logs(call_id: str, from_time=None, to_time=None) -> dict:
    s = get_settings()
    if not s.enable_logs:
        v.fail("log access is disabled")
    cid = v.call_id(call_id)
    if _PHONE_LIKE.match(cid):
        v.fail("call_id looks like a phone number; use the SIP Call-ID or Asterisk unique id")
    frm, to = _trace_window(cid, from_time, to_time)
    merged, summary = [], {}
    for svc in ("asterisk", "opensips", "rtpengine"):
        if svc not in s.log_sources:
            continue
        r = logs.search(svc, frm, to, cid, 150, raw_query=True)
        summary[svc] = {"count": r["count"], "truncated": r["truncated"]}
        merged += [{"service": svc, **ln} for ln in r["lines"]]
    merged.sort(key=lambda d: d["ts"])
    out = {"call_id": cid, "from": frm.isoformat(), "to": to.isoformat(),
           "count": len(merged), "services": summary, "lines": merged}
    if _ASTERISK_ID.match(cid):
        out["note"] = ("This is an Asterisk unique id: OpenSIPS and rtpengine log the SIP Call-ID instead, so "
                       "0 lines there is expected. rtpengine also logs warnings only (log-level 4).")
    return out


def service_status() -> dict:
    services = status_mod.service_status()
    s = get_settings()
    if s.enable_voipmonitor:                       # VoIPmonitor: systemd state + newest CDR (read-only)
        services.append({"service": "voipmonitor", "process": status_mod.is_active(s.voip_unit),
                         "last_cdr_time": voip.last_cdr_time()})
    return {"services": services}
