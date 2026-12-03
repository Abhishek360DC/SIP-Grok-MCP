"""Read-only VoIPmonitor tools. Data comes ONLY from the masked views in schema grok_voip_views
(user grok_voip_ro, SELECT only). The VoIPmonitor web UI (port 8090) is never contacted; no PCAP/audio is read.

Every statement below is FIXED and parameterised; session is READ ONLY with a statement timeout (db.query).
"""
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

from . import db, validation as v
from .config import get_settings
from .masking import mask_obj, mask_text

VIEWS = ["v_voip_cdr", "v_voip_cdr_next", "v_voip_cdr_rtp", "v_voip_sip_history", "v_voip_sensors", "v_voip_sensor_log"]
TOOLS = ["voip_find_call", "voip_call_quality", "voip_sip_flow", "voip_sensor_status"]

# --- the complete list of statements this module may run (all against grok_voip_views) -------------------
_FIND_COLS = ("c.id, c.calldate, c.duration, c.connect_duration, c.last_sip_response_num, c.last_sip_response, "
              "c.mos_min, c.a_mos_min, c.b_mos_min, c.id_sensor")
SQL_FIND_BY_CALLID = ("SELECT " + _FIND_COLS + ", n.sip_call_id FROM v_voip_cdr_next n "
                      "JOIN v_voip_cdr c ON c.id = n.cdr_id AND c.calldate = n.calldate "
                      "WHERE n.sip_call_id = %s ORDER BY c.calldate DESC LIMIT %s")
SQL_FIND_WINDOW = ("SELECT " + _FIND_COLS + ", n.sip_call_id FROM v_voip_cdr c "
                   "LEFT JOIN v_voip_cdr_next n ON n.cdr_id = c.id AND n.calldate = c.calldate "
                   "WHERE c.calldate >= %s AND c.calldate < %s{number} ORDER BY c.calldate DESC LIMIT %s")
SQL_FIND_NUMBER = " AND (c.caller_last4 = %s OR c.called_last4 = %s)"
SQL_CDR = "SELECT * FROM v_voip_cdr WHERE id = %s ORDER BY calldate DESC LIMIT 1"
SQL_NEXT = "SELECT cdr_id, calldate, sip_call_id, match_header FROM v_voip_cdr_next WHERE cdr_id = %s LIMIT 1"
SQL_RTP = "SELECT * FROM v_voip_cdr_rtp WHERE cdr_id = %s ORDER BY first_time LIMIT %s"
SQL_SIPHIST = ("SELECT cdr_id, calldate, `time`, request, response, response_num FROM v_voip_sip_history "
               "WHERE cdr_id = %s ORDER BY `time` LIMIT %s")
SQL_SENSORS = "SELECT id_sensor, name, interface, timezone_name, disabled FROM v_voip_sensors ORDER BY id_sensor LIMIT %s"
SQL_LAST_CDR = ("SELECT id_sensor, MAX(calldate) AS last_cdr, COUNT(*) AS cdrs_7d FROM v_voip_cdr "
                "WHERE calldate >= %s GROUP BY id_sensor LIMIT %s")
SQL_SENSOR_LOG = ("SELECT `time`, id_sensor, `type`, subject, message FROM v_voip_sensor_log "
                  "ORDER BY `time` DESC LIMIT %s")
SQL_NEWEST_CDR = "SELECT MAX(calldate) AS newest FROM v_voip_cdr WHERE calldate >= %s"

PAYLOAD_NAMES = {0: "PCMU", 3: "GSM", 4: "G723", 8: "PCMA", 9: "G722", 13: "CN", 18: "G729", 96: "dynamic-96",
                 97: "dynamic-97", 101: "telephone-event", 111: "opus"}
MSG_MAX = 500


def _need():
    if not get_settings().enable_voipmonitor:
        v.fail("voipmonitor access is disabled")


def _q(sql, params):
    try:
        return db.query(sql, params, voip=True)
    except Exception:
        v.fail("voipmonitor query failed")


def _tz():
    return ZoneInfo(get_settings().log_tz)


def _parse(ts):
    if ts is None:
        return None
    try:
        return datetime.fromisoformat(ts) if isinstance(ts, str) else ts
    except ValueError:
        return None


def _resp(num, text):
    """'200' + 'OK' -> '200 OK'; the response text from VoIPmonitor may already start with the number."""
    text = (text or "").strip()
    if text:
        return text if text.startswith(str(num)) else f"{num} {text}" if num else text
    return str(num) if num else "none"


def _codec(n):
    return PAYLOAD_NAMES.get(n, f"payload-{n}") if n is not None else None


# ----------------------------------------------------------------------------------------------- tools
def list_info() -> dict:
    s = get_settings()
    return {"enabled": s.enable_voipmonitor, "views": VIEWS if s.enable_voipmonitor else [],
            "tools": TOOLS if s.enable_voipmonitor else []}


def voip_find_call(sip_call_id=None, from_time=None, to_time=None, number_last4=None, limit=None) -> dict:
    _need()
    cid, n4, lim = v.sip_call_id(sip_call_id), v.last4(number_last4), v.limit(limit, 10, 20)
    if cid:
        rows = _q(SQL_FIND_BY_CALLID, (cid, lim))
    else:
        if not (from_time and to_time):
            v.fail("give sip_call_id, or both from_time and to_time")
        frm, to = v.window(from_time, to_time, get_settings().calls_max_window_s)
        params = [v.to_naive(frm), v.to_naive(to)]
        sql = SQL_FIND_WINDOW.format(number=SQL_FIND_NUMBER if n4 else "")
        if n4:
            params += [n4, n4]
        rows = _q(sql, tuple(params + [lim]))
    for r in rows:
        r["last_sip_response"] = _resp(r.pop("last_sip_response_num", None), r.get("last_sip_response"))
        r["mos"] = {"min": r.pop("mos_min", None), "caller_side_min": r.pop("a_mos_min", None),
                    "callee_side_min": r.pop("b_mos_min", None)}
    return {"count": len(rows), "calls": rows}


def _flags(c: dict, streams: list) -> list:
    flags = []
    mos = c.get("mos_min")
    if mos is not None and 0 < mos < 3.5:
        flags.append(f"low_mos({mos})")
    for side in ("a", "b"):
        if (c.get(f"{side}_loss_pct") or 0) > 1:
            flags.append(f"packet_loss_{side}({c[f'{side}_loss_pct']}%)")
        if (c.get(f"{side}_avgjitter") or 0) > 30:
            flags.append(f"high_jitter_{side}({c[f'{side}_avgjitter']}ms)")
        if (c.get(f"{side}_last_rtp_from_end") or 0) > 2:
            flags.append(f"rtp_stopped_before_end_{side}({c[f'{side}_last_rtp_from_end']}s)")
    if (c.get("max_retransmission_invite") or 0) >= 2:
        flags.append(f"invite_retransmissions({c['max_retransmission_invite']})")
    if (c.get("connect_duration") or 0) > 3 and not streams:
        flags.append("answered_but_no_rtp_stream")
    return flags


def voip_call_quality(cdr_id) -> dict:
    _need()
    cid = v.voip_cdr_id(cdr_id)
    rows = _q(SQL_CDR, (cid,))
    if not rows:
        v.fail("call not found")
    c = rows[0]
    nxt = _q(SQL_NEXT, (cid,))
    streams = _q(SQL_RTP, (cid, 20))
    for st in streams:
        st["codec"] = _codec(st.pop("payload_type", None))   # NB: not "payload": db.query treats that name as event payload
    leg = lambda p: {  # noqa: E731
        "codec": _codec(c.get(f"{p}_payload")), "mos_f1": c.get(f"{p}_mos_f1"), "mos_f2": c.get(f"{p}_mos_f2"),
        "mos_adaptive": c.get(f"{p}_mos_adapt"), "mos_min": c.get(f"{p}_mos_min"),
        "jitter_avg_ms": c.get(f"{p}_avgjitter"), "jitter_max_ms": c.get(f"{p}_maxjitter"),
        "packets_received": c.get(f"{p}_received"), "packets_lost": c.get(f"{p}_lost"),
        "loss_pct": c.get(f"{p}_loss_pct"), "delay_avg_ms": c.get(f"{p}_avgdelay_ms"),
        "rtcp_loss": c.get(f"{p}_rtcp_loss"), "rtcp_jitter_max": c.get(f"{p}_rtcp_maxjitter"),
        "rtcp_jitter_avg_ms": c.get(f"{p}_rtcp_avgjitter"), "rtcp_rtt_avg_ms": c.get(f"{p}_rtcp_avgrtd_ms"),
        "rtp_source": c.get(f"{p}_rtp_src"), "last_rtp_before_end_s": c.get(f"{p}_last_rtp_from_end")}
    reason = {k: c.get(k) for k in ("reason_sip_cause", "reason_sip_text", "reason_q850_cause", "reason_q850_text")}
    out = {
        "cdr_id": cid, "sip_call_id": (nxt[0]["sip_call_id"] if nxt else None),
        "calldate": c.get("calldate"), "callend": c.get("callend"), "duration_s": c.get("duration"),
        "connect_duration_s": c.get("connect_duration"), "post_dial_delay_s": c.get("progress_time"),
        "caller": c.get("caller"), "called": c.get("called"),
        "sip_endpoints": {"source_ip": c.get("sip_src"), "destination_ip": c.get("sip_dst"),
                          "destination_port": c.get("sip_dst_port")},
        "last_sip_response": _resp(c.get("last_sip_response_num"), c.get("last_sip_response")),
        "reason": reason, "who_hung_up": c.get("whohanged"), "bye_seen": c.get("bye"),
        "sensor_id": c.get("id_sensor"),
        "mos_min": c.get("mos_min"),
        "caller_side": leg("a"), "callee_side": leg("b"),
        "rtp_stream_count": len(streams), "rtp_streams": streams,
        "signalling": {"max_invite_retransmissions": c.get("max_retransmission_invite"),
                       "response_time_100_ms": c.get("response_time_100"),
                       "response_time_final_ms": c.get("response_time_xxx")},
    }
    out["flags"] = _flags(c, streams)
    out["notes"] = ("MOS is E-model estimate 1-5; flags are simple heuristics (MOS<3.5, loss>1%, jitter>30ms, "
                    "RTP stopped >2s before end, >=2 INVITE retransmissions, answered with no RTP). "
                    "Side A = caller direction, side B = callee direction (VoIPmonitor convention).")
    return out


def _offset_ms(t, calldate):
    """cdr_siphistory.`time` unit is not documented in the schema: accept microsecond offset from call start or
    microsecond epoch. UNVERIFIED which; returns None if it cannot be interpreted."""
    if t is None:
        return None
    try:
        t = int(t)
    except (TypeError, ValueError):
        return None
    if t > 10**14:                                  # epoch microseconds
        base = _parse(calldate)
        if base is None:
            return None
        base = base.replace(tzinfo=base.tzinfo or _tz())
        return round(t / 1000 - base.timestamp() * 1000)
    return round(t / 1000)                          # offset microseconds from call start


def voip_sip_flow(cdr_id) -> dict:
    _need()
    cid = v.voip_cdr_id(cdr_id)
    cdr = _q(SQL_CDR, (cid,))
    if not cdr:
        v.fail("call not found")
    nxt = _q(SQL_NEXT, (cid,))
    hist = _q(SQL_SIPHIST, (cid, 200))
    steps = []
    for i, h in enumerate(hist, 1):
        is_resp = bool(h.get("response") or h.get("response_num"))
        steps.append({"seq": i, "t_ms": _offset_ms(h.get("time"), h.get("calldate")),
                      "type": "response" if is_resp else "request",
                      "message": (_resp(h.get("response_num"), h.get("response")) if is_resp else h.get("request"))})
    c = cdr[0]
    return {
        "cdr_id": cid, "sip_call_id": (nxt[0]["sip_call_id"] if nxt else None),
        "caller": c.get("caller"), "called": c.get("called"), "calldate": c.get("calldate"),
        "last_sip_response": _resp(c.get("last_sip_response_num"), c.get("last_sip_response")),
        "reason": {k: c.get(k) for k in ("reason_sip_cause", "reason_sip_text", "reason_q850_cause", "reason_q850_text")},
        "who_hung_up": c.get("whohanged"), "count": len(steps), "steps": steps,
        "available": bool(steps),
        "note": ("VoIPmonitor's SIP history stores only the request/response sequence with timing. Direction, From/To, "
                 "CSeq and other headers are NOT stored in the database; PCAP files are never read by this server "
                 "(they are zstd archives and tshark is not installed)." if steps else
                 "No SIP history rows for this call (SIP history may be disabled for it, or it is not stored)."),
    }


def voip_sensor_status(limit=None) -> dict:
    _need()
    lim = v.limit(limit, 20, 20)
    sensors = _q(SQL_SENSORS, (lim,))
    since = (datetime.now(_tz()).replace(tzinfo=None) - timedelta(days=7))
    activity = {r["id_sensor"]: r for r in _q(SQL_LAST_CDR, (since, 50))}
    known = {s["id_sensor"] for s in sensors}
    for sid in sorted(set(activity) - known):        # the local sensor is often not in VoIPmonitor's `sensors` table
        sensors.append({"id_sensor": sid, "name": None, "interface": None, "timezone_name": None, "disabled": None,
                        "note": "not listed in the sensors table (local sensor); derived from recent CDRs"})
    sensors.sort(key=lambda x: (x["id_sensor"] is None, x["id_sensor"]))
    for s in sensors:
        a = activity.get(s["id_sensor"]) or {}
        s["last_cdr"] = a.get("last_cdr")
        s["cdrs_last_7d"] = a.get("cdrs_7d")
    notices = _q(SQL_SENSOR_LOG, (lim,))
    for n in notices:
        n["message"] = (mask_text(n.get("message") or "")[:MSG_MAX]) or None
        n["subject"] = (mask_text(n.get("subject") or "")[:200]) or None
    newest = max((a["last_cdr"] for a in activity.values() if a.get("last_cdr")), default=None)
    return {"count": len(sensors), "sensors": sensors, "newest_cdr": newest, "recent_log": notices}


def last_cdr_time():
    """For service_status(): newest CDR in the last 7 days (None on any problem)."""
    try:
        since = datetime.now(_tz()).replace(tzinfo=None) - timedelta(days=7)
        rows = db.query(SQL_NEWEST_CDR, (since,), voip=True)
        return rows[0]["newest"] if rows else None
    except Exception:
        return None
