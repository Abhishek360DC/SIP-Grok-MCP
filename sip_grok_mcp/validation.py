"""Strict input validation. Errors are short and never echo internals."""
import re
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from mcp.server.fastmcp.exceptions import ToolError

from .config import get_settings

CALL_ID = re.compile(r"^[A-Za-z0-9._@:\-]{1,128}$")
CDR_ID = re.compile(r"^[A-Za-z0-9._\-]{1,64}$")
TICKET = re.compile(r"^[A-Za-z0-9_\-]{1,32}$")
SIP_CALL_ID = re.compile(r"^[A-Za-z0-9._@:~+\-]{1,255}$")
LAST4 = re.compile(r"^\d{4}$")
STATUS = re.compile(r"^[A-Za-z0-9_ \-]{1,45}$")


def fail(msg: str):
    raise ToolError(msg)


def ticket(v):
    if v is None or v == "":
        return None
    if not isinstance(v, str) or not TICKET.match(v):
        fail("invalid ticket_id")
    return v


def call_id(v):
    if not isinstance(v, str) or not CALL_ID.match(v):
        fail("invalid call_id")
    return v


def cdr_id(v):
    if not isinstance(v, str) or not CDR_ID.match(v):
        fail("invalid cdr_id")
    return v


def limit(v, default: int, maximum: int) -> int:
    if v is None:
        return default
    if isinstance(v, bool) or not isinstance(v, int) or not 1 <= v <= maximum:
        fail(f"limit must be between 1 and {maximum}")
    return v


def query_text(v):
    if v is None or v == "":
        return None
    if not isinstance(v, str) or not 1 <= len(v) <= 100 or any(ord(c) < 32 for c in v):
        fail("query must be 1-100 printable characters")
    return v


def last4(v):
    if v is None or v == "":
        return None
    if not isinstance(v, str) or not LAST4.match(v):
        fail("number_last4 must be exactly 4 digits")
    return v


def status(v):
    if v is None or v == "":
        return None
    if not isinstance(v, str) or not STATUS.match(v):
        fail("invalid status")
    return v


def parse_time(v: str, field: str) -> datetime:
    """ISO-8601. Naive values are interpreted in the configured log timezone. Returns aware dt."""
    if not isinstance(v, str) or not 10 <= len(v) <= 40:
        fail(f"invalid {field}: use ISO-8601, e.g. 2026-12-03T10:00:00+05:30")
    try:
        dt = datetime.fromisoformat(v.strip().replace("Z", "+00:00"))
    except ValueError:
        fail(f"invalid {field}: use ISO-8601, e.g. 2026-12-03T10:00:00+05:30")
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=ZoneInfo(get_settings().log_tz))
    if not 2000 <= dt.year <= 2100:
        fail(f"invalid {field}")
    return dt


def window(frm: str, to: str, max_seconds: int) -> tuple[datetime, datetime]:
    f, t = parse_time(frm, "from_time"), parse_time(to, "to_time")
    if t <= f:
        fail("to_time must be after from_time")
    if (t - f).total_seconds() > max_seconds:
        fail(f"time window too large (max {max_seconds // 3600} hours)")
    return f, t


def to_naive(dt: datetime) -> datetime:
    """Aware -> naive in the log timezone (how DB and plain log timestamps are stored)."""
    return dt.astimezone(ZoneInfo(get_settings().log_tz)).replace(tzinfo=None)


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def sip_call_id(v_):
    if v_ is None or v_ == "":
        return None
    if not isinstance(v_, str) or not SIP_CALL_ID.match(v_):
        fail("invalid sip_call_id")
    return v_


def voip_cdr_id(v_):
    """VoIPmonitor cdr.ID: a positive integer (int or digit string)."""
    if isinstance(v_, bool):
        fail("invalid cdr_id")
    if isinstance(v_, str) and v_.isdigit() and len(v_) <= 18:
        v_ = int(v_)
    if not isinstance(v_, int) or not 1 <= v_ <= 2**63 - 1:
        fail("invalid cdr_id (VoIPmonitor numeric id)")
    return v_
