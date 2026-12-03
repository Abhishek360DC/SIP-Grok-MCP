"""JSON-lines audit log: one line per tool call and per rejected request. Never logs secrets:
args are masked, tokens appear only as a hash prefix. Rotation: deploy/logrotate (90 days)."""
import contextvars
import json
import logging
import threading
import time
from datetime import datetime, timezone

from .config import get_settings
from .masking import mask_obj

log = logging.getLogger("sip_grok_mcp.audit")
_lock = threading.Lock()

client_ip: contextvars.ContextVar = contextvars.ContextVar("client_ip", default="-")
token_id: contextvars.ContextVar = contextvars.ContextVar("token_id", default="-")


def write(**fields) -> None:
    rec = {"time": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
           "client_ip": client_ip.get(), "token_id": token_id.get(), **fields}
    line = json.dumps(rec, default=str, ensure_ascii=False)
    try:
        with _lock, open(get_settings().audit_log, "a", encoding="utf-8") as f:   # open per write: logrotate-safe
            f.write(line + "\n")
    except OSError:
        log.error("audit write failed: %s", line)   # surfaces in journald; the request still completes


def tool_call(tool: str, args: dict, ticket_id, started: float, count, result: str) -> None:
    write(tool=tool, args=mask_obj(args), ticket_id=ticket_id, count=count,
          duration_ms=int((time.monotonic() - started) * 1000), result=result)
