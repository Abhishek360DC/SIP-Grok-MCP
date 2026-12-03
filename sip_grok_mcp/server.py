"""FastMCP server (Streamable HTTP at /mcp, stateless) behind AuthMiddleware.
Exactly eight read-only tools. Each takes an optional ticket_id for the audit trail."""
import functools
import logging
import time

import anyio
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings

from . import audit, tools, validation as v, voip
from .auth import AuthMiddleware
from .config import get_settings

log = logging.getLogger("sip_grok_mcp")

TOOL_NAMES = ("list_sources", "get_call", "get_cdr", "find_calls", "get_call_events",
              "search_logs", "trace_call_logs", "service_status",
              "voip_find_call", "voip_call_quality", "voip_sip_flow", "voip_sensor_status")


def _audited(name, fn):
    """Validate ticket_id, run the sync tool in a worker thread, audit, never leak internals."""
    @functools.wraps(fn)
    async def wrapper(*args, ticket_id=None, **kwargs):
        started, tid = time.monotonic(), None
        try:
            tid = v.ticket(ticket_id)
            result = await anyio.to_thread.run_sync(functools.partial(fn, *args, **kwargs))
            n = result.get("count") if isinstance(result, dict) else None
            audit.tool_call(name, kwargs, tid, started, n, "ok")
            return result
        except ToolError as e:
            audit.tool_call(name, kwargs, tid, started, None, f"error: {e}")
            raise
        except Exception:
            log.exception("tool %s failed", name)
            audit.tool_call(name, kwargs, tid, started, None, "error: internal")
            raise ToolError("internal error")
    return wrapper


def create_mcp() -> FastMCP:
    s = get_settings()
    mcp = FastMCP(
        "sip-grok-mcp",
        instructions=("Read-only SIP support triage. Phone numbers, emails and credentials are masked. "
                      "Pass ticket_id (e.g. SIP-268) on every call. Start with list_sources."),
        host=s.host, port=s.port, streamable_http_path="/mcp", stateless_http=True, json_response=True,
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True, allowed_hosts=s.allowed_hosts, allowed_origins=[]),
    )

    @mcp.tool(description="List enabled log services, database views and limits.")
    async def list_sources(ticket_id: str | None = None) -> dict:
        return await _audited("list_sources", tools.list_sources)(ticket_id=ticket_id)

    @mcp.tool(description="Call summary by call id (Asterisk unique id) from the masked calls view.")
    async def get_call(call_id: str, ticket_id: str | None = None) -> dict:
        return await _audited("get_call", tools.get_call)(call_id=call_id, ticket_id=ticket_id)

    @mcp.tool(description="CDR record by CDR id from the masked CDR view.")
    async def get_cdr(cdr_id: str, ticket_id: str | None = None) -> dict:
        return await _audited("get_cdr", tools.get_cdr)(cdr_id=cdr_id, ticket_id=ticket_id)

    @mcp.tool(description="Calls in a time window (max 24h), optionally by last 4 digits of a number and status. limit<=50.")
    async def find_calls(from_time: str, to_time: str, number_last4: str | None = None,
                         status: str | None = None, limit: int | None = None,
                         ticket_id: str | None = None) -> dict:
        return await _audited("find_calls", tools.find_calls)(
            from_time=from_time, to_time=to_time, number_last4=number_last4, status=status,
            limit=limit, ticket_id=ticket_id)

    @mcp.tool(description="Salesforce-side events for a call id. limit<=200.")
    async def get_call_events(call_id: str, limit: int | None = None, ticket_id: str | None = None) -> dict:
        return await _audited("get_call_events", tools.get_call_events)(
            call_id=call_id, limit=limit, ticket_id=ticket_id)

    @mcp.tool(description="Masked log lines for one service (see list_sources) in a window of max 2h. "
                          "Optional case-insensitive substring query; limit<=500.")
    async def search_logs(service: str, from_time: str, to_time: str, query: str | None = None,
                          limit: int | None = None, ticket_id: str | None = None) -> dict:
        return await _audited("search_logs", tools.search_logs)(
            service=service, from_time=from_time, to_time=to_time, query=query, limit=limit,
            ticket_id=ticket_id)

    @mcp.tool(description="Masked lines mentioning a SIP Call-ID / Asterisk unique id across asterisk, opensips "
                          "and rtpengine logs. Window defaults to the call's own times.")
    async def trace_call_logs(call_id: str, from_time: str | None = None, to_time: str | None = None,
                              ticket_id: str | None = None) -> dict:
        return await _audited("trace_call_logs", tools.trace_call_logs)(
            call_id=call_id, from_time=from_time, to_time=to_time, ticket_id=ticket_id)

    @mcp.tool(description="Read-only status per service (systemd is-active, newest log write time).")
    async def service_status(ticket_id: str | None = None) -> dict:
        return await _audited("service_status", tools.service_status)(ticket_id=ticket_id)

    @mcp.tool(description="VoIPmonitor: find a call by SIP Call-ID (get it from get_call.opensips_call_id) or by "
                          "time window (max 24h) + last 4 digits. Returns VoIPmonitor cdr id, duration, last SIP "
                          "response, MOS summary. limit<=20.")
    async def voip_find_call(sip_call_id: str | None = None, from_time: str | None = None,
                             to_time: str | None = None, number_last4: str | None = None,
                             limit: int | None = None, ticket_id: str | None = None) -> dict:
        return await _audited("voip_find_call", voip.voip_find_call)(
            sip_call_id=sip_call_id, from_time=from_time, to_time=to_time, number_last4=number_last4,
            limit=limit, ticket_id=ticket_id)

    @mcp.tool(description="VoIPmonitor: per-leg MOS, jitter, packet loss, delay, codec, RTP streams, who hung up, "
                          "last SIP response for a VoIPmonitor cdr id (from voip_find_call).")
    async def voip_call_quality(cdr_id: int, ticket_id: str | None = None) -> dict:
        return await _audited("voip_call_quality", voip.voip_call_quality)(cdr_id=cdr_id, ticket_id=ticket_id)

    @mcp.tool(description="VoIPmonitor: SIP request/response sequence with timing for a cdr id (headers and "
                          "direction are not stored by VoIPmonitor). Numbers masked.")
    async def voip_sip_flow(cdr_id: int, ticket_id: str | None = None) -> dict:
        return await _audited("voip_sip_flow", voip.voip_sip_flow)(cdr_id=cdr_id, ticket_id=ticket_id)

    @mcp.tool(description="VoIPmonitor: sensors, last CDR per sensor and recent sensor log notices (masked). limit<=20.")
    async def voip_sensor_status(limit: int | None = None, ticket_id: str | None = None) -> dict:
        return await _audited("voip_sensor_status", voip.voip_sensor_status)(limit=limit, ticket_id=ticket_id)

    return mcp


def create_app():
    """ASGI app: auth middleware in front of the MCP streamable-HTTP app."""
    return AuthMiddleware(create_mcp().streamable_http_app())
