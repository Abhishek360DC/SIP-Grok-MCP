"""ASGI middleware: runs BEFORE the MCP layer on every HTTP request.

kill switch -> bearer token (SHA-256, constant-time, <=2 hashes for rotation) -> rate limit -> app.
Responses never say why a token failed.
"""
import hashlib
import hmac
import json

from . import audit, ratelimit
from .config import get_settings


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def check_token(token: str, hashes: list) -> bool:
    """Constant-time against every configured hash (no early exit)."""
    presented = token_hash(token)
    ok = False
    for h in hashes:
        ok |= hmac.compare_digest(presented, h)
    return ok


async def _send(send, status: int, error: str, extra=()):
    body = json.dumps({"error": error}).encode()
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"application/json"), (b"cache-control", b"no-store"),
                            *extra]})
    await send({"type": "http.response.body", "body": body})


class AuthMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        s = get_settings()
        headers = {k.decode().lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        peer = (scope.get("client") or ("-", 0))[0]
        # Only trust the proxy-set header when the connection really comes from loopback (nginx).
        ip = (headers.get("x-real-ip") or peer)[:64] if peer in ("127.0.0.1", "::1") else peer
        ip_tok = audit.client_ip.set(ip)
        try:
            if not s.enabled:
                audit.write(event="rejected", reason="disabled", path=scope.get("path"))
                return await _send(send, 401, "unauthorized")
            auth = headers.get("authorization", "")
            scheme, _, presented = auth.partition(" ")
            presented = presented.strip()
            if scheme.lower() != "bearer" or not presented or not s.token_hashes \
                    or not check_token(presented, s.token_hashes):
                audit.write(event="rejected", reason="bad_token", path=scope.get("path"))
                return await _send(send, 401, "unauthorized")
            tid = token_hash(presented)[:8]
            tok = audit.token_id.set(tid)
            try:
                if not ratelimit.allow(tid, s.rate_per_min):
                    audit.write(event="rejected", reason="rate_limited", path=scope.get("path"))
                    return await _send(send, 429, "rate_limited", [(b"retry-after", b"60")])
                return await self.app(scope, receive, send)
            finally:
                audit.token_id.reset(tok)
        finally:
            audit.client_ip.reset(ip_tok)
