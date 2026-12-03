import json

import pytest
from starlette.testclient import TestClient

from sip_grok_mcp import auth, ratelimit
from sip_grok_mcp.server import create_app
from conftest import H, TOKEN, TOKEN2, read_audit, write

INIT = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}
HDR = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}


@pytest.fixture()
def client(env):
    with TestClient(create_app(), base_url="http://127.0.0.1:8765") as c:
        yield c


def post(client, token=None, body=INIT, **extra):
    h = {**HDR, **extra}
    if token is not None:
        h["Authorization"] = f"Bearer {token}"
    return client.post("/mcp", content=json.dumps(body), headers=h)


@pytest.mark.parametrize("hdr", [None, "", "Bearer", "Bearer ", "Bearer wrong", "Basic abc", "bearer"])
def test_missing_or_wrong_token_401_identical_body(client, hdr):
    h = dict(HDR)
    if hdr is not None:
        h["Authorization"] = hdr
    r = client.post("/mcp", content=json.dumps(INIT), headers=h)
    assert r.status_code == 401 and r.json() == {"error": "unauthorized"}


def test_valid_token_reaches_mcp(client):
    r = post(client, TOKEN)
    assert r.status_code == 200 and r.json()["result"]["serverInfo"]["name"] == "sip-grok-mcp"


def test_every_method_and_path_needs_a_token(client):
    for m, p in [("GET", "/mcp"), ("GET", "/"), ("DELETE", "/mcp"), ("POST", "/anything"), ("GET", "/sse")]:
        assert client.request(m, p).status_code == 401


def test_token_in_query_string_not_accepted(client):
    assert client.post(f"/mcp?token={TOKEN}", content=json.dumps(INIT), headers=HDR).status_code == 401


def test_no_token_configured_rejects_everything(client, env):
    env.token_hashes = []
    assert post(client, TOKEN).status_code == 401


def test_two_hashes_for_rotation_and_revoke_by_removal(client, env):
    env.token_hashes = [H(TOKEN), H(TOKEN2)]
    assert post(client, TOKEN).status_code == 200 and post(client, TOKEN2).status_code == 200
    env.token_hashes = [H(TOKEN2)]                         # old hash removed from .env + restart
    assert post(client, TOKEN).status_code == 401 and post(client, TOKEN2).status_code == 200


def test_at_most_two_hashes_are_honoured(monkeypatch):
    from sip_grok_mcp.config import Settings
    monkeypatch.setenv("GROK_MCP_TOKEN_SHA256", ",".join(H(f"t{i}") for i in range(4)))
    assert len(Settings().token_hashes) == 2


def test_kill_switch_enabled_false_is_401_for_everyone(client, env):
    env.enabled = False
    assert post(client, TOKEN).status_code == 401


def test_rate_limit_per_token_429(client, env):
    env.rate_per_min = 3
    codes = [post(client, TOKEN).status_code for _ in range(5)]
    assert codes == [200, 200, 200, 429, 429]
    env.token_hashes = [H(TOKEN), H(TOKEN2)]
    assert post(client, TOKEN2).status_code == 200          # separate bucket per token


def test_no_cors_headers_even_with_origin(client):
    r = post(client, TOKEN, Origin="https://evil.example")
    assert not any(k.lower().startswith("access-control-") for k in r.headers)
    r2 = client.options("/mcp", headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"})
    assert not any(k.lower().startswith("access-control-") for k in r2.headers)


def test_dns_rebinding_protection_rejects_foreign_host(env):
    with TestClient(create_app(), base_url="http://evil.example") as c:
        assert post(c, TOKEN).status_code in (400, 403, 421)


def test_constant_time_helper_and_hash_only(env):
    assert auth.check_token(TOKEN, [H("x"), H(TOKEN)]) and not auth.check_token("nope", [H(TOKEN)])
    assert not auth.check_token(H(TOKEN), [H(TOKEN)])        # the hash itself is not a valid token


def test_rejections_are_audited_without_secrets(client, env):
    post(client, "wrong-token-value")
    env.enabled = False
    post(client, TOKEN)
    recs = read_audit(env)
    assert [r["reason"] for r in recs] == ["bad_token", "disabled"]
    dump = json.dumps(recs)
    assert "wrong-token-value" not in dump and TOKEN not in dump and H(TOKEN) not in dump


def test_end_to_end_tool_call_over_http(client, env):
    write(env.dirs / "asterisk" / "full", "[2026-12-03 10:05:00] Dial +919876501234 password=hunter2\n")
    body = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "search_logs", "arguments": {
        "service": "asterisk", "from_time": "2026-12-03T10:00:00", "to_time": "2026-12-03T11:00:00",
        "ticket_id": "SIP-268"}}}
    r = post(client, TOKEN, body)
    assert r.status_code == 200
    text = json.dumps(r.json())
    assert "+91******1234" in text and "hunter2" not in text and "9876501234" not in text
    rec = read_audit(env)[-1]
    assert rec["tool"] == "search_logs" and rec["ticket_id"] == "SIP-268" and rec["token_id"] == H(TOKEN)[:8]
    assert rec["client_ip"]
