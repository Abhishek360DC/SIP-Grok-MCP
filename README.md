# SIP-GROK-MCP

A **read-only remote MCP server** that lets the Grok support bot read SIP/service logs and a few
masked database views on the dev server, for ticket triage and root-cause analysis.
Standalone: it does not import, wrap or share anything with SIP-Trunk-Code, the portal, Asterisk or
OpenSIPS. Removing it changes nothing else. Help Centre is out of scope (stub only, no tool).

```
Grok Bot --HTTPS 443--> nginx (TLS, HSTS, rate limit, optional IP allow) --> 127.0.0.1:8765  /mcp
                                                                              |
        AuthMiddleware: kill switch -> bearer token (SHA-256, constant time) -> rate limit
                                                                              |
                    8 read-only tools --> masked DB views (grok_ro, SELECT only, READ ONLY txn, 5 s)
                                      \-> allowlisted log files / journald (masked, bounded)
                                      \-> audit.log (JSON lines, 90 days)
```

## Tools (all read-only; each accepts optional `ticket_id`, e.g. `SIP-268`)
| Tool | Purpose |
|---|---|
| `list_sources()` | enabled log services, DB views, limits |
| `get_call(call_id)` / `get_cdr(cdr_id)` | masked call summary / CDR row |
| `find_calls(from_time,to_time,number_last4?,status?,limit<=50)` | calls in a window (max 24 h) |
| `get_call_events(call_id,limit<=200)` | Salesforce-side events (payload masked, 2000 chars max) |
| `search_logs(service,from_time,to_time,query?,limit<=500)` | masked lines + timestamp + file name |
| `trace_call_logs(call_id,from_time?,to_time?)` | lines mentioning a Call-ID across asterisk / opensips / rtpengine |
| `service_status()` | `systemctl is-active` + newest log write time per service (no control actions) |

There is no generic SQL, shell, file-read or write tool; a test enforces the exact tool list.
Times are ISO-8601; a time without an offset is read in `GROK_LOG_TZ` (default Asia/Kolkata).

## Log sources (verified read-only on the dev server, Dec 2026)
| service | source | notes |
|---|---|---|
| asterisk | `/var/log/asterisk/` `full`, `messages`, `security` (+ rotated `.N`, `.gz`) | `[YYYY-MM-DD HH:MM:SS]` |
| opensips | `/var/log/opensips.log` (+ rotated) | root:adm 640 -> needs group `adm`. `/var/log/opensips/` holds only `archive/` |
| rtpengine | **journald**, unit `ngcp-rtpengine-daemon` | `/var/log/rtpengine.log` is empty; fixed-argv `journalctl`, needs group `systemd-journal` |
| sip-trunk / portal | `/var/www/html/SIP-Trunk-Code/app/logs/` | one app; split by file name. Files matching `daily_key|client_auth|audit|secret|token|otp|password` are excluded |

Override with `GROK_MCP_LOG_SOURCES` (JSON; see `sip_grok_mcp/config.py`). Rules: only files directly
inside the configured dir that match `include`; real paths must stay inside it (no `..`, no symlink
escape, no subdirs); plain text or `.gz` only; limits 2 h window, 500 lines, 2 MB output.

**Masking** (every line, before it leaves): phones keep last 4; emails `a***@domain`; `Authorization:` /
`Proxy-Authorization:` headers; SIP digest `response=`/`nonce=`/`cnonce=`; `password=` `secret=` `token=`
`api_key=`; bearer tokens; cookies/session ids; JWTs; private keys (also multi-line) -> `[REDACTED]`.
The `query` filter is applied to the **masked** line, so it cannot be used to confirm a secret or a full
phone number. (`trace_call_logs` matches its validated call-id on the raw line, and rejects phone-like ids.)

## Install (on the dev server; review first, nothing here runs automatically)
```bash
# 1. user + code
sudo useradd --system --no-create-home --shell /usr/sbin/nologin grokmcp
sudo usermod -aG adm,systemd-journal grokmcp           # read opensips.log + rtpengine journal; never root
sudo mkdir -p /opt/SIP-Grok-MCP /etc/sip-grok-mcp /var/log/sip-grok-mcp
sudo cp -r sip_grok_mcp requirements.txt /opt/SIP-Grok-MCP/ && cd /opt/SIP-Grok-MCP
sudo python3 -m venv venv && sudo venv/bin/pip install -r requirements.txt
sudo chown -R grokmcp:grokmcp /var/log/sip-grok-mcp

# 2. DBA (by hand, after review; edit the password placeholder first)
sudo mysql < sql/001_views.sql && sudo mysql < sql/000_user.sql

# 3. token (printed ONCE; give it to the bot owner via a secure secret form, never chat/email/git)
python3 scripts/new_token.py

# 4. config (root-owned, 600, outside git)
sudo install -m 600 -o root -g root .env.example /etc/sip-grok-mcp/.env && sudo $EDITOR /etc/sip-grok-mcp/.env

# 5. service + logrotate + nginx
sudo cp deploy/sip-grok-mcp.service /etc/systemd/system/ && sudo systemctl daemon-reload
sudo cp deploy/logrotate /etc/logrotate.d/sip-grok-mcp
sudo cp deploy/nginx-sip-grok-mcp.conf /etc/nginx/conf.d/ && sudo nginx -t   # set your domain + cert first
sudo systemctl enable --now sip-grok-mcp && sudo systemctl reload nginx
```
Bind is loopback-only (the server refuses to start otherwise); only nginx on 443 is public.

### Option: reuse the portal's existing domain + certificate (no new DNS/cert)
If the dev server already serves `https://<portal-domain>` with a Let's Encrypt cert, add only `/mcp` to it:
```bash
sudo cp deploy/nginx-sip-grok-mcp-zone.conf /etc/nginx/conf.d/sip-grok-mcp-zone.conf
sudo cp deploy/nginx-sip-grok-mcp-location.conf /etc/nginx/snippets/sip-grok-mcp.conf
# add ONE line inside the existing `listen 443 ssl` server block:   include snippets/sip-grok-mcp.conf;
sudo nginx -t && sudo systemctl reload nginx
```
Grok URL: `https://<portal-domain>/mcp`. Rollback: remove that include line and reload.
(`deploy/nginx-sip-grok-mcp.conf` is the alternative: a dedicated `grok-mcp.<domain>` server block.)

## VoIPmonitor tools (read-only)
Four extra tools read VoIPmonitor's call quality and SIP history **directly from its MariaDB database** (`voipmonitor`, same host)
through six masked views in schema `grok_voip_views`, as DB user `grok_voip_ro` (SELECT only, `MAX_USER_CONNECTIONS 3`, localhost only).
The VoIPmonitor **web UI (port 8090) is never contacted**, and no PCAP, audio or recording URL is ever read or returned.
| Tool | Returns |
|---|---|
| `voip_find_call(sip_call_id?, from_time?, to_time?, number_last4?, limit<=20)` | VoIPmonitor `cdr_id`, date, duration, last SIP response, MOS summary, sensor, Call-ID. By Call-ID, or window (max 24 h) + last 4 digits |
| `voip_call_quality(cdr_id)` | per-side MOS (f1/f2/adaptive/min), jitter, loss, delay, RTCP, codec, RTP streams, who hung up, last SIP response + reason, heuristic `flags` |
| `voip_sip_flow(cdr_id)` | SIP request/response sequence with timing (see limitation) |
| `voip_sensor_status(limit<=20)` | sensors, last CDR per sensor, recent sensor log notices (masked, 500 chars max) |
`list_sources()` lists the views/tools; `service_status()` adds `voipmonitor` (systemd `is-active` + newest CDR time). Kill switch:
`ENABLE_VOIPMONITOR=false` (default) -> the tools answer "voipmonitor access is disabled" and nothing touches the database.
**Cross-link:** `get_call` / `get_cdr` now return `opensips_call_id` and `tid`. Use `get_call.opensips_call_id` as `voip_find_call(sip_call_id=...)`.
VoIPmonitor stores the Call-ID in `cdr_next.fbasename` (Asterisk-side leg looks like `<hex>@<private-ip>:5070`).

**Limitations (honest):**
- **SIP ladder detail:** `cdr_siphistory` stores only request/response id, response code and a timestamp. Direction, From/To, CSeq, Reason
  and other headers are not in the database. Getting them would need the PCAP files, which are per-minute `sip_*.tar.zst` archives
  (zstd) and `tshark` is not installed, so this server does not parse PCAPs (and never returns them). `voip_sip_flow` says so in its `note`.
- `cdr_siphistory.time` unit is not documented: offsets assume microseconds from call start (or microsecond epoch); **UNVERIFIED**.
- IPs are shown only when private (RFC1918); public addresses appear as `public`.
- `a`/`b` side naming follows VoIPmonitor (A = caller direction, B = callee direction).

**Install (DBA, by hand; nothing runs automatically):**
```bash
# 0. the cross-link needs these columns in the live DB (expect 2 rows)
mysql -u root -p -e "SELECT column_name FROM information_schema.columns WHERE table_schema='360_comm_SIP' AND table_name='pbx_cdr' AND column_name IN ('opensips_call_id','tid');"
mysql -u root -p < sql/voip_001_views.sql      # views over the voipmonitor DB
mysql -u root -p < sql/voip_000_user.sql       # user grok_voip_ro; then set its real password (ALTER USER ...) - never in git
mysql -u root -p < sql/001_views.sql           # re-applies grok_views (adds opensips_call_id, tid) - only if step 0 returned 2 rows
# then in /etc/sip-grok-mcp/.env: GROK_VOIP_DB_PASSWORD=..., ENABLE_VOIPMONITOR=true ; systemctl restart sip-grok-mcp
```
If `v_voip_sip_history` fails on `cdr_sip_request`, run `DESCRIBE cdr_sip_request;` and adjust (the other views are independent).
**Revoke / rollback:** `ENABLE_VOIPMONITOR=false` + restart (tools off), or `sql/voip_999_revoke.sql` (drops `grok_voip_ro`), or
`systemctl stop sip-grok-mcp`. To undo the cross-link, restore the previous `grok_views` definitions from git (`sql/001_views.sql` before this change).

## Environment variables
See `.env.example`. Key ones: `GROK_MCP_ENABLED`, `GROK_MCP_TOKEN_SHA256` (1-2 comma-separated hashes),
`ENABLE_DB`, `ENABLE_LOGS`, `GROK_DB_*` (user `grok_ro`, unix socket preferred), `GROK_LOG_TZ`,
`GROK_MCP_RATE_PER_MIN` (60), `GROK_MCP_AUDIT_LOG`.

## Token creation and rotation (no downtime)
1. `python3 scripts/new_token.py` -> new token + hash. 2. Put **both** hashes in `GROK_MCP_TOKEN_SHA256=old,new`,
`systemctl restart sip-grok-mcp`. 3. Hand the new token to the bot owner (secure secret form).
4. When the bot uses the new one, remove the old hash and restart.

## Revoke (each works immediately)
| Action | Effect |
|---|---|
| `sudo systemctl stop sip-grok-mcp` | everything off |
| remove the hash from `.env` + `systemctl restart sip-grok-mcp` | token dead |
| `GROK_MCP_ENABLED=false` + restart | every request 401 |
| `DROP USER 'grok_ro'@'localhost';` (`sql/999_revoke.sql`) | database off |
| `ENABLE_DB=false` or `ENABLE_LOGS=false` + restart | that area returns a clear "disabled" error |

## Connect from Grok Bot
Add a connector with URL `https://grok-mcp.<domain>/mcp` (Streamable HTTP) and header
`Authorization: Bearer <token>`. Tell it to pass `ticket_id` on every call.

## Audit
`/var/log/sip-grok-mcp/audit.log`, one JSON line per tool call and per rejected request: time, client IP,
token id (first 8 hex of its SHA-256), tool, **masked** args, ticket_id, count, duration_ms, result.
logrotate keeps 90 days. Tokens and full hashes are never logged.

## Tests
`pip install -r requirements-dev.txt && pytest`. They cover: auth (missing/wrong/rotated/disabled token),
kill switches, rate limit, no CORS, path traversal/symlink/binary/subdir rejection, every masking rule,
window/line/size/scan limits, SQL is SELECT-only and parameterised (value never inside the SQL string),
the exact 8-tool list with no write/exec/path parameters, and an end-to-end MCP call over HTTP.
The SQL files and the real MariaDB connection have **not** been executed in tests (fake connection).

## Notes / deviations from the build prompt
* MariaDB 10.11 (not MySQL): the server sets `max_statement_time` (seconds) and falls back to MySQL's
  `MAX_EXECUTION_TIME`; the 5 s cap is applied per connection, not per user.
* "2 MB scanned output" is implemented as a 2 MB **response** cap plus a separate scan cap
  (`GROK_MCP_MAX_SCAN_BYTES`, default 64 MB) so a 2 h window in an 80 MB OpenSIPS log is still searchable.
* rtpengine has no log file, so it is read via fixed-argv `journalctl` (no shell, unit from config only).
