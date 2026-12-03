-- SIP-GROK-MCP: NEW schema + NEW views only. Touches no existing table, column, grant or migration.
-- A DBA reviews and runs this by hand (NOT run automatically). Order: 001_views.sql, then 000_user.sql.
-- Phone numbers are masked IN the view: all but the last 4 digits become '*'.
-- Channel/extension strings (call_channel, channel, agent_id) can embed numbers ("Local/DTMF9876506463@dialer-0000022d;2"):
-- every run of 10+ digits becomes ****** + last 4. Asterisk unique ids (digits.digits, e.g. 1796299913.73174) are kept.
-- The event payload has S3/amazonaws URLs and "rec_path" values replaced by [REDACTED_RECORDING]; its digit runs are
-- masked by the MCP server (which keeps epoch timestamps). The server re-applies all masking; the view is the DB layer.
-- opensips_call_id and tid ARE exposed (they link a CDR to OpenSIPS/rtpengine/VoIPmonitor; requires the pbx_cdr.opensips_call_id
-- column to exist in the live DB: check first, see README). Excluded on purpose: sid, tab_id (session/trace ids), agent_name, recordings, any auth fields.
-- Base-table names below match schemas/360_comm_SIP.sql in SIP-Trunk-Code; verify on dev before running.

CREATE DATABASE IF NOT EXISTS grok_views CHARACTER SET utf8mb4;

-- SQL SECURITY DEFINER: the view runs with the creator's rights, so grok_ro needs NO grant on any
-- base table. The DBA running this needs SELECT on the base tables.

CREATE OR REPLACE SQL SECURITY DEFINER VIEW grok_views.v_grok_calls AS
SELECT c.uniqueId AS call_id, c.cdr_id, c.call_direction, c.call_type, c.call_status, c.cdr_status,
       c.agent_status, c.customer_status,
       CONCAT(REPEAT('*', GREATEST(CHAR_LENGTH(c.from_number) - 4, 0)), RIGHT(c.from_number, 4)) AS from_number,
       CONCAT(REPEAT('*', GREATEST(CHAR_LENGTH(c.to_number)   - 4, 0)), RIGHT(c.to_number,   4)) AS to_number,
       CONCAT(REPEAT('*', GREATEST(CHAR_LENGTH(c.did)         - 4, 0)), RIGHT(c.did,         4)) AS did,
       CONCAT(REPEAT('*', GREATEST(CHAR_LENGTH(c.agent_number)- 4, 0)), RIGHT(c.agent_number,4)) AS agent_number,
       RIGHT(c.from_number, 4) AS from_last4, RIGHT(c.to_number, 4) AS to_last4,   -- find_calls filter only
       REGEXP_REPLACE(c.agent_id, '([0-9]{6,})([0-9]{4})(?![0-9])(?![.][0-9])', '******\\2') AS agent_id, REGEXP_REPLACE(c.call_channel, '([0-9]{6,})([0-9]{4})(?![0-9])(?![.][0-9])', '******\\2') AS call_channel,
       c.client_id, c.country_code, c.server_id,
       c.call_start_datetime, c.agent_call_start_datetime, c.call_end_datetime,
       c.call_duration, c.call_talktime, c.hold_time, c.wait_time, c.hangup_cause_id,
       c.disconnected_by, c.key_press, c.is_ivr_callback, c.is_ivr_failover,
       c.is_all_agent_busy, c.queue_limit_exceed,
       c.opensips_call_id, c.tid   -- cross-link to VoIPmonitor / OpenSIPS logs (ids, not sensitive)
FROM `360_comm_SIP`.pbx_cdr c;

CREATE OR REPLACE SQL SECURITY DEFINER VIEW grok_views.v_grok_cdr AS
SELECT c.id, c.uniqueId AS call_id, c.cdr_id, c.call_direction, c.call_type, c.call_status,
       c.cdr_status, c.agent_status, c.customer_status,
       CONCAT(REPEAT('*', GREATEST(CHAR_LENGTH(c.from_number) - 4, 0)), RIGHT(c.from_number, 4)) AS from_number,
       CONCAT(REPEAT('*', GREATEST(CHAR_LENGTH(c.to_number)   - 4, 0)), RIGHT(c.to_number,   4)) AS to_number,
       CONCAT(REPEAT('*', GREATEST(CHAR_LENGTH(c.did)         - 4, 0)), RIGHT(c.did,         4)) AS did,
       CONCAT(REPEAT('*', GREATEST(CHAR_LENGTH(c.agent_number)- 4, 0)), RIGHT(c.agent_number,4)) AS agent_number,
       REGEXP_REPLACE(c.agent_id, '([0-9]{6,})([0-9]{4})(?![0-9])(?![.][0-9])', '******\\2') AS agent_id, REGEXP_REPLACE(c.call_channel, '([0-9]{6,})([0-9]{4})(?![0-9])(?![.][0-9])', '******\\2') AS call_channel,
       c.client_id, c.country_code, c.server_id,
       c.call_start_datetime, c.agent_call_start_datetime, c.call_end_datetime,
       c.call_end_time_ms, c.agent_call_answer_time_ms, c.agent_call_end_time,
       c.call_duration, c.call_talktime, c.hold_time, c.wait_time, c.queue_date_time,
       c.hangup_cause_id, c.disconnected_by, c.key_press, c.object_type, c.action,
       c.is_ivr_callback, c.is_ivr_failover, c.is_all_agent_busy, c.queue_limit_exceed,
       c.created_at, c.updated_at, c.opensips_call_id, c.tid
FROM `360_comm_SIP`.pbx_cdr c;

-- Salesforce-side (webhook) events. payload is masked again and truncated (2000 chars) by the server.
CREATE OR REPLACE SQL SECURITY DEFINER VIEW grok_views.v_grok_events AS
SELECT e.id, e.uniqueId AS call_id, e.cdr_id, e.event_name, e.call_direction,
       e.event_received_date,
       REGEXP_REPLACE(e.channel, '([0-9]{6,})([0-9]{4})(?![0-9])(?![.][0-9])', '******\\2') AS channel,
       REGEXP_REPLACE(REGEXP_REPLACE(e.payload, 'https?:[^"]*amazonaws[.]com[^"]*', '[REDACTED_RECORDING]'),
                      '"rec_path"[[:space:]]*:[[:space:]]*"[^"]*"', '"rec_path":"[REDACTED_RECORDING]"') AS payload
FROM `360_comm_SIP`.pbx_cdr_events e;
