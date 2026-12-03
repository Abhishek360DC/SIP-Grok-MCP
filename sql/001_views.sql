-- SIP-GROK-MCP: NEW schema + NEW views only. Touches no existing table, column, grant or migration.
-- A DBA reviews and runs this by hand (NOT run automatically). Order: 001_views.sql, then 000_user.sql.
-- Phone numbers are masked IN the view: all but the last 4 digits become '*'.
-- Excluded on purpose: sid, tid, tab_id (session/trace ids), agent_name, recordings, any auth fields.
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
       c.agent_id, c.call_channel, c.client_id, c.country_code, c.server_id,
       c.call_start_datetime, c.agent_call_start_datetime, c.call_end_datetime,
       c.call_duration, c.call_talktime, c.hold_time, c.wait_time, c.hangup_cause_id,
       c.disconnected_by, c.key_press, c.is_ivr_callback, c.is_ivr_failover,
       c.is_all_agent_busy, c.queue_limit_exceed
FROM `360_comm_SIP`.pbx_cdr c;

CREATE OR REPLACE SQL SECURITY DEFINER VIEW grok_views.v_grok_cdr AS
SELECT c.id, c.uniqueId AS call_id, c.cdr_id, c.call_direction, c.call_type, c.call_status,
       c.cdr_status, c.agent_status, c.customer_status,
       CONCAT(REPEAT('*', GREATEST(CHAR_LENGTH(c.from_number) - 4, 0)), RIGHT(c.from_number, 4)) AS from_number,
       CONCAT(REPEAT('*', GREATEST(CHAR_LENGTH(c.to_number)   - 4, 0)), RIGHT(c.to_number,   4)) AS to_number,
       CONCAT(REPEAT('*', GREATEST(CHAR_LENGTH(c.did)         - 4, 0)), RIGHT(c.did,         4)) AS did,
       CONCAT(REPEAT('*', GREATEST(CHAR_LENGTH(c.agent_number)- 4, 0)), RIGHT(c.agent_number,4)) AS agent_number,
       c.agent_id, c.call_channel, c.client_id, c.country_code, c.server_id,
       c.call_start_datetime, c.agent_call_start_datetime, c.call_end_datetime,
       c.call_end_time_ms, c.agent_call_answer_time_ms, c.agent_call_end_time,
       c.call_duration, c.call_talktime, c.hold_time, c.wait_time, c.queue_date_time,
       c.hangup_cause_id, c.disconnected_by, c.key_press, c.object_type, c.action,
       c.is_ivr_callback, c.is_ivr_failover, c.is_all_agent_busy, c.queue_limit_exceed,
       c.created_at, c.updated_at
FROM `360_comm_SIP`.pbx_cdr c;

-- Salesforce-side (webhook) events. payload is masked again and truncated (2000 chars) by the server.
CREATE OR REPLACE SQL SECURITY DEFINER VIEW grok_views.v_grok_events AS
SELECT e.id, e.uniqueId AS call_id, e.cdr_id, e.event_name, e.call_direction,
       e.event_received_date, e.channel, e.payload
FROM `360_comm_SIP`.pbx_cdr_events e;
