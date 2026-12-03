-- SIP-GROK-MCP: VoIPmonitor read-only views. NEW schema + NEW views only; no VoIPmonitor table is changed.
-- A DBA runs this by hand (NOT automatically), BEFORE sql/voip_000_user.sql. Source DB: `voipmonitor` (same MariaDB host).
-- Masking in the views: phone-like values keep only the last 4 characters; IPs are shown only when private
-- (RFC1918) and otherwise as 'public'. Excluded on purpose: callername/domains (names), sensors' host/port and
-- remote_mysql_* credentials, log_sensor.confirmed (nothing to confirm), custom headers, digest usernames,
-- recordings, PCAP paths. The MCP server masks again; this is the database layer.
-- Columns verified against DESCRIBE output taken 2026-12-03 (MariaDB 10.11, VoIPmonitor 2026.07.1).
-- UNVERIFIED: columns of voipmonitor.cdr_sip_request (assumed id, request). If the v_voip_sip_history statement fails,
-- send `DESCRIBE cdr_sip_request;` and the view will be adjusted; the other views do not depend on it.

CREATE DATABASE IF NOT EXISTS grok_voip_views CHARACTER SET utf8mb4;

CREATE OR REPLACE SQL SECURITY DEFINER VIEW grok_voip_views.v_voip_cdr AS
SELECT c.ID AS id, c.calldate, c.callend, c.duration, c.connect_duration, c.progress_time, c.first_rtp_time,
       c.post_bye_delay,
       CONCAT(REPEAT('*', GREATEST(CHAR_LENGTH(c.caller) - 4, 0)), RIGHT(c.caller, 4)) AS caller,
       CONCAT(REPEAT('*', GREATEST(CHAR_LENGTH(c.called) - 4, 0)), RIGHT(c.called, 4)) AS called,
       RIGHT(c.caller, 4) AS caller_last4, RIGHT(c.called, 4) AS called_last4,
       CASE WHEN c.sipcallerip IS NULL THEN NULL
            WHEN c.sipcallerip BETWEEN INET_ATON('10.0.0.0') AND INET_ATON('10.255.255.255')
              OR c.sipcallerip BETWEEN INET_ATON('172.16.0.0') AND INET_ATON('172.31.255.255')
              OR c.sipcallerip BETWEEN INET_ATON('192.168.0.0') AND INET_ATON('192.168.255.255')
            THEN INET_NTOA(c.sipcallerip) ELSE 'public' END AS sip_src,
       CASE WHEN c.sipcalledip IS NULL THEN NULL
            WHEN c.sipcalledip BETWEEN INET_ATON('10.0.0.0') AND INET_ATON('10.255.255.255')
              OR c.sipcalledip BETWEEN INET_ATON('172.16.0.0') AND INET_ATON('172.31.255.255')
              OR c.sipcalledip BETWEEN INET_ATON('192.168.0.0') AND INET_ATON('192.168.255.255')
            THEN INET_NTOA(c.sipcalledip) ELSE 'public' END AS sip_dst,
       c.sipcalledport AS sip_dst_port, c.whohanged, c.bye,
       c.lastSIPresponseNum AS last_sip_response_num, r.lastSIPresponse AS last_sip_response,
       c.reason_sip_cause, rs.reason AS reason_sip_text, c.reason_q850_cause, rq.reason AS reason_q850_text,
       c.a_payload, c.b_payload,
       c.mos_min_mult10 / 10 AS mos_min, c.a_mos_min_mult10 / 10 AS a_mos_min, c.b_mos_min_mult10 / 10 AS b_mos_min,
       c.a_mos_f1_mult10 / 10 AS a_mos_f1, c.a_mos_f2_mult10 / 10 AS a_mos_f2, c.a_mos_adapt_mult10 / 10 AS a_mos_adapt,
       c.b_mos_f1_mult10 / 10 AS b_mos_f1, c.b_mos_f2_mult10 / 10 AS b_mos_f2, c.b_mos_adapt_mult10 / 10 AS b_mos_adapt,
       c.a_avgjitter_mult10 / 10 AS a_avgjitter, c.b_avgjitter_mult10 / 10 AS b_avgjitter,
       c.a_maxjitter, c.b_maxjitter,
       c.a_received, c.b_received, c.a_lost, c.b_lost,
       c.a_packet_loss_perc_mult1000 / 1000 AS a_loss_pct, c.b_packet_loss_perc_mult1000 / 1000 AS b_loss_pct,
       c.packet_loss_perc_mult1000 / 1000 AS loss_pct,
       c.a_delay_avg_mult100 / 100 AS a_avgdelay_ms, c.b_delay_avg_mult100 / 100 AS b_avgdelay_ms,
       c.a_rtcp_loss, c.b_rtcp_loss, c.a_rtcp_maxjitter, c.b_rtcp_maxjitter,
       c.a_rtcp_avgjitter_mult10 / 10 AS a_rtcp_avgjitter, c.b_rtcp_avgjitter_mult10 / 10 AS b_rtcp_avgjitter,
       c.a_rtcp_avgrtd_mult10 / 10 AS a_rtcp_avgrtd_ms, c.b_rtcp_avgrtd_mult10 / 10 AS b_rtcp_avgrtd_ms,
       c.a_last_rtp_from_end, c.b_last_rtp_from_end,
       CASE WHEN c.a_saddr IS NULL THEN NULL
            WHEN c.a_saddr BETWEEN INET_ATON('10.0.0.0') AND INET_ATON('10.255.255.255')
              OR c.a_saddr BETWEEN INET_ATON('172.16.0.0') AND INET_ATON('172.31.255.255')
              OR c.a_saddr BETWEEN INET_ATON('192.168.0.0') AND INET_ATON('192.168.255.255')
            THEN INET_NTOA(c.a_saddr) ELSE 'public' END AS a_rtp_src,
       CASE WHEN c.b_saddr IS NULL THEN NULL
            WHEN c.b_saddr BETWEEN INET_ATON('10.0.0.0') AND INET_ATON('10.255.255.255')
              OR c.b_saddr BETWEEN INET_ATON('172.16.0.0') AND INET_ATON('172.31.255.255')
              OR c.b_saddr BETWEEN INET_ATON('192.168.0.0') AND INET_ATON('192.168.255.255')
            THEN INET_NTOA(c.b_saddr) ELSE 'public' END AS b_rtp_src,
       c.response_time_100, c.response_time_xxx, c.max_retransmission_invite, c.id_sensor
FROM voipmonitor.cdr c
LEFT JOIN voipmonitor.cdr_sip_response r ON r.id = c.lastSIPresponse_id
LEFT JOIN voipmonitor.cdr_reason rs ON rs.id = c.reason_sip_text_id
LEFT JOIN voipmonitor.cdr_reason rq ON rq.id = c.reason_q850_text_id;

-- SIP Call-ID of each call (fbasename). Confirmed 2026-12-03: for Asterisk-side leg it looks like <hex>@<private-ip>:5070.
CREATE OR REPLACE SQL SECURITY DEFINER VIEW grok_voip_views.v_voip_cdr_next AS
SELECT n.cdr_ID AS cdr_id, n.calldate, n.fbasename AS sip_call_id, n.match_header
FROM voipmonitor.cdr_next n;

CREATE OR REPLACE SQL SECURITY DEFINER VIEW grok_voip_views.v_voip_cdr_rtp AS
SELECT t.cdr_ID AS cdr_id, t.calldate, t.`index` AS stream_index,
       CASE WHEN t.saddr IS NULL THEN NULL
            WHEN t.saddr BETWEEN INET_ATON('10.0.0.0') AND INET_ATON('10.255.255.255')
              OR t.saddr BETWEEN INET_ATON('172.16.0.0') AND INET_ATON('172.31.255.255')
              OR t.saddr BETWEEN INET_ATON('192.168.0.0') AND INET_ATON('192.168.255.255')
            THEN INET_NTOA(t.saddr) ELSE 'public' END AS src,
       t.sport AS src_port,
       CASE WHEN t.daddr IS NULL THEN NULL
            WHEN t.daddr BETWEEN INET_ATON('10.0.0.0') AND INET_ATON('10.255.255.255')
              OR t.daddr BETWEEN INET_ATON('172.16.0.0') AND INET_ATON('172.31.255.255')
              OR t.daddr BETWEEN INET_ATON('192.168.0.0') AND INET_ATON('192.168.255.255')
            THEN INET_NTOA(t.daddr) ELSE 'public' END AS dst,
       t.dport AS dst_port, t.received, t.loss, t.firsttime AS first_time, t.payload AS payload_type,
       t.maxjitter_mult10 / 10 AS max_jitter_ms, t.duration
FROM voipmonitor.cdr_rtp t;

-- SIP history (request/response sequence + timing). UNVERIFIED columns of cdr_sip_request: id, request.
CREATE OR REPLACE SQL SECURITY DEFINER VIEW grok_voip_views.v_voip_sip_history AS
SELECT h.cdr_ID AS cdr_id, h.calldate, h.`time`, q.request AS request, p.lastSIPresponse AS response,
       h.SIPresponseNum AS response_num
FROM voipmonitor.cdr_siphistory h
LEFT JOIN voipmonitor.cdr_sip_request q ON q.id = h.SIPrequest_id
LEFT JOIN voipmonitor.cdr_sip_response p ON p.id = h.SIPresponse_id;

-- Sensors: ONLY harmless columns. The base table holds host/port and remote_mysql_* credentials: never exposed.
CREATE OR REPLACE SQL SECURITY DEFINER VIEW grok_voip_views.v_voip_sensors AS
SELECT s.id_sensor, s.name, s.interface, s.timezone_name, s.`disable` AS disabled
FROM voipmonitor.sensors s;

-- Sensor log notices (no `confirmed` column: there is nothing to confirm through this server).
CREATE OR REPLACE SQL SECURITY DEFINER VIEW grok_voip_views.v_voip_sensor_log AS
SELECT l.`time`, l.id_sensor, l.`type`, l.subject, l.message
FROM voipmonitor.log_sensor l;
