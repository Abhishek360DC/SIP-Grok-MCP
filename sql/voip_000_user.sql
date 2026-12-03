-- SIP-GROK-MCP: VoIPmonitor read-only DB user. A DBA runs this by hand AFTER sql/voip_001_views.sql.
-- Replace the password placeholder on the SERVER only; never commit a real password.
-- VoIPmonitor's DB is on the SAME host as this server (voipmonitor.conf: mysqlhost=localhost), so localhost/socket only;
-- no network access and no SSL requirement. Do NOT widen the host pattern.
CREATE DATABASE IF NOT EXISTS grok_voip_views CHARACTER SET utf8mb4;

CREATE USER IF NOT EXISTS 'grok_voip_ro'@'localhost' IDENTIFIED BY '__SET_A_LONG_RANDOM_PASSWORD__'
  WITH MAX_USER_CONNECTIONS 3;

-- The schema contains ONLY the six masked views. No grant on voipmonitor.* base tables, no write grant.
GRANT SELECT ON grok_voip_views.* TO 'grok_voip_ro'@'localhost';
-- Statement timeout (5 s) and READ ONLY transactions are enforced by the server on every connection.
