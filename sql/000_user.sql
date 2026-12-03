-- SIP-GROK-MCP: read-only DB user. A DBA reviews and runs this by hand (NOT run automatically).
-- Run AFTER sql/001_views.sql. Replace the password placeholder; keep it out of git.
-- The server is on the same host: localhost/socket only. Prefer pointing the MCP at the read replica if one exists.
-- NB: dev runs MariaDB 10.11 (this syntax works on MariaDB and MySQL 8).

CREATE DATABASE IF NOT EXISTS grok_views CHARACTER SET utf8mb4;

CREATE USER IF NOT EXISTS 'grok_ro'@'localhost' IDENTIFIED BY '__SET_A_LONG_RANDOM_PASSWORD__'
  WITH MAX_USER_CONNECTIONS 5;

-- grok_views contains ONLY the three masked views, so this is SELECT on those views and nothing else.
-- No grant on any base table, no write grant, no other schema.
GRANT SELECT ON grok_views.* TO 'grok_ro'@'localhost';

-- Statement timeout (5 s) and READ ONLY transactions are enforced by the server on every connection.
