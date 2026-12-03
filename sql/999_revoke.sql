-- Instant DB kill switch. Run by hand. Drops the user; the views (harmless without a user) can stay.
DROP USER IF EXISTS 'grok_ro'@'localhost';
-- Full cleanup (optional):
-- DROP DATABASE IF EXISTS grok_views;
