-- Instant VoIPmonitor-tools kill switch (database side). Run by hand.
DROP USER IF EXISTS 'grok_voip_ro'@'localhost';
-- Full cleanup (optional; the views are harmless without a user):
-- DROP DATABASE IF EXISTS grok_voip_views;
