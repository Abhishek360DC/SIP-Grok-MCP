"""Configuration from environment variables only. No secrets in code or git."""
import json
import os
from dataclasses import dataclass, field

_SUFFIX = r"\.log(\.\d{4}-\d{2}-\d{2})?(\.\d+)?(\.gz)?"
_NAME = r"[A-Za-z0-9_.\-]+"

# Defaults verified read-only against the dev server's directory listing (Dec 2026).
# Source kinds: {"dir": ..., "include": regex, "exclude": regex?, "ts": style}  -> files directly inside dir
#               {"journal_unit": "<systemd unit>"}                              -> fixed-argv journalctl
# App logs (SIP-Trunk-Code/app/logs) are split: "portal" = request_logger/app.all/*portal*,
# "sip-trunk" = everything else not excluded. Files that may carry credentials are excluded.
_APP_EXCLUDE = r"(daily_key|client_auth|audit|secret|token|otp|password)"
DEFAULT_LOG_SOURCES = {
    "asterisk": [{"dir": "/var/log/asterisk", "ts": "asterisk",
                  "include": r"^(full|messages|security)(\.\d+)?(\.gz)?$"}],
    "opensips": [{"dir": "/var/log", "ts": "iso",
                  "include": r"^opensips\.log(\.\d+)?(\.gz)?$"}],
    "rtpengine": [{"journal_unit": "ngcp-rtpengine-daemon", "ts": "iso"}],
    "sip-trunk": [{"dir": "/var/www/html/SIP-Trunk-Code/app/logs", "ts": "app",
                   "include": "^" + _NAME + _SUFFIX + "$",
                   "exclude": _APP_EXCLUDE + r"|portal|^(request_logger|app\.all)\."}],
    "portal": [{"dir": "/var/www/html/SIP-Trunk-Code/app/logs", "ts": "app",
                "include": r"^((request_logger|app\.all)|" + _NAME + r"portal" + _NAME + r")" + _SUFFIX + "$",
                "exclude": _APP_EXCLUDE}],
}
DEFAULT_SERVICE_UNITS = {"asterisk": "asterisk", "opensips": "opensips",
                         "rtpengine": "ngcp-rtpengine-daemon"}
LOOPBACK = {"127.0.0.1", "::1", "localhost"}


def _bool(name: str, default: bool) -> bool:
    return os.environ.get(name, str(default)).strip().lower() in ("1", "true", "yes", "on")


def _int(name: str, default: int) -> int:
    return int(os.environ.get(name, default))


def _json(name: str, default):
    raw = os.environ.get(name)
    return json.loads(raw) if raw else default


@dataclass
class Settings:
    enabled: bool = field(default_factory=lambda: _bool("GROK_MCP_ENABLED", True))
    token_hashes: list = field(default_factory=lambda: [
        h.strip().lower() for h in os.environ.get("GROK_MCP_TOKEN_SHA256", "").split(",") if h.strip()][:2])
    enable_db: bool = field(default_factory=lambda: _bool("ENABLE_DB", True))
    enable_logs: bool = field(default_factory=lambda: _bool("ENABLE_LOGS", True))
    host: str = field(default_factory=lambda: os.environ.get("GROK_MCP_HOST", "127.0.0.1"))
    port: int = field(default_factory=lambda: _int("GROK_MCP_PORT", 8765))
    allowed_hosts: list = field(default_factory=lambda: [
        h.strip() for h in os.environ.get("GROK_MCP_ALLOWED_HOSTS", "127.0.0.1:*,localhost:*").split(",") if h.strip()])
    rate_per_min: int = field(default_factory=lambda: _int("GROK_MCP_RATE_PER_MIN", 60))
    audit_log: str = field(default_factory=lambda: os.environ.get("GROK_MCP_AUDIT_LOG", "/var/log/sip-grok-mcp/audit.log"))
    # database (MariaDB/MySQL), user grok_ro, unix socket preferred
    db_socket: str = field(default_factory=lambda: os.environ.get("GROK_DB_SOCKET", "/run/mysqld/mysqld.sock"))
    db_host: str = field(default_factory=lambda: os.environ.get("GROK_DB_HOST", "localhost"))
    db_port: int = field(default_factory=lambda: _int("GROK_DB_PORT", 3306))
    db_user: str = field(default_factory=lambda: os.environ.get("GROK_DB_USER", "grok_ro"))
    db_password: str = field(default_factory=lambda: os.environ.get("GROK_DB_PASSWORD", ""))
    db_name: str = field(default_factory=lambda: os.environ.get("GROK_DB_NAME", "grok_views"))
    db_timeout_s: int = field(default_factory=lambda: _int("GROK_DB_TIMEOUT_S", 5))
    # VoIPmonitor (read-only views in schema grok_voip_views, own DB user grok_voip_ro). OFF unless enabled.
    enable_voipmonitor: bool = field(default_factory=lambda: _bool("ENABLE_VOIPMONITOR", False))
    voip_db_socket: str = field(default_factory=lambda: os.environ.get("GROK_VOIP_DB_SOCKET", "/run/mysqld/mysqld.sock"))
    voip_db_host: str = field(default_factory=lambda: os.environ.get("GROK_VOIP_DB_HOST", "localhost"))
    voip_db_port: int = field(default_factory=lambda: _int("GROK_VOIP_DB_PORT", 3306))
    voip_db_user: str = field(default_factory=lambda: os.environ.get("GROK_VOIP_DB_USER", "grok_voip_ro"))
    voip_db_password: str = field(default_factory=lambda: os.environ.get("GROK_VOIP_DB_PASSWORD", ""))
    voip_db_name: str = field(default_factory=lambda: os.environ.get("GROK_VOIP_DB_NAME", "grok_voip_views"))
    voip_unit: str = field(default_factory=lambda: os.environ.get("GROK_VOIP_UNIT", "voipmonitor"))
    # logs
    log_tz: str = field(default_factory=lambda: os.environ.get("GROK_LOG_TZ", "Asia/Kolkata"))
    log_sources: dict = field(default_factory=lambda: _json("GROK_MCP_LOG_SOURCES", DEFAULT_LOG_SOURCES))
    service_units: dict = field(default_factory=lambda: _json("GROK_MCP_SERVICE_UNITS", DEFAULT_SERVICE_UNITS))
    log_max_window_s: int = 2 * 3600
    log_max_lines: int = 500
    log_max_output_bytes: int = 2 * 1024 * 1024        # response size cap
    log_max_scan_bytes: int = field(default_factory=lambda: _int("GROK_MCP_MAX_SCAN_BYTES", 64 * 1024 * 1024))
    log_max_line_chars: int = 2000
    calls_max_window_s: int = 24 * 3600

    def validate(self) -> None:
        if self.host not in LOOPBACK:
            raise SystemExit("GROK_MCP_HOST must be loopback; expose only through nginx on 443")


_settings: Settings | None = None


def get_settings() -> Settings:
    global _settings
    if _settings is None:
        _settings = Settings()
    return _settings


def set_settings(s: "Settings | None") -> None:
    """Test hook."""
    global _settings
    _settings = s
