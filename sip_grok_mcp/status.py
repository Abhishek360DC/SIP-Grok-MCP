"""Read-only service status: `systemctl is-active <unit>` with a fixed argv and units taken
ONLY from config. Can report state; cannot start/stop/restart anything."""
import subprocess

from .config import get_settings
from .logs import newest_log_time


def is_active(unit: str) -> str:
    try:
        r = subprocess.run(["systemctl", "is-active", unit], capture_output=True, text=True,
                           timeout=5, shell=False)
        out = (r.stdout or "").strip()
        return out if out in {"active", "inactive", "failed", "activating", "deactivating", "unknown"} else "unknown"
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"


def service_status() -> list:
    s = get_settings()
    out = []
    for svc in sorted(set(s.log_sources) | set(s.service_units)):
        unit = s.service_units.get(svc)
        out.append({"service": svc,
                    "process": is_active(unit) if unit else "not_systemd_managed",
                    "last_log_write": newest_log_time(svc) if s.enable_logs else None})
    return out
