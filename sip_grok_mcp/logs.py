"""Allowlisted, masked, bounded log reading.

* Only files inside configured dirs matching an include regex; real paths are resolved and
  must stay directly inside the (resolved) directory -> no '..', no symlink escape, no subdirs.
* Only plain text or .gz; binary files are skipped.
* Window, line, output and scan-byte limits. Every line is masked BEFORE the query filter.
* rtpengine (journald only) uses a fixed-argv `journalctl -u <allowlisted unit>`: no shell,
  no user-supplied argument other than validated timestamps.
"""
import gzip
import os
import re
import subprocess
import time
from datetime import datetime
from zoneinfo import ZoneInfo

from .config import get_settings
from .masking import LineMasker
from .validation import fail

_TS = {
    "asterisk": re.compile(r"^\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\]"),
    "iso": re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"),
    "app": re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})(?:,(\d{3}))?"),
}
_SAFE_NAME = re.compile(r"^[A-Za-z0-9_.\-]+$")
_PROBE = 64 * 1024


def parse_ts(style: str, line: str, tz: ZoneInfo):
    m = _TS[style].match(line)
    if not m:
        return None
    raw = m.group(1).replace(",", ".")
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    if style == "app" and m.group(2):
        dt = dt.replace(microsecond=int(m.group(2)) * 1000)
    return dt if dt.tzinfo else dt.replace(tzinfo=tz)


# ---------------------------------------------------------------- source / file selection
def enabled_services() -> list:
    s = get_settings()
    return sorted(s.log_sources) if s.enable_logs else []


def _check_enabled(service: str) -> list:
    s = get_settings()
    if not s.enable_logs:
        fail("log access is disabled")
    if service not in s.log_sources:
        fail(f"unknown service; choose one of: {', '.join(sorted(s.log_sources))}")
    return s.log_sources[service]


def is_plain_text(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            return b"\x00" not in f.read(512)
    except OSError:
        return False


def safe_files(src: dict) -> list:
    """[(real_path, mtime)] of readable allowlisted files for one 'dir' source, oldest first."""
    root = os.path.realpath(src["dir"])
    inc = re.compile(src["include"])
    exc = re.compile(src["exclude"]) if src.get("exclude") else None
    out = []
    try:
        entries = list(os.scandir(root))
    except OSError:
        return []
    for e in entries:
        name = e.name
        if not _SAFE_NAME.match(name) or not inc.search(name) or (exc and exc.search(name)):
            continue
        real = os.path.realpath(e.path)
        if os.path.dirname(real) != root or not os.path.isfile(real):     # symlink/traversal escape
            continue
        if not real.endswith(".gz") and not is_plain_text(real):
            continue
        try:
            out.append((real, os.stat(real).st_mtime))
        except OSError:
            continue
    return sorted(out, key=lambda t: t[1])


# ---------------------------------------------------------------- scanning
class Collector:
    def __init__(self, query, limit, raw_query: bool = False):
        s = get_settings()
        self.tz = ZoneInfo(s.log_tz)
        self.raw_query = raw_query      # trace_call_logs only: match the (validated) call id on the raw line
        self.mask = LineMasker()
        self.q = query.lower() if query else None
        self.limit = min(limit, s.log_max_lines)
        self.max_bytes = s.log_max_output_bytes
        self.max_chars = s.log_max_line_chars
        self.max_scan = s.log_max_scan_bytes
        self.lines: list = []
        self.out_bytes = 0
        self.scanned = 0
        self.truncated = None

    def full(self) -> bool:
        return self.truncated is not None

    def feed(self, ts: datetime, fname: str, raw_line: str) -> None:
        raw_line = raw_line.rstrip("\r\n")
        line = self.mask(raw_line)                           # mask first ...
        hay = raw_line if self.raw_query else line           # ... then filter on the masked line (no secret oracle)
        if self.q and self.q not in hay.lower():
            return
        ts = ts.astimezone(self.tz)
        line = line[: self.max_chars]
        size = len(line.encode("utf-8", "replace")) + 64
        if len(self.lines) >= self.limit:
            self.truncated = "line_limit"
        elif self.out_bytes + size > self.max_bytes:
            self.truncated = "size_limit"
        else:
            self.lines.append({"ts": ts.isoformat(), "file": fname, "line": line})
            self.out_bytes += size

    def scan_cost(self, n: int) -> bool:
        self.scanned += n
        if self.scanned > self.max_scan:
            self.truncated = self.truncated or "scan_limit"
        return self.truncated is not None


def _ts_at(f, offset: int, style: str, tz):
    """First parseable timestamp at/after offset (skips the partial line)."""
    f.seek(offset)
    if offset:
        f.readline()
    for _ in range(200):
        raw = f.readline()
        if not raw:
            return None
        ts = parse_ts(style, raw.decode("utf-8", "replace"), tz)
        if ts:
            return ts
    return None


def _start_offset(f, size: int, frm: datetime, style: str, tz) -> int:
    lo, hi = 0, size
    while hi - lo > _PROBE:
        mid = (lo + hi) // 2
        ts = _ts_at(f, mid, style, tz)
        if ts is None or ts >= frm:
            hi = mid
        else:
            lo = mid
    return max(lo - _PROBE, 0)


def scan_file(path: str, style: str, frm: datetime, to: datetime, col: Collector) -> None:
    tz = ZoneInfo(get_settings().log_tz)
    fname = os.path.basename(path)
    gz = path.endswith(".gz")
    f = gzip.open(path, "rb") if gz else open(path, "rb")
    with f:
        if not gz:
            size = os.fstat(f.fileno()).st_size
            if size > 4 * _PROBE:
                f.seek(_start_offset(f, size, frm, style, tz))
        last = None
        for raw in f:
            if col.scan_cost(len(raw)):
                return
            line = raw.decode("utf-8", "replace")
            ts = parse_ts(style, line, tz) or last
            if ts is None:
                continue                                    # preamble before first timestamp
            last = ts
            if ts < frm:
                continue
            if ts >= to:
                return                                      # logs are chronological
            col.feed(ts, fname, line)
            if col.full():
                return


def scan_journal(unit: str, frm: datetime, to: datetime, col: Collector, style: str = "iso") -> None:
    tz = ZoneInfo(get_settings().log_tz)
    fmt = "%Y-%m-%d %H:%M:%S"
    argv = ["journalctl", "-u", unit, "--no-pager", "-q", "-o", "short-iso",
            "--since", frm.astimezone(tz).strftime(fmt), "--until", to.astimezone(tz).strftime(fmt)]
    try:
        p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, shell=False)
    except OSError:
        fail("rtpengine logs are not available on this host")
    started = time.monotonic()
    try:
        for raw in p.stdout:
            if col.scan_cost(len(raw)) or time.monotonic() - started > 15:
                break
            line = raw.decode("utf-8", "replace")
            ts = parse_ts(style, line, tz)
            if ts is None:
                continue
            col.feed(ts, unit, line)
            if col.full():
                break
    finally:
        p.kill()
        p.wait()


# ---------------------------------------------------------------- public API
def search(service: str, frm: datetime, to: datetime, query=None, limit: int = 500,
           raw_query: bool = False) -> dict:
    sources = _check_enabled(service)
    col = Collector(query, limit, raw_query)
    s = get_settings()
    for src in sources:
        if col.full():
            break
        if "journal_unit" in src:
            scan_journal(src["journal_unit"], frm, to, col, src.get("ts", "iso"))
            continue
        cutoff = frm.timestamp() - 60
        for path, mtime in safe_files(src):
            if mtime < cutoff:
                continue                                    # last written before the window began
            scan_file(path, src["ts"], frm, to, col)
            if col.full():
                break
    col.lines.sort(key=lambda d: d["ts"])
    return {"service": service, "from": frm.isoformat(), "to": to.isoformat(),
            "count": len(col.lines), "truncated": col.truncated, "scanned_bytes": col.scanned,
            "lines": col.lines}


def newest_log_time(service: str):
    """mtime of the newest allowlisted file for a service (no content read)."""
    best = None
    for src in get_settings().log_sources.get(service, []):
        if "dir" in src:
            for _, m in safe_files(src):
                best = m if best is None or m > best else best
    return datetime.fromtimestamp(best, ZoneInfo(get_settings().log_tz)).isoformat() if best else None
