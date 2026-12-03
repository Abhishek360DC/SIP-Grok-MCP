import gzip
import hashlib
import os
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sip_grok_mcp import audit, db, ratelimit  # noqa: E402
from sip_grok_mcp.config import Settings, set_settings  # noqa: E402

TOKEN = "gmcp_test_token_value_0123456789abcdefghij"
TOKEN2 = "gmcp_second_token_value_9876543210zyxwvuts"
H = lambda t: hashlib.sha256(t.encode()).hexdigest()  # noqa: E731


class FakeConn:
    """Records every statement; returns canned rows keyed by view name."""
    log: list = []
    rows: dict = {}
    conns: list = []          # "main" / "voip": which connection profile was opened

    def cursor(self):
        return self

    def execute(self, sql, params=None):
        FakeConn.log.append((sql, params))
        self._sql = sql

    def fetchall(self):
        for name, rows in FakeConn.rows.items():
            if name in self._sql:
                return rows
        return []

    def rollback(self):
        pass

    def close(self):
        pass


@pytest.fixture()
def env(tmp_path, monkeypatch):
    logs = tmp_path / "logs"
    (logs / "asterisk").mkdir(parents=True)
    (logs / "var").mkdir()
    (logs / "app").mkdir()
    s = Settings(
        enabled=True, token_hashes=[H(TOKEN)], enable_db=True, enable_logs=True,
        audit_log=str(tmp_path / "audit.log"), log_tz="UTC", db_socket="", rate_per_min=1000,
        log_sources={
            "asterisk": [{"dir": str(logs / "asterisk"), "ts": "asterisk",
                          "include": r"^(full|messages)(\.\d+)?(\.gz)?$"}],
            "opensips": [{"dir": str(logs / "var"), "ts": "iso", "include": r"^opensips\.log(\.\d+)?(\.gz)?$"}],
            "rtpengine": [{"journal_unit": "ngcp-rtpengine-daemon", "ts": "iso"}],
            "sip-trunk": [{"dir": str(logs / "app"), "ts": "app",
                           "include": r"^[A-Za-z0-9_.\-]+\.log(\.\d{4}-\d{2}-\d{2})?(\.gz)?$",
                           "exclude": r"(daily_key|client_auth|audit)"}],
        },
        service_units={"asterisk": "asterisk", "opensips": "opensips", "rtpengine": "ngcp-rtpengine-daemon"},
    )
    set_settings(s)
    ratelimit.reset()
    FakeConn.log, FakeConn.rows, FakeConn.conns = [], {}, []
    monkeypatch.setattr(db, "connect", lambda: (FakeConn.conns.append("main"), FakeConn())[1])
    monkeypatch.setattr(db, "connect_voip", lambda: (FakeConn.conns.append("voip"), FakeConn())[1])
    s.dirs = logs
    yield s
    set_settings(None)


def write(path, text, mtime=None):
    Path(path).write_text(text)
    if mtime:
        os.utime(path, (mtime, mtime))


def write_gz(path, text):
    with gzip.open(path, "wb") as f:
        f.write(text.encode())


def read_audit(s):
    import json
    p = Path(s.audit_log)
    return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []
