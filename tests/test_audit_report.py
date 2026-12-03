import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import audit_report as ar  # noqa: E402


def test_report_counts_and_filters(tmp_path, capsys):
    p = tmp_path / "audit.log"
    lines = [
        {"time": "2099-01-01T00:00:00+00:00", "client_ip": "1.1.1.1", "token_id": "abcd1234", "tool": "get_call",
         "args": {"call_id": "x"}, "ticket_id": "SIP-1", "count": None, "duration_ms": 3, "result": "ok"},
        {"time": "2099-01-01T00:00:01+00:00", "client_ip": "1.1.1.1", "token_id": "abcd1234", "tool": "search_logs",
         "args": {}, "ticket_id": "SIP-2", "count": 5, "duration_ms": 9, "result": "error: invalid service"},
        {"time": "2099-01-01T00:00:02+00:00", "client_ip": "9.9.9.9", "token_id": "-", "event": "rejected", "reason": "bad_token"},
    ]
    p.write_text("\n".join(json.dumps(x) for x in lines) + "\nnot json\n")
    s = ar.summarise(list(ar.read_events(str(p))))
    assert s["tool_calls"] == 2 and s["rejected_requests"] == 1 and s["errors"] == 1
    assert dict(s["by_ticket"]) == {"SIP-1": 1, "SIP-2": 1} and dict(s["rejected_by_reason"]) == {"bad_token": 1}
    assert ar.main(["--file", str(p), "--ticket", "SIP-1"]) == 0
    assert "tool_calls=1" in capsys.readouterr().out
    assert ar.main(["--file", str(p), "--tail", "2"]) == 0
    assert "search_logs" in capsys.readouterr().out
