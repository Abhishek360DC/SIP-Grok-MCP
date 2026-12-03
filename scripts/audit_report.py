#!/usr/bin/env python3
"""Summarise the Grok audit trail (JSON lines written by the MCP server).

  python3 scripts/audit_report.py                      # all of audit.log (+ rotated .1 and .gz)
  python3 scripts/audit_report.py --days 1             # last 24 h
  python3 scripts/audit_report.py --ticket SIP-268     # everything done for one ticket
  python3 scripts/audit_report.py --tail 20            # most recent 20 events
  python3 scripts/audit_report.py --file /path/audit.log
Read-only: it only reads the log.
"""
import argparse
import glob
import gzip
import json
import os
from collections import Counter
from datetime import datetime, timedelta, timezone

DEFAULT = os.environ.get("GROK_MCP_AUDIT_LOG", "/var/log/sip-grok-mcp/audit.log")


def read_events(path: str):
    for p in sorted(glob.glob(path + "*")):
        opener = gzip.open if p.endswith(".gz") else open
        with opener(p, "rt", encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    yield json.loads(line)
                except ValueError:
                    continue


def summarise(events: list) -> dict:
    calls = [e for e in events if "tool" in e]
    rej = [e for e in events if e.get("event") == "rejected"]
    return {
        "total_events": len(events), "tool_calls": len(calls), "rejected_requests": len(rej),
        "errors": sum(1 for e in calls if str(e.get("result", "")).startswith("error")),
        "by_tool": Counter(e["tool"] for e in calls).most_common(),
        "by_ticket": Counter(e.get("ticket_id") or "(no ticket)" for e in calls).most_common(),
        "rejected_by_reason": Counter(e.get("reason", "?") for e in rej).most_common(),
        "by_client_ip": Counter(e.get("client_ip", "-") for e in events).most_common(),
        "by_token_id": Counter(e.get("token_id", "-") for e in events).most_common(),
        "calls_without_ticket": sum(1 for e in calls if not e.get("ticket_id")),
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--file", default=DEFAULT)
    ap.add_argument("--days", type=float)
    ap.add_argument("--ticket")
    ap.add_argument("--tail", type=int)
    a = ap.parse_args(argv)
    ev = list(read_events(a.file))
    if a.days:
        cut = (datetime.now(timezone.utc) - timedelta(days=a.days)).isoformat()
        ev = [e for e in ev if e.get("time", "") >= cut]
    if a.ticket:
        ev = [e for e in ev if e.get("ticket_id") == a.ticket]
    if a.tail:
        for e in ev[-a.tail:]:
            args = json.dumps(e.get("args", {}), ensure_ascii=False)[:120]
            print(f'{e.get("time","")[:19]}Z {e.get("client_ip","-"):>15} tok={e.get("token_id","-")} '
                  f'{e.get("tool", e.get("reason","rejected")):<16} {e.get("ticket_id") or "-":<10} '
                  f'n={e.get("count")} {e.get("duration_ms","")}ms {e.get("result", e.get("event"))} {args}')
        return 0
    s = summarise(ev)
    print(f'events={s["total_events"]}  tool_calls={s["tool_calls"]}  rejected={s["rejected_requests"]}  '
          f'errors={s["errors"]}  calls_without_ticket={s["calls_without_ticket"]}')
    for k in ("by_tool", "by_ticket", "rejected_by_reason", "by_client_ip", "by_token_id"):
        print(f"\n{k}:")
        for name, n in s[k]:
            print(f"  {n:6}  {name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
