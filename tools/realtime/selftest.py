#!/usr/bin/env python3
"""Regression test for the real-time detection engine.

Replays the four sealed case pcaps through the engine (no pacing, no dashboard)
and checks that each case raises the rules it should, and none it should not.
Writes report/REALTIME_TEST_RESULTS.md. Exit code 0 = all pass.

  python3 tools/realtime/selftest.py
"""
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
from detectors import Engine  # noqa: E402
from monitor import parse_line, tshark_cmd  # noqa: E402

CASES = [
    ("case01_ssh_sessions", "case01", {"SSH-001", "SSH-003"}, {"SSH-002", "NET-001", "C2-001"}),
    ("case02_web_sqli", "case02", {"WEB-001", "WEB-002", "WEB-003", "WEB-004", "WEB-005"}, {"C2-001", "NET-001"}),
    ("case03_dns_tunnel", "case03", {"DNS-001", "DNS-002"}, {"C2-001", "NET-001"}),
    ("case04_c2_beacon", "case04", {"C2-001", "C2-002", "C2-003"}, {"NET-001", "WEB-001"}),
]


def run_case(pcap: Path):
    eng = Engine()
    t0 = time.perf_counter()
    proc = subprocess.run(tshark_cmd(["-r", str(pcap)]), capture_output=True, text=True, check=True)
    n = 0
    first = None
    for line in proc.stdout.splitlines():
        p = parse_line(line)
        if p:
            first = first or p.ts
            n += 1
            eng.process(p)
    return eng, n, time.perf_counter() - t0, first


def main():
    rows, ok_all = [], True
    for case, base, expect, forbid in CASES:
        pcap = ROOT / "cases" / case / "raw" / f"{base}.pcap"
        eng, n, secs, first = run_case(pcap)
        fired = {a.rule for a in eng.order}
        missing, unexpected = expect - fired, fired & forbid
        ok = not missing and not unexpected
        ok_all &= ok
        lat = first
        rows.append((case, n, secs, sorted(fired), missing, unexpected, ok, eng, lat))
        print(f"{'PASS' if ok else 'FAIL'}  {case:22} {n:5} pkts  {secs:5.2f} s  fired={','.join(sorted(fired))}"
              + (f"  missing={missing}" if missing else "") + (f"  unexpected={unexpected}" if unexpected else ""))

    L = ["# Real-Time Detection Engine — Test Results\n",
         f"Generated {datetime.now(timezone.utc):%Y-%m-%d %H:%M:%SZ} by `tools/realtime/selftest.py`. "
         "Each sealed case pcap is streamed packet-by-packet through `tools/realtime/detectors.py` "
         "exactly as live traffic would be; timings use packet timestamps.\n",
         "| Case | Packets | Engine time (s) | Rules fired | Expected rules present | Forbidden rules absent | Result |",
         "|---|---:|---:|---|---|---|---|"]
    for case, n, secs, fired, missing, unexpected, ok, _, _ in rows:
        L.append(f"| {case} | {n:,} | {secs:.2f} | {', '.join(fired)} | {'yes' if not missing else 'missing ' + ', '.join(sorted(missing))} "
                 f"| {'yes' if not unexpected else 'FOUND ' + ', '.join(sorted(unexpected))} | **{'PASS' if ok else 'FAIL'}** |")
    L.append("\n## Alerts per case\n")
    for case, n, secs, fired, missing, unexpected, ok, eng, lat in rows:
        L.append(f"### {case}\n")
        L.append("| Rule | Severity | Title | Source → Target | ATT&CK | Hits | Time from first packet to alert |")
        L.append("|---|---|---|---|---|---:|---:|")
        for a in eng.order:
            L.append(f"| {a.rule} | {a.severity} | {a.title} | {a.src} → {a.dst} | {a.mitre} | {a.count} | "
                     f"{a.first_seen - lat:.1f} s |")
        L.append("")
    L.append(f"**Overall: {'ALL PASS' if ok_all else 'FAILURES PRESENT'}**\n")
    out = ROOT / "report" / "REALTIME_TEST_RESULTS.md"
    out.write_text("\n".join(L))
    print(f"\nWrote {out.relative_to(ROOT)} — {'ALL PASS' if ok_all else 'FAIL'}")
    sys.exit(0 if ok_all else 1)


if __name__ == "__main__":
    main()
