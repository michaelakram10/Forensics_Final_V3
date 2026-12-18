#!/usr/bin/env python3
"""Command-line access to the same three report modes as the dashboard.

  python3 tools/forensics_app/cli.py cases [--force]          # Case Library bundles + CASES_REPORT.md
  python3 tools/forensics_app/cli.py pcap FILE [--no-zeek] [--provenance TEXT]
                                                               # seal + analyse + report (output/pcap/<job>/)
Real-time sessions are started from the dashboard or with ./realtime.sh live|demo.
"""
import argparse
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import casedata as CD  # noqa: E402
import jobs as J  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("cases", help="regenerate the Case Library reports")
    c.add_argument("--force", action="store_true", help="re-analyse even if cached")
    p = sub.add_parser("pcap", help="analyse a pcap and write a report bundle")
    p.add_argument("file")
    p.add_argument("--no-zeek", action="store_true")
    p.add_argument("--provenance", default="")
    a = ap.parse_args()
    if a.cmd == "cases":
        out = CD.write_overview_report(force=a.force)
        print("Case Library overview:", CD.rel(out))
        for f in CD.CASES:
            print("  ", CD.rel(CD.bundle_dir(f)) + "/REPORT.md")
        return
    src = Path(a.file)
    if not src.is_file():
        raise SystemExit(f"no such file: {src}")
    jobs = J.Jobs()
    with src.open("rb") as fh:
        j = jobs.submit(fh, src.name, a.provenance, zeek=not a.no_zeek)
    print(f"job {j['id']}  sha256 {j['sha256']}")
    while j["status"] not in ("done", "error"):
        print(f"\r  {j['stage']:<12} {j['packets']:>9,} packets", end="", flush=True)
        time.sleep(0.5)
    print()
    if j["status"] == "error":
        raise SystemExit(j["error"])
    print("Verdicts:", ", ".join(f"{k} {v}" for k, v in j["verdicts"].items()))
    print("Report:  ", j["report_dir"] + "/REPORT.md")


if __name__ == "__main__":
    main()
