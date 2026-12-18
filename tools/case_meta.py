#!/usr/bin/env python3
"""Shared case metadata for the four fixed cases and any analyzer-created case.

A case directory may declare `report/profile.txt` (ssh|web_sqli|dns_tunnel|c2_beacon|
unknown) and `report/base.txt` (the pcap/flow basename, e.g. `case05`). The committed
cases keep their historical names and are mapped here; new cases need no code changes.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

DEFAULT_CASES = [
    "case01_ssh_sessions", "case02_web_sqli",
    "case03_dns_tunnel", "case04_c2_beacon",
]
DEFAULT_BASE = {
    "case01_ssh_sessions": "case01", "case02_web_sqli": "case02",
    "case03_dns_tunnel": "case03", "case04_c2_beacon": "case04",
}
DEFAULT_PROFILE = {
    "case01_ssh_sessions": "ssh", "case02_web_sqli": "web_sqli",
    "case03_dns_tunnel": "dns_tunnel", "case04_c2_beacon": "c2_beacon",
}
PROFILES = set(DEFAULT_PROFILE.values()) | {"unknown"}
TITLES = {
    "ssh": "SSH session reconstruction",
    "web_sqli": "SQL injection and CSV exfiltration over HTTP",
    "dns_tunnel": "DNS tunnelling",
    "c2_beacon": "Periodic TLS beaconing on a non-standard port",
    "unknown": "Generic network-session reconstruction",
}


def case_path(case):
    """Accept a case name, a case directory name, or a path under cases/."""
    p = Path(case)
    if p.is_absolute() or p.exists():
        return p
    return ROOT / "cases" / case


def read_meta(case, key):
    p = case_path(case) / "report" / f"{key}.txt"
    return p.read_text().strip() if p.exists() else None


def base(case):
    return read_meta(case, "base") or DEFAULT_BASE.get(case) or Path(case).name


def profile(case):
    p = read_meta(case, "profile")
    if p in PROFILES:
        return p
    return DEFAULT_PROFILE.get(case, "unknown")


def cases(argv):
    """Command-line case list, defaulting to the four committed cases."""
    return list(argv) if argv else list(DEFAULT_CASES)


def all_cases():
    """Committed cases plus every analyzer-created case (has report/profile.txt)."""
    found = list(DEFAULT_CASES)
    for d in sorted((ROOT / "cases").iterdir()):
        if d.is_dir() and (d / "report/profile.txt").exists() and d.name not in found:
            found.append(d.name)
    return found
