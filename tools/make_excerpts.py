#!/usr/bin/env python3
"""make_excerpts.py [case ...] -> focused pcap excerpts under cases/<case>/excerpts/.

Excerpts are taken from the sealed originals with tshark display filters. They are
convenience copies for reviewers; the sealed full pcaps remain authoritative. Case
selection defaults to the four committed cases; analyzer-created cases work too via
their `report/profile.txt` and `report/base.txt` metadata.
"""
import subprocess
import sys

import case_meta as cm

FILTERS = {
    "ssh": [("ssh_22.pcap", "tcp.port == 22", "all SSH traffic on port 22")],
    "web_sqli": [
        ("http.pcap", "http", "all HTTP request/response traffic"),
        ("outfile.pcap", 'http.request.uri contains "OUTFILE"', "INTO OUTFILE staging request"),
        ("csv_download.pcap", 'http.request.uri contains "customers.csv"', "staged CSV download"),
    ],
    "dns_tunnel": [
        ("dns_tunnel.pcap", "udp.port == 53", "all DNS traffic to/from the resolver"),
        ("dnscat_queries.pcap", 'dns.qry.name contains "dnscat"', "dnscat2-tagged DNS queries"),
    ],
    "c2_beacon": [
        ("c2_8443.pcap", "tcp.port == 8443", "all C2-port traffic"),
        ("large_upload.pcap", "tcp.port == 8443 && tcp.len > 1000", "large upload/task packets on C2 port"),
    ],
    "unknown": [("all_traffic.pcap", None, "all captured packets (generic excerpt)")],
}


def run(cmd):
    subprocess.run(cmd, check=True, capture_output=True, text=True)


def main(argv=None):
    index = ["# Focused pcap excerpts", "",
             "Created from the sealed originals with `tshark -r <pcap> -Y <filter> -w <out>`. "
             "Each excerpt directory contains a `SHA256SUMS.txt`. The sealed full pcap in "
             "`raw/` remains authoritative.", "",
             "| Case | Excerpt | Filter | What it shows |", "|---|---|---|---|"]
    for case in cm.cases(argv or sys.argv[1:]):
        prof = cm.profile(case)
        base = cm.base(case)
        cdir = cm.case_path(case)
        src = cdir / "raw" / f"{base}.pcap"
        out_dir = cdir / "excerpts"
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "SHA256SUMS.txt").unlink(missing_ok=True)
        for suffix, flt, desc in FILTERS[prof]:
            name = f"{base}_{suffix}"
            dst = out_dir / name
            cmd = ["tshark", "-r", str(src)]
            if flt:
                cmd += ["-Y", flt]
            cmd += ["-w", str(dst)]
            run(cmd)
            digest = subprocess.run(["sha256sum", str(dst)], capture_output=True,
                                    text=True, check=True).stdout.split()[0]
            with (out_dir / "SHA256SUMS.txt").open("a") as f:
                f.write(f"{digest}  {name}\n")
            index.append(f"| {case} | `{name}` | `{flt or '(no filter)'}` | {desc} |")
            print(f"wrote {dst.relative_to(cm.ROOT)} ({digest[:12]}...)")
    index += ["", "The sealed full pcap in each `raw/` directory remains authoritative.", ""]
    (cm.ROOT / "report/excerpts_index.md").write_text("\n".join(index) + "\n")
    print("wrote report/excerpts_index.md")


if __name__ == "__main__":
    main()
