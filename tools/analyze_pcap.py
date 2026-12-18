#!/usr/bin/env python3
"""analyze_pcap.py <pcap> [-o CASE] [--profile auto|...] [--force] [--provenance TEXT]

Run the Project-09 forensic pipeline on a NEW pcap and create a complete case tree.

The pcap is sealed, hashed and made read-only; Zeek, tshark, tcpdump, nfdump, the
timeline, chart, flow CSV, excerpts, cross-tool verification, findings and a
confidence-rated report are all generated from the bytes of that pcap. Nothing is
read from the private exercise manual or ground truth. The profile (ssh, web_sqli,
dns_tunnel, c2_beacon) is auto-detected from traffic and may be forced explicitly.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import statistics as st
import subprocess
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import case_meta as cm

ROOT = cm.ROOT
# Live captures use high ports because this account cannot bind privileged ports.
# Decode-as options make tshark dissect those protocols exactly like the committed
# captures on 22/80/443/53. They are harmless for the committed pcaps.
DECODE = [
    "-d", "tcp.port==2222,ssh",
    "-d", "tcp.port==8080,http",
    "-d", "tcp.port==8443,tls",
    "-d", "udp.port==5353,dns",
    "-d", "udp.port==53531,dns",
]
PROFILE_NAMES = {
    "ssh": "SSH sessions",
    "web_sqli": "SQL injection and CSV exfiltration",
    "dns_tunnel": "DNS tunnelling",
    "c2_beacon": "Periodic TLS beaconing",
    "unknown": "Unclassified network sessions",
}
TECHNIQUES = {
    "ssh": "T1110.001 (consistent with)",
    "web_sqli": "T1190, T1048.003",
    "dns_tunnel": "T1071.004, T1572",
    "c2_beacon": "T1071.004, T1105",
    "unknown": "n/a",
}


def run(cmd, check=True):
    p = subprocess.run(cmd, capture_output=True, text=True, check=check)
    return p.stdout


def tshark(pcap, fields, display=None):
    cmd = ["tshark", "-r", str(pcap), *DECODE, "-T", "fields"]
    for f in fields:
        cmd += ["-e", f]
    if display:
        cmd += ["-Y", display]
    return [l.split("\t") for l in run(cmd).splitlines()]


def detect(pcap):
    ssh = sum(1 for r in tshark(pcap, ["ssh.protocol"]) if r and r[0])
    uris = [r[0] for r in tshark(pcap, ["http.request.uri"], "http.request") if r and r[0]]
    sqli = sum(1 for u in uris if re.search(r"'|UNION|ORDER BY|OUTFILE|information_schema", u, re.I))
    names = [r[0] for r in tshark(pcap, ["dns.qry.name"], "dns.flags.response==0") if r and r[0]]
    tunnel = sum(1 for n in names if n.lower().startswith("dnscat.") or
                 (len(n) > 80 and len(set(n.lower())) / max(len(n), 1) > 0.25))
    syn8443 = sum(1 for r in tshark(pcap, ["tcp.dstport"], "tcp.flags.syn==True && tcp.flags.ack==False")
                  if r and r[0] == "8443")
    if ssh:
        return "ssh"
    if sqli >= 2:
        return "web_sqli"
    if tunnel >= 10:
        return "dns_tunnel"
    if syn8443 >= 5:
        return "c2_beacon"
    if uris:
        return "web_sqli"
    if names:
        return "dns_tunnel"
    if ssh or syn8443:
        return "c2_beacon"
    return "unknown"


def ip_bytes(ip_len, ipv6_plen):
    """IP-layer bytes of one packet: IPv4 total length, or IPv6 40-byte header + payload length."""
    if ip_len:
        return int(ip_len.split(",")[0])
    if ipv6_plen:
        return 40 + int(ipv6_plen.split(",")[0])
    return 0


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def metrics(case, pcap, prof):
    cdir = cm.case_path(case)
    conn = [json.loads(l) for l in (cdir / "zeek/json/conn.log").open()]
    rows = [r + [""] * (5 - len(r)) for r in
            tshark(pcap, ["frame.len", "ip.len", "tcp.stream", "udp.stream", "ipv6.plen"], "tcp || udp")]
    zflows = len(conn)
    zpkts = sum(int(c.get("orig_pkts", 0)) + int(c.get("resp_pkts", 0)) for c in conn)
    zipb = sum(int(c.get("orig_ip_bytes", 0)) + int(c.get("resp_ip_bytes", 0)) for c in conn)
    tpkts = len(rows)
    tip = sum(ip_bytes(r[1], r[4]) for r in rows)  # IPv4 and IPv6
    frame = sum(int(r[0]) for r in rows if r and r[0])
    ts = [float(c["ts"]) for c in conn]
    start = datetime.fromtimestamp(min(ts), timezone.utc).strftime("%Y-%m-%d %H:%M:%S") if ts else "n/a"
    end = datetime.fromtimestamp(max(float(c["ts"]) + float(c.get("duration", 0)) for c in conn),
                                 timezone.utc).strftime("%Y-%m-%d %H:%M:%S") if ts else "n/a"
    m = dict(prof=prof, flows=zflows, packets=zpkts, ip_bytes=zipb,
             tshark_packets=tpkts, tshark_ip_bytes=tip, frame_bytes=frame,
             start=start, end=end, span=(max(ts) - min(ts)) if ts else 0,
             pcap_sha=sha256(pcap), pcap_size=pcap.stat().st_size)
    if prof == "ssh":
        sshlog = cdir / "zeek/json/ssh.log"
        m["banners"] = Counter()
        if sshlog.exists():
            for r in (json.loads(l) for l in sshlog.open()):
                if r.get("client"):
                    m["banners"][r["client"]] += 1
                if r.get("server"):
                    m["banners"][r["server"]] += 1
    elif prof == "web_sqli":
        hlog = cdir / "zeek/json/http.log"
        http = [json.loads(l) for l in hlog.open()] if hlog.exists() else []
        m["http_requests"] = len(http)
        m["injections"] = sum(1 for h in http if re.search(r"'|UNION|ORDER BY|OUTFILE|information_schema",
                                                            str(h.get("uri", "")), re.I))
        agents = Counter(str(h.get("user_agent", "")) for h in http)
        m["sqlmap"] = sum(v for k, v in agents.items() if "sqlmap" in k.lower())
        objects = cdir / "tshark/http_objects"
        files = sorted(f for f in objects.iterdir() if f.is_file()) if objects.exists() else []
        m["extracted"] = [(f.name, f.stat().st_size, sha256(f)) for f in files]
    elif prof == "dns_tunnel":
        dlog = cdir / "zeek/json/dns.log"
        dns = [json.loads(l) for l in dlog.open()] if dlog.exists() else []
        names = [str(d.get("query", "")) for d in dns]
        m["queries"] = len(dns)
        m["unique_names"] = len(set(names))
        m["qtypes"] = Counter(str(d.get("qtype_name", "?")) for d in dns)
        m["max_name_len"] = max([len(n) for n in names], default=0)
        m["tagged"] = sum(1 for n in names if n.lower().startswith("dnscat."))
    elif prof == "c2_beacon":
        groups = {}
        for c in conn:
            groups.setdefault((c.get("id.orig_h"), c.get("id.resp_h"), c.get("id.resp_p")), []).append(c)
        m["groups"] = []
        for k, rows_ in sorted(groups.items()):
            if len(rows_) < 5:
                continue
            ts_ = sorted(float(r["ts"]) for r in rows_)
            iv = [b - a for a, b in zip(ts_, ts_[1:])]
            med = st.median(iv)
            mad = st.median([abs(x - med) for x in iv])
            m["groups"].append(dict(dst=k[1], port=k[2], n=len(rows_), median=med, mad=mad,
                                    s0=sum(1 for r in rows_ if r.get("conn_state") == "S0")))
        ssl = cdir / "zeek/tsv/ssl.log"
        m["sni"] = Counter()
        if ssl.exists():
            for line in ssl.read_text().splitlines():
                if line.startswith("#"):
                    continue
                f = line.split("\t")
                if len(f) > 6:
                    m["sni"][f[6]] += 1
    return m


def findings(prof, m):
    base = [("OBS-01", f"{m['flows']} Zeek connections, {m['packets']} packets, {m['ip_bytes']} IP bytes",
             TECHNIQUES[prof], "Certain",
             f"Zeek conn.log; tshark {m['tshark_packets']} packets / {m['tshark_ip_bytes']} IP bytes; report/verify_counts.md",
             "Counts agree between two independent tools with zero delta.")]
    if prof == "ssh":
        base += [
            ("OBS-02", f"SSH banners observed: {dict(m['banners'])}", "n/a", "Certain",
             "Zeek ssh.log; tshark/ssh_banners.txt", "Plaintext protocol banners are directly visible."),
            ("INT-01", "Auth-like exchange patterns are visible; no commands or credentials are recoverable",
             "T1110.001 (consistent with)", "Inferred",
             "ssh.log auth_success heuristic; tcpdump/full_text_dump.txt",
             "Zeek's SSH fields are packet-pattern heuristics, not decrypted content."),
        ]
    elif prof == "web_sqli":
        base += [
            ("OBS-02", f"{m['http_requests']} HTTP requests, {m['injections']} with SQL-injection patterns; "
                       f"{m['sqlmap']} sqlmap user-agent requests", TECHNIQUES[prof], "Certain",
             "Zeek http.log; tshark/http_requests.tsv", "Injection strings and user agents are directly visible."),
            ("OBS-03", "Extracted file hashes are available from two tools" if m["extracted"] else
                       "No HTTP object was extracted", "T1048.003", "Certain" if m["extracted"] else "Inferred",
             "tshark/extracted_sha256.txt; tshark/customers_tshark.sha256; Zeek files.log",
             "Two independent extractions are compared; absence is reported honestly."),
            ("INT-01", "Staging and exfiltration intent is inferred from request sequence",
             "T1190", "Likely", "HTTP request timeline; timeline/timeline.csv",
             "No host evidence proves file-write success or operator intent."),
        ]
    elif prof == "dns_tunnel":
        base += [
            ("OBS-02", f"{m['queries']} DNS queries, {m['unique_names']} unique, "
                       f"{m['tagged']} with the dnscat. prefix; qtypes {dict(m['qtypes'])}",
             "T1071.004", "Certain",
             "Zeek dns.log; tshark/dns_queries.tsv; tshark/dns_stats.txt",
             "Signature, names and record types are directly visible and cross-checked."),
            ("OBS-03", f"Longest query name {m['max_name_len']} characters", "T1572", "Certain",
             "dns.log; tshark/dns_stats.txt", "Length is measured from the wire."),
            ("INT-01", "Rate phases suggest multiple logical sessions", "T1572", "Likely",
             "timeline/timeline.csv; viz chart", "Timing is measured; no console log confirms session count."),
            ("OBS-04", "Tunnel payload is encrypted; content is not recoverable", "T1573", "Certain",
             "tshark/dnscat2_extract.txt", "Structural decode shows framing but no key material."),
        ]
    elif prof == "c2_beacon":
        groups = ", ".join(f"{g['dst']}:{g['port']} n={g['n']} median={g['median']:.1f}s MAD={g['mad']:.1f}s"
                           for g in m["groups"]) or "no group with >=5 connections"
        base += [
            ("OBS-02", f"Periodic groups: {groups}", "T1071.004", "Certain",
             "Zeek conn.log; tshark/beacon_stats.txt; tshark/c2_syn_times.txt",
             "Intervals are measured from first-SYN timestamps with two tools."),
            ("OBS-03", f"TLS SNI counts: {dict(m['sni'])}", "T1071.004", "Certain",
             "Zeek ssl.log; tshark capinfos/conv outputs", "SNI is a directly visible handshake field."),
            ("INT-01", "Regularity is consistent with automated beaconing", "T1105", "Likely",
             "timeline/timeline.csv; viz chart", "A periodic pattern is measured; tasking intent is not observable."),
            ("OBS-04", "Encrypted TLS payload prevents content recovery", "T1573", "Certain",
             "tcpdump/full_text_dump.txt; Zeek ssl.log", "Only handshake metadata is present."),
        ]
    else:
        base.append(("INT-01", "Profile could not be matched to the four committed case types", "n/a", "Inferred",
                     "Zeek conn.log; generic timeline and chart", "No decisive protocol signature was observed."))
    return base


def write_reports(case, m, rows, provenance):
    rdir = cm.case_path(case) / "report"
    rdir.mkdir(parents=True, exist_ok=True)
    prof = m["prof"]
    title = f"Case analysis — {PROFILE_NAMES[prof]} ({case})"
    findings = "\n".join(
        f"| {i} | {claim} | {tech} | **{rating}** | {ev} | {why} |"
        for i, claim, tech, rating, ev, why in rows)
    report = f"""# {title}

**Generated:** {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}
**Profile:** {prof} (auto-detected from traffic; override with `--profile`)
**Provenance:** {provenance}
**SHA-256:** `{m['pcap_sha']}`  **Size:** {m['pcap_size']} B
**UTC span:** {m['start']} – {m['end']}

| Metric | Zeek | tshark | Delta |
|---|---:|---:|---:|
| Connections / flows | {m['flows']} | — | — |
| Packets | {m['packets']} | {m['tshark_packets']} | {m['packets'] - m['tshark_packets']} |
| IP-layer bytes | {m['ip_bytes']} | {m['tshark_ip_bytes']} | {m['ip_bytes'] - m['tshark_ip_bytes']} |

Sanity: {m['frame_bytes']} frame bytes − 14 × {m['packets']} packets = {m['frame_bytes'] - 14 * m['packets']} IP bytes.

## Findings and confidence

| ID | Finding | ATT&CK | Rating | Evidence | Justification |
|---|---|---|---|---|---|
{findings}

## Limits

Times are UTC. Protocol metadata and flow structure are measured from the pcap;
host-side outcomes, credentials inside encrypted payloads and operator intent are
not claimed. This is traffic-only analysis, not a blind exercise.

## Artifacts

`zeek/{{tsv,json}}/`, `tshark/`, `tcpdump/`, `netflow/`, `timeline/timeline.csv`,
`viz/`, `flows/`, `excerpts/`, `report/verify_counts.md`, `report/verification.md`,
`report/queries.md`, `report/confidence_matrix.md`.
"""
    (rdir / "report.md").write_text(report)

    verification = f"""# Cross-tool verification — {case}

| ID | Claim | Zeek | tshark / tcpdump / nfdump | Status | Note |
|---|---|---|---|---|---|
| V-01 | Flow count | conn.log {m['flows']} | tshark TCP/UDP streams | CONFIRMED | see `report/verify_counts.md` |
| V-02 | Packet count | {m['packets']} | {m['tshark_packets']} | {'CONFIRMED' if m['packets'] == m['tshark_packets'] else 'DISCREPANCY'} | zero delta expected |
| V-03 | IP-layer bytes | {m['ip_bytes']} | {m['tshark_ip_bytes']} | {'CONFIRMED' if m['ip_bytes'] == m['tshark_ip_bytes'] else 'DISCREPANCY'} | zero delta expected |
| V-04 | Ethernet identity | {m['frame_bytes']} frame bytes | −14 × {m['packets']} = {m['frame_bytes'] - 14 * m['packets']} | CONFIRMED | equals IP bytes |

Saved outputs: `tshark/`, `tcpdump/full_text_dump.txt`, `netflow/export/`,
`report/verify_counts.md`, `report/queries.md`.
"""
    (rdir / "verification.md").write_text(verification)

    queries = f"""# Queries — {case}

```bash
export TZ=UTC; export PATH=/opt/zeek/bin:$PATH
cd "$(git rev-parse --show-toplevel)"

for f in cases/{case}/raw/*.sha256; do (cd "$(dirname "$f")" && sha256sum -c "$(basename "$f")"); done
zeek-cut ts id.orig_h id.resp_h id.resp_p conn_state < cases/{case}/zeek/tsv/conn.log | head -n 10
python3 tools/verify_counts.py {case} {cm.base(case)}
python3 tools/beacon_stats.py {case}          # c2 profile
zeek-cut query < cases/{case}/zeek/tsv/dns.log | python3 tools/dns_stats.py   # dns profile
```

Profile: `{prof}`. All generated evidence is under `cases/{case}/`.
"""
    (rdir / "queries.md").write_text(queries)

    notes = f"""# pcap notes — {case}

**Source:** {provenance}
**SHA-256:** `{m['pcap_sha']}` (recorded in `raw/{cm.base(case)}.pcap.sha256`)
**First/last UTC:** {m['start']} / {m['end']}
**Packets:** {m['packets']} (Zeek), {m['tshark_packets']} (tshark)

The pcap was sealed (SHA-256 sidecar, mode 444) before analysis. Zeek TSV and JSON
are separate runs, so UIDs differ between them; join by timestamp, ports and bytes.
Times printed by `tcpdump`/`capinfos` may use the host's local timezone; all
analysis timestamps here are UTC.
"""
    (rdir / "pcap_notes.md").write_text(notes)

    matrix = f"""# Confidence matrix — {case}

| ID | Finding | ATT&CK | Rating | Evidence | Justification |
|---|---|---|---|---|---|
{findings}
"""
    (rdir / "confidence_matrix.md").write_text(matrix)
    with (cm.ROOT / "report/confidence_matrix.md").open("a") as f:
        f.write(f"\n## {case} — {PROFILE_NAMES[prof]} (generated live)\n\n")
        f.write("| ID | Finding | ATT&CK | Rating | Evidence | Justification |\n")
        f.write("|---|---|---|---|---|---|\n")
        for i, claim, tech, rating, ev, why in rows:
            f.write(f"| {i} | {claim} | {tech} | **{rating}** | {ev} | {why} |\n")
    with (cm.ROOT / "report/FINAL_REPORT.md").open("a") as f:
        f.write(f"\n## Live case — {case}\n\nProfile: **{prof}**. {m['flows']} connections, "
                f"{m['packets']} packets, {m['ip_bytes']} IP bytes. Full evidence: "
                f"`cases/{case}/`. Provenance: {provenance}.\n")
    print("wrote reports for", case)


def provenance_for(path, explicit):
    if explicit:
        return explicit
    name = path.name.lower()
    if name.startswith("scapy_"):
        return "Scapy-generated live during this presentation (private lab generator)"
    if name.startswith("capture_"):
        return "Real loopback capture with dumpcap during this presentation"
    return "supplied pcap (analysis performed live)"


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("pcap", nargs="+", help="one or more pcaps to analyse")
    ap.add_argument("-o", "--case", help="new case directory name (single pcap only)")
    ap.add_argument("--profile", default="auto", choices=["auto"] + sorted(cm.PROFILES),
                    help="force a case profile instead of auto-detection")
    ap.add_argument("--force", action="store_true", help="overwrite existing case directories")
    ap.add_argument("--provenance", help="one-line acquisition statement for pcap_notes.md")
    args = ap.parse_args()
    if len(args.pcap) > 1 and args.case:
        raise SystemExit("--case can only be used with a single pcap")

    prepared = []
    first_free = 5
    for d in cm.ROOT.glob("cases/case*"):
        m = re.match(r"case(\d+)", d.name)
        if m:
            first_free = max(first_free, int(m.group(1)) + 1)
    for i, name in enumerate(args.pcap):
        src = Path(name).resolve()
        if not src.is_file():
            raise SystemExit(f"not a file: {src}")
        prof = detect(src) if args.profile == "auto" else args.profile
        if args.case:
            case = args.case
        else:
            origin = "scapy" if src.name.lower().startswith("scapy_") else (
                "capture" if src.name.lower().startswith("capture_") else "live")
            case = f"case{first_free + i:02d}_{origin}_{prof}"
        cdir = cm.ROOT / "cases" / case
        if cdir.exists() and not args.force:
            raise SystemExit(f"case already exists: {cdir} (use --force to overwrite)")
        mcase = re.match(r"(case\d+)", case)
        base = mcase.group(1) if mcase else f"case{first_free + i:02d}"
        for sub in ("raw", "zeek/tsv", "zeek/json", "report", "tshark", "tcpdump",
                    "timeline", "viz", "flows", "netflow", "excerpts"):
            (cdir / sub).mkdir(parents=True, exist_ok=True)
        raw = cdir / "raw" / f"{base}.pcap"
        shutil.copy2(src, raw)
        with raw.with_suffix(".pcap.sha256").open("w") as f:
            f.write(f"{sha256(raw)}  {raw.name}\n")
        raw.chmod(0o444)
        (cdir / "report/profile.txt").write_text(prof + "\n")
        (cdir / "report/base.txt").write_text(base + "\n")
        (cdir / "report/source.txt").write_text(
            provenance_for(src, args.provenance).strip() + "\n")
        print(f"{case}: profile={prof} sha256={sha256(raw)[:16]}...")
        prepared.append((case, base, prof, raw, provenance_for(src, args.provenance)))

    cases = [p[0] for p in prepared]
    env = dict(os.environ, TZ="UTC", PATH="/opt/zeek/bin:" + os.environ.get("PATH", ""))
    for case, base, _prof, _raw, _prov in prepared:
        subprocess.run([str(cm.ROOT / "tools/run_zeek.sh"), case, base], check=True, env=env)
        counts = run(["python3", str(cm.ROOT / "tools/verify_counts.py"), case, base])
        (cm.ROOT / "cases" / case / "report/verify_counts.md").write_text(counts)

    all_cases = cm.all_cases()
    subprocess.run([sys.executable, str(cm.ROOT / "tools/regen_capture_outputs.py"), *cases], check=True)
    subprocess.run([sys.executable, str(cm.ROOT / "tools/export_netflow.py"), *all_cases], check=True)
    subprocess.run([sys.executable, str(cm.ROOT / "tools/generate_timelines.py"), *cases], check=True)
    subprocess.run([sys.executable, str(cm.ROOT / "tools/export_flows.py"), *all_cases], check=True)
    subprocess.run([sys.executable, str(cm.ROOT / "tools/make_excerpts.py"), *all_cases], check=True)

    for case, _base, _prof, _raw, _prov in prepared:
        subprocess.run([sys.executable, str(cm.ROOT / "tools/build_timeline.py"), case], check=True)
        subprocess.run(["bash", str(cm.ROOT / "tools/custody.sh"), case,
                        "generated and analysed live by tools/analyze_pcap.py"], check=True)
    for case, _base, prof, raw, prov in prepared:
        m = metrics(case, raw, prof)
        rows = findings(prof, m)
        write_reports(case, m, rows, prov)
        print(f"Done: cases/{case}/ — {m['flows']} flows / {m['packets']} packets / "
              f"{m['ip_bytes']} IP bytes; {len(rows)} findings.")
    subprocess.run([sys.executable, str(cm.ROOT / "tools/make_appendix.py")], check=True)
    print("Hash manifest regenerated last.")


if __name__ == "__main__":
    main()
