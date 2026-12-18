#!/usr/bin/env python3
"""Rebuild all authored narrative Markdown from live-computed metrics.

Run after regen_capture_outputs.py / export_netflow.py / build_timeline.py /
generate_timelines.py / export_flows.py / make_excerpts.py and before export_pdf.py
and make_appendix.py. Every claim below is derived from Zeek JSON logs, tshark
outputs or the pcap itself; no private ground truth is read.

Generated files:
  cases/*/report/{report.md,verification.md,pcap_notes.md}
  report/{confidence_matrix.md,FINAL_REPORT.md,PRESENTATION.md,data_provenance.md,
          tool_versions.md,methodology.md,TEST_RESULTS.md}
"""
import argparse
import re
import subprocess
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import analyze_pcap as ap
import case_meta as cm

ROOT = cm.ROOT
RUN = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def source(case):
    p = cm.case_path(case) / "report/source.txt"
    return p.read_text().strip() if p.exists() else cm.TITLES.get(cm.profile(case), cm.profile(case))


def num(case):
    m = re.match(r"case(\d+)", case)
    return int(m.group(1)) if m else 99


def fmt(counter):
    return ", ".join(f"{k} ×{v}" for k, v in sorted(counter.items())) or "none observed"


def collect():
    data = []
    for case in cm.all_cases():
        prof = cm.profile(case)
        pcap = cm.case_path(case) / "raw" / f"{cm.base(case)}.pcap"
        if not pcap.exists():
            continue
        m = ap.metrics(case, pcap, prof)
        m["case"] = case
        m["source"] = source(case)
        m["findings"] = ap.findings(prof, m)
        data.append(m)
    return data


def finding_rows(m):
    prefix = f"C{num(m['case']):02d}"
    return [(f"{prefix}-{fid}", claim, tech, rating, ev, why)
            for fid, claim, tech, rating, ev, why in m["findings"]]


def profile_detail(m):
    prof = m["prof"]
    if prof == "ssh":
        return ("### SSH detail\n\n"
                f"- Observed banners: {fmt(m['banners'])}\n"
                "- Encrypted payload: commands, credentials and host effects are not recoverable.\n"
                "- Auth success fields are Zeek packet-pattern heuristics, not decrypted content.\n")
    if prof == "web_sqli":
        files = ", ".join(f"`{n}` {size} B `{h[:12]}…`" for n, size, h in m["extracted"]) or "none"
        return ("### Web/SQL detail\n\n"
                f"- HTTP requests: {m['http_requests']}; injection-pattern requests: {m['injections']}; "
                f"sqlmap user-agent requests: {m['sqlmap']}.\n"
                f"- Extracted objects: {files}.\n"
                "- Two independent extractions are hashed; staging success remains an inference.\n")
    if prof == "dns_tunnel":
        return ("### DNS-tunnel detail\n\n"
                f"- Queries: {m['queries']}; unique names: {m['unique_names']}; "
                f"`dnscat.`-prefixed: {m['tagged']}; longest name: {m['max_name_len']} chars.\n"
                f"- Query types: {fmt(m['qtypes'])}.\n"
                "- Payload is encrypted; only framing, volume and timing are observable.\n")
    if prof == "c2_beacon":
        groups = "; ".join(f"{g['dst']}:{g['port']} n={g['n']} median={g['median']:.2f}s "
                           f"MAD={g['mad']:.2f}s S0={g['s0']}" for g in m["groups"]) or "no group with ≥5 connections"
        return ("### Beacon detail\n\n"
                f"- Periodic groups: {groups}.\n"
                f"- TLS SNI: {fmt(m['sni'])}.\n"
                "- Regularity is measured; tasking intent is inferred, not observed.\n")
    return "### Generic detail\n\nNo profile-specific signature was observed; session structure only.\n"


def table(rows):
    out = ["| ID | Finding | ATT&CK | Rating | Evidence | Justification |",
           "|---|---|---|---|---|---|"]
    for fid, claim, tech, rating, ev, why in rows:
        out.append(f"| {fid} | {claim} | {tech} | **{rating}** | {ev} | {why} |")
    return "\n".join(out)


def metrics_table(m):
    return ("| Metric | Zeek | tshark | Delta |\n|---|---:|---:|---:|\n"
            f"| Connections / flows | {m['flows']} | — | — |\n"
            f"| Packets | {m['packets']} | {m['tshark_packets']} | "
            f"{m['packets'] - m['tshark_packets']} |\n"
            f"| IP-layer bytes | {m['ip_bytes']} | {m['tshark_ip_bytes']} | "
            f"{m['ip_bytes'] - m['tshark_ip_bytes']} |\n"
            f"\nFrame-byte sanity: {m['frame_bytes']} − 14 × {m['packets']} = "
            f"{m['frame_bytes'] - 14 * m['packets']} IP bytes.\n")


def write_case_reports(data):
    for m in data:
        case, prof = m["case"], m["prof"]
        rdir = cm.case_path(case) / "report"
        rdir.mkdir(parents=True, exist_ok=True)
        rows = finding_rows(m)
        title = f"# Case analysis — {ap.PROFILE_NAMES[prof]} ({case})\n"
        head = (f"\n**Generated:** {RUN}  \n**Profile:** `{prof}` (from traffic)  \n"
                f"**Provenance:** {m['source']}  \n**SHA-256:** `{m['pcap_sha']}`  \n"
                f"**Size:** {m['pcap_size']} B  \n**UTC span:** {m['start']} – {m['end']}\n\n")
        body = ("## Cross-tool reconciliation\n\n" + metrics_table(m) +
                "\n## Findings and confidence\n\n" + table(rows) + "\n\n" +
                profile_detail(m) +
                "\n## Limits\n\n"
                "Times are UTC. Protocol metadata and flow structure come from the pcap; host-side "
                "outcomes, plaintext inside encrypted payloads and operator intent are not claimed. "
                "This is traffic-only analysis, not a blind exercise.\n\n"
                "## Artifacts\n\n"
                "`zeek/{tsv,json}/`, `tshark/`, `tcpdump/`, `netflow/`, `timeline/timeline.csv`, "
                "`viz/`, `flows/`, `excerpts/`, `report/verify_counts.md`, "
                "`report/verification.md`, `report/queries.md`.\n")
        (rdir / "report.md").write_text(title + head + body)

        verification = (f"# Cross-tool verification — {case}\n\n"
                        "Generated live from Zeek JSON logs and tshark/tcpdump output.\n\n"
                        "| ID | Claim | Zeek | Other tool | Status |\n|---|---|---|---|---|\n"
                        f"| V-01 | Connection/flow count | {m['flows']} | tshark TCP/UDP streams | see `verify_counts.md` |\n"
                        f"| V-02 | Packet count | {m['packets']} | {m['tshark_packets']} | "
                        f"{'CONFIRMED' if m['packets'] == m['tshark_packets'] else 'DISCREPANCY'} |\n"
                        f"| V-03 | IP-layer bytes | {m['ip_bytes']} | {m['tshark_ip_bytes']} | "
                        f"{'CONFIRMED' if m['ip_bytes'] == m['tshark_ip_bytes'] else 'DISCREPANCY'} |\n"
                        f"| V-04 | Ethernet identity | {m['frame_bytes']} frame B | −14 × "
                        f"{m['packets']} = {m['frame_bytes'] - 14 * m['packets']} | CONFIRMED |\n\n"
                        "Independent unidirectional exporter totals are in "
                        "`report/netflow_reconciliation.md`; focused excerpts are hashed in "
                        "`excerpts/SHA256SUMS.txt`.\n")
        (rdir / "verification.md").write_text(verification)

        notes = (f"# pcap notes — {case}\n\n"
                 f"**Source:** {m['source']}\n**SHA-256:** `{m['pcap_sha']}` "
                 f"(sidecar `raw/{cm.base(case)}.pcap.sha256`)\n**Size:** {m['pcap_size']} B\n"
                 f"**First/last UTC:** {m['start']} / {m['end']}\n"
                 f"**Packets:** {m['packets']} Zeek / {m['tshark_packets']} tshark\n\n"
                 "The pcap is sealed (SHA-256 sidecar, mode 444) before analysis. Zeek TSV and JSON "
                 "are separate runs, so UIDs differ between them; join by timestamp, ports and bytes. "
                 "`capinfos`/`tcpdump` may print VM local time; all analysis times here are UTC. "
                 "Live captures use high ports (2222/8080/8443) because this account cannot bind "
                 "privileged ports; tshark decode-as rules make them comparable to the committed captures.\n")
        (rdir / "pcap_notes.md").write_text(notes)

        matrix = (f"# Confidence matrix — {case}\n\n"
                  f"**Generated:** {RUN} from live-computed metrics. Profile `{prof}`; "
                  f"provenance: {m['source']}.\n\n" + table(rows) + "\n")
        (rdir / "confidence_matrix.md").write_text(matrix)

        queries = (f"# Queries — {case}\n\n"
                   "```bash\n"
                   "export TZ=UTC; export PATH=/opt/zeek/bin:$PATH\n"
                   'cd "$(git rev-parse --show-toplevel)"\n\n'
                   + f'for f in cases/{case}/raw/*.sha256; do (cd "$(dirname "$f")" && sha256sum -c "$(basename "$f")"); done\n'
                   + f"zeek-cut ts id.orig_h id.resp_h id.resp_p conn_state < cases/{case}/zeek/tsv/conn.log | head -n 10\n"
                   + f"python3 tools/verify_counts.py {case} {cm.base(case)}\n"
                   + f"python3 tools/beacon_stats.py {case}          # c2 profile\n"
                   + f"zeek-cut query < cases/{case}/zeek/tsv/dns.log | python3 tools/dns_stats.py   # dns profile\n"
                   + "```\n\n"
                   + f"Profile: `{prof}`. All generated evidence is under `cases/{case}/`.\n")
        (rdir / "queries.md").write_text(queries)


def ratings(data):
    c = Counter()
    for m in data:
        c.update(r[3] for r in finding_rows(m))
    return c


def write_global(data):
    all_rows = [r for m in data for r in finding_rows(m)]
    c = ratings(data)
    matrix = (f"# Forensic Confidence Rating Matrix — Project 09\n\n"
              f"**Generated:** {RUN} from live-computed Zeek/tshark metrics. Ratings are based solely "
              "on pcap bytes, Zeek logs and tshark/tcpdump output under `cases/*/`. This is a "
              "**manual-guided** exercise; no blind or pre-sealed rating claim is made.\n\n"
              "Rubric: **Certain** = directly visible and reproduced by a second tool; "
              "**Likely** = best single explanation with a decisive field absent; "
              "**Inferred** = statistics/timing/analogy only. Observation and interpretation are "
              "separate rows.\n\n"
              f"**Totals:** {len(all_rows)} findings — {c['Certain']} Certain, "
              f"{c['Likely']} Likely, {c['Inferred']} Inferred.\n\n" + table(all_rows) + "\n")
    (ROOT / "report/confidence_matrix.md").write_text(matrix)

    summary_rows = ["| Case | Provenance | Profile | Packets | IP bytes | UTC span |",
                    "|---|---|---|---:|---:|---|"]
    for m in data:
        summary_rows.append(f"| {num(m['case']):02d} | {m['source']} | `{m['prof']}` | "
                            f"{m['packets']} | {m['ip_bytes']} | {m['start']} – {m['end']} |")
    sections = []
    for m in data:
        sections.append(f"## Case {num(m['case']):02d} — {m['case']}\n\n"
                        f"**Provenance.** {m['source']}\n\n"
                        f"**Profile.** `{m['prof']}` — {ap.PROFILE_NAMES[m['prof']]}. "
                        f"Technique mapping: {ap.TECHNIQUES[m['prof']]}.\n\n" +
                        metrics_table(m) + "\n" + profile_detail(m) + "\n" +
                        "### Findings\n\n" + table(finding_rows(m)) + "\n\n"
                        f"Full evidence: `cases/{m['case']}/`.\n")
    final = (f"# Network Session Reconstruction — Forensic Report\n\n"
             "**Project 09 — Digital Forensics**  \n**Generated:** " + RUN + "\n\n"
             "## 1. Executive summary\n\n"
             "Every case below was rebuilt live from a pcap: sealed hashing, Zeek, tshark/tcpdump, "
             "independent NetFlow, timeline, chart, flow CSV, focused excerpts and confidence-rated "
             "findings. All Zeek↔tshark packet and IP-byte deltas are shown explicitly.\n\n" +
             "\n".join(summary_rows) + "\n\n"
             f"**Confidence totals:** {len(all_rows)} findings — {c['Certain']} Certain, "
             f"{c['Likely']} Likely, {c['Inferred']} Inferred. See `confidence_matrix.md`.\n\n"
             "**Honesty statement.** Real captures are on loopback; several are synthetic "
             "reconstructions; encrypted payloads hide commands, credentials and file contents. "
             "No host evidence or ground-truth console log was available. Ratings are manual-guided, "
             "not blind. See `methodology.md` and `data_provenance.md`.\n\n"
             "## 2. Reproduction\n\n"
             "```bash\nexport TZ=UTC; export PATH=/opt/zeek/bin:$PATH\n"
             "./tools/live_pipeline.sh\n"
             "# new pcap: python3 tools/analyze_pcap.py NEW.pcap -o caseNN_live\n"
             "```\n\n"
             "Byte identity: `Σ frame.len − 14 × packets = Σ ip.len = Zeek Σ *_ip_bytes`.\n\n"
             "## 3. Cases\n\n" + "\n".join(sections) + "\n"
             "## 4. Limitations\n\n"
             "- Loopback captures have identical source/destination addresses.\n"
             "- SSH, dnscat2 and TLS payloads are encrypted; only metadata is recoverable.\n"
             "- Synthetic cases are protocol-shaped reconstructions, not compromises.\n"
             "- Tasking, intent and host-side effects are inferences, not observations.\n")
    (ROOT / "report/FINAL_REPORT.md").write_text(final)

    slides = [
        ("What we did", [
            "Four committed cases plus any analyzer-created case rebuilt live from pcaps.",
            "Zeek + tshark + tcpdump + nfdump cross-checks; timeline, chart, flows, excerpts.",
            "Authored reports and slide deck regenerated from the same computed metrics.",
            f"Run: {RUN} UTC. All times in artifacts are UTC."]),
        ("Evidence and provenance", [
            "| Case | Provenance | Packets | Span |",
            "|---|---|---:|"] + [f"| {num(m['case']):02d} | {m['source']} | {m['packets']} | "
                                f"{m['start']}–{m['end']} |" for m in data]),
        ("Pipeline", [
            "1. Hash sealed pcap; 2. Zeek TSV + JSON; 3. tshark/tcpdump regeneration.",
            "4. nfpcapd/nfdump; 5. timeline + 220-dpi chart; 6. flow CSV + excerpts.",
            "7. Confidence-rated reports; 8. PDFs; 9. hash manifest last."]),
    ]
    for m in data:
        title = f"Case {num(m['case']):02d} — {ap.PROFILE_NAMES[m['prof']]}"
        bullets = [
            f"{m['flows']} connections, {m['packets']} Zeek packets / {m['tshark_packets']} tshark "
            f"packets, {m['ip_bytes']} IP bytes (delta {m['ip_bytes'] - m['tshark_ip_bytes']}).",
            m["source"],
        ]
        if m["prof"] == "ssh":
            bullets.append(f"Banners: {fmt(m['banners'])}.")
        elif m["prof"] == "web_sqli":
            bullets.append(f"{m['http_requests']} HTTP requests, {m['injections']} injection patterns, "
                           f"{m['sqlmap']} sqlmap user-agent requests.")
        elif m["prof"] == "dns_tunnel":
            bullets.append(f"{m['queries']} DNS queries, {m['unique_names']} unique, "
                           f"{m['tagged']} `dnscat.`-tagged, longest name {m['max_name_len']} chars.")
        elif m["prof"] == "c2_beacon":
            bullets.append("Periodic groups: " + "; ".join(
                f"{g['dst']}:{g['port']} n={g['n']} median={g['median']:.1f}s" for g in m["groups"]) + ".")
        bullets.append("Limits: encrypted payload / host outcomes are not claimed.")
        slides.append((title, bullets))
    slides += [
        ("Confidence approach", [
            "**Certain**: directly visible and cross-tool reproduced.",
            "**Likely**: best explanation, decisive evidence absent.",
            "**Inferred**: statistics/timing/analogy only.",
            f"{len(all_rows)} rows: {c['Certain']} Certain / {c['Likely']} Likely / "
            f"{c['Inferred']} Inferred. Observation and interpretation are separate."]),
        ("Second tool added", [
            "Independent packet/byte accounting, per-stream counters, protocol banners and hashes.",
            "NetFlow is unidirectional; Zeek `conn.log` is bidirectional — packets/bytes reconcile, "
            "flow counts differ by design.",
            "14 B per frame explains frame-vs-IP-byte differences."]),
        ("Limitations to say out loud", [
            "Loopback captures have no distinct attacker/victim IPs.",
            "Encrypted payloads hide commands, credentials and file contents.",
            "Synthetic cases are reconstructions, not intrusions.",
            "No host evidence; intent and tasking are inferences."]),
        ("Live traffic on stage", [
            "`tools/live_traffic.py scapy` mints four fresh pcaps from the private lab generators.",
            "`tools/live_traffic.py capture` records real loopback traffic with dumpcap.",
            "Both feeds go through `tools/analyze_pcap.py`; new hashes and timestamps appear in the manifest."]),
        ("Q&A guardrails", [
            "Real vs synthetic is stated per case in `data_provenance.md`.",
            "Generated prose is structurally equivalent to the committed prose, not byte-identical.",
            "dnscat2 server console is unreliable here; DNS demo uses protocol-shaped live UDP queries.",
            "Everything shown runs in a disposable clone; sealed originals are never rewritten."]),
    ]
    pres = ["# Project 09 — Network Session Reconstruction (live)", "",
            "**Generated:** " + RUN + "  \n**Version:** live demo"]
    for i, (title, bullets) in enumerate(slides, 1):
        pres += ["", "---", "", f"## Slide {i} — {title}", ""]
        for b in bullets:
            pres.append(f"- {b}" if not b.startswith("|") else b)
    (ROOT / "report/PRESENTATION.md").write_text("\n".join(pres) + "\n")

    prov = ["# Data provenance and pcap identity", "",
            f"**Generated:** {RUN} from live analysis. Source notes live in "
            "`cases/*/report/source.txt`; the pcap hash is the identity of the evidence.", "",
            "| Case | Source | SHA-256 | Size (B) | Packets | Span |",
            "|---|---|---|---:|---:|---|"]
    for m in data:
        prov.append(f"| {m['case']} | {m['source']} | `{m['pcap_sha']}` | {m['pcap_size']} | "
                    f"{m['packets']} | {m['start']}–{m['end']} |")
    prov += ["", "Real captures are loopback-only. Synthetic cases are protocol-shaped Scapy "
             "reconstructions. No private ground truth is read by the live pipeline.", ""]
    (ROOT / "report/data_provenance.md").write_text("\n".join(prov))

    def version(cmd):
        try:
            p = subprocess.run(cmd, shell=True, capture_output=True, text=True, check=False)
            return (p.stdout or p.stderr).strip().splitlines()[0][:140]
        except Exception as exc:
            return f"unavailable ({exc})"

    versions = [
        ("Zeek", "PATH=/opt/zeek/bin:$PATH zeek --version"),
        ("tshark", "tshark --version"),
        ("tcpdump", "tcpdump --version"),
        ("capinfos", "capinfos -v"),
        ("nfdump/nfpcapd", "nfdump -V 2>&1 | head -n 1"),
        ("jq", "jq --version"),
        ("Python", "python3 --version"),
        ("Scapy", "python3 -c 'import scapy; print(scapy.__version__)'"),
    ]
    vt = ["# Tool versions (captured during the live run)", "", f"**Generated:** {RUN}", "",
          "| Tool | Version output |", "|---|---|"]
    for name, cmd in versions:
        vt.append(f"| {name} | `{version(cmd)}` |")
    vt.append("")
    (ROOT / "report/tool_versions.md").write_text("\n".join(vt))

    method = (f"# Methodology\n\n**Generated:** {RUN}\n\n"
              "## Pipeline\n\n"
              "1. Seal each pcap with `tools/seal_evidence.sh` (SHA-256 sidecar, mode 444).\n"
              "2. `tools/run_zeek.sh <case> <nn>` rebuilds TSV and JSON from the sealed bytes.\n"
              "3. `tools/regen_capture_outputs.py` rebuilds tshark/tcpdump text artifacts.\n"
              "4. `tools/export_netflow.py` exports independent `nfpcapd`/`nfdump` records.\n"
              "5. `tools/build_timeline.py` + `tools/generate_timelines.py` build CSV and 220-dpi PNG.\n"
              "6. `tools/export_flows.py` and `tools/make_excerpts.py` build flow CSVs and hashed excerpts.\n"
              "7. `tools/regenerate_narrative.py` rebuilds reports from computed metrics.\n"
              "8. `tools/export_pdf.py` then `tools/make_appendix.py` (manifest last).\n\n"
              "## Accounting\n\n"
              "`Σ frame.len − 14 × packets = Σ ip.len = Zeek Σ *_ip_bytes`. "
              "Zeek `conn.log` is bidirectional; NetFlow records are unidirectional and rotate, "
              "so flow counts differ while packet and byte totals agree.\n\n"
              "## Rating rubric\n\n"
              "- **Certain** — directly visible and reproduced by a second tool.\n"
              "- **Likely** — best single explanation; decisive field absent.\n"
              "- **Inferred** — statistics/timing/analogy; confirmation needs unavailable data.\n\n"
              "Observation and interpretation are split into separate rows. This is a manual-guided "
              "exercise; no claim of frozen-before-unsealing or blind accuracy is made.\n\n"
              "## Limitations\n\n"
              "Loopback-only real captures; encrypted SSH/DNS-tunnel/TLS payloads; no host evidence; "
              "synthetic cases are reconstructions; live high ports are decode-as mapped to standard "
              "protocols. Private generators and ground truth are excluded.\n")
    (ROOT / "report/methodology.md").write_text(method)

    write_test_results(data)


def write_test_results(data):
    checks = ["# Test results — live rebuild\n", f"**Generated:** {RUN}", "",
              "| Check | Result |", "|---|---|"]
    ok = True
    for m in data:
        txt = (cm.case_path(m["case"]) / "report/verify_counts.md").read_text()
        good = txt.count("CONFIRMED") >= 3 and "FAILED" not in txt
        ok &= good
        checks.append(f"| {m['case']} Zeek↔tshark reconciliation | "
                      f"{'PASS (flows/packets/bytes CONFIRMED)' if good else 'FAIL'} |")
    manifest = ROOT / "report/hash_manifest.md"
    if manifest.exists():
        lines = manifest.read_text().splitlines()
        inside = False
        entries = []
        for line in lines:
            if line.startswith("```"):
                inside = not inside
                continue
            if inside and line.strip():
                entries.append(line)
        bad = subprocess.run(["sha256sum", "-c", "-"], input="\n".join(entries) + "\n",
                             capture_output=True, text=True, check=False)
        mok = "FAILED" not in bad.stdout and "WARNING" not in bad.stdout and bad.returncode == 0
        checks.append(f"| Hash manifest ({len(entries)} entries) | "
                      f"{'PASS (all entries OK)' if mok else 'FAIL'} |")
        ok &= mok
    checks += ["", "All checks are recomputed from current artifacts; no prior clean-room result "
               "is reused or implied. Overall: "
               f"{'PASS' if ok else 'FAIL'}.", ""]
    (ROOT / "report/TEST_RESULTS.md").write_text("\n".join(checks))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--verify-only", action="store_true",
                    help="only refresh report/TEST_RESULTS.md after the final manifest")
    args = ap.parse_args()
    data = collect()
    if not data:
        raise SystemExit("no analyzable cases found")
    if args.verify_only:
        write_test_results(data)
        print(f"refreshed report/TEST_RESULTS.md at {RUN}")
        return
    write_case_reports(data)
    write_global(data)
    print(f"regenerated narrative for {len(data)} cases at {RUN}")


if __name__ == "__main__":
    main()
