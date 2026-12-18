# Project 09 — Digital Forensics: Network Session Reconstruction (Forensics V2)

This repository contains the submitted digital-forensics project: evidence handling,
Zeek/tshark/tcpdump analysis, timelines, visualizations, confidence ratings, flow
exports, pcap excerpts, the final forensic report, and a **real-time monitoring +
web dashboard** mode.

**Provenance:** Cases 01 and 03 are **real loopback lab captures**; Cases 02 and 04 are
**synthetic Scapy reconstructions**. See `report/data_provenance.md`.

> Public-submission note: `project.md`, `lab/` and `ground_truth/` are intentionally not
> part of the public submission (they remain only on the presenter's private machine when
> present). The analysis was manual-guided, not blind; no "frozen before unsealing" claim is made.

## Quick start — unified dashboard (3 modes)

```bash
./realtime.sh dashboard          # open http://127.0.0.1:5000
```

- **Case Library**: the four cases with all committed data (Zeek, NetFlow, timelines, flows, excerpts, charts, custody) plus re-analysis, cross-case detection matrix and generated reports (`output/cases/`).
- **Real-Time**: live capture (or paced replay) with detection as packets arrive, built-in loopback attack simulator, and a full report when the session stops (`output/realtime/<session>/`).
- **PCAP Analysis**: drag & drop a pcap; it is sealed, matched against the four case types and a full report bundle (`REPORT.md`, per-case `.md`, confidence matrix, CSVs) is generated (`output/pcap/<job>/`).

Details: `docs/DASHBOARD.md`. Command-line equivalent: `./realtime.sh report cases` or `./realtime.sh report file.pcap`.

## Repository contents (what to expect)

- `cases/case01..case04/` — sealed pcaps (`raw/*.pcap` + `.sha256`) and derived artifacts (Zeek/tshark/tcpdump, NetFlow, flows, timelines, charts, excerpts, per-case reports).
- `tools/` — offline forensic pipeline and rebuild/analysis scripts.
- `tools/realtime/` — real-time detector engine, Flask dashboard, attack simulator, self-test.
- `tools/forensics_app/` — unified 3-mode dashboard (Case Library / Real-Time / PCAP Analysis), shared analysis core and report writer.
- `output/cases/` — generated Case Library report bundles (live-session and upload outputs go to `output/realtime/` and `output/pcap/`, not committed).
- `tools/deliverables/` — figure/report/deck builders.
- `realtime.sh` — one-command launcher for realtime + dashboard + analysis.
- `docs/HOW_TO_RUN.md` — detailed step-by-step guide.
- `docs/PRESENTATION_RUNBOOK.md` — live presentation runbook.
- `report/` — final report/deck (`.md/.pdf/.docx/.pptx`), methodology, confidence/provenance, hash manifest, test results.
- `report/realtime_demo/` — recorded realtime demo session (included as a deliverable).

## Prerequisites

Run on Linux (tested on Kali). Install system tools:

```bash
sudo apt update
sudo apt install -y tshark wireshark-common tcpdump nfdump openssh-server curl openssl jq
```

Install Python dependencies (includes realtime dashboard + deliverable builders):

```bash
python3 -m pip install -r requirements.txt
```

Notes:
- **Zeek 9.0.1** (`/opt/zeek/bin/zeek`) is required for the **offline** pipeline (`./realtime.sh analyze`, full rebuild). The real-time monitor/demo/test works without Zeek.
- `tshark`/`dumpcap`/`capinfos`/`tcpdump`/`nfdump` are used by the pipeline; `openssh-server` is needed for the SSH attack simulation scenario.
- Allow non-root capture (one time), then **log out and back in**:

```bash
sudo usermod -aG wireshark $USER
# then log out/in
```

## Run line by line (real-time monitor + dashboard)

> Run every command from the repository root.

```bash
# 1) Go to the project root
cd /home/kali/Forensics-Final
```

```bash
# 2) (One time) install system prerequisites
sudo apt update
sudo apt install -y tshark wireshark-common tcpdump nfdump openssh-server curl openssl jq
```

```bash
# 3) (One time) install Python dependencies
python3 -m pip install -r requirements.txt
```

```bash
# 4) (One time) allow packet capture without sudo, then LOG OUT and LOG BACK IN
sudo usermod -aG wireshark $USER
```

```bash
# 5) After re-login: verify you are in the wireshark group and tools are ready
cd /home/kali/Forensics-Final
groups | grep wireshark
./realtime.sh check
```
Expected: `[ok]` lines and `All required components present.`  
If port 5000 is busy, prefix commands with `WEB_PORT=5050` (example: `WEB_PORT=5050 ./realtime.sh demo`).

```bash
# 6) Verify sealed evidence integrity (expected: 4 lines ending with OK)
for f in cases/*/raw/*.sha256; do (cd "$(dirname "$f")" && sha256sum -c "$(basename "$f")"); done
```

```bash
# 7) Run the real-time detection self-test (replays the 4 sealed cases, expected: 4/4 PASS)
./realtime.sh test
```

```bash
# 8) Run the REAL-TIME demo (monitor + attack simulator + web dashboard)
./realtime.sh demo
```

What step 8 does:
- Starts the live monitor on loopback interface `lo`.
- Opens the dashboard at **http://127.0.0.1:5000** (open manually if no browser opens; disable auto-open with `NO_BROWSER=1`).
- After ~5 seconds runs the attack simulator on `127.0.0.1` (benign, scan, SSH brute force, SQLi + CSV exfil, DNS tunnel, TLS beacon/upload).
- Alerts appear in the terminal and on the dashboard in real time (click an alert for evidence details).
- When the simulator finishes the dashboard stays live; press **Ctrl-C** to stop and write the incident report.

Useful options:
```bash
WEB_PORT=5050 ./realtime.sh demo      # use a different dashboard port
NO_BROWSER=1 ./realtime.sh demo       # do not auto-open a browser
```

```bash
# 9) After stopping (Ctrl-C), inspect the generated session and verify evidence hashes
ls ~/forensics-live/
# replace <session> with the folder printed by the monitor (e.g. 20261218T..._live_lo)
cd ~/forensics-live/<session>/evidence && sha256sum -c *.sha256
```

Session output (`~/forensics-live/<timestamp>_live_lo/`) includes:
- `INCIDENT_REPORT.md` — incident summary/report
- `alerts.csv`, `alerts.jsonl`, `summary.json` — alerts and final state
- `custody_log.csv` — chain of custody
- `evidence/live_*.pcapng` + `.sha256` — sealed rotating capture segments
- `evidence/session_merged.pcap` — merged capture for offline analysis

### Two-terminal mode (manual control during presentation)

```bash
# Terminal 1 — start monitor + dashboard (http://127.0.0.1:5000)
cd /home/kali/Forensics-Final
./realtime.sh live lo
```

```bash
# Terminal 2 — run scenarios one by one while Terminal 1 is running
cd /home/kali/Forensics-Final
./realtime.sh attack scan
./realtime.sh attack ssh
./realtime.sh attack sqli
./realtime.sh attack dns
./realtime.sh attack beacon
```

### Monitor a real interface / replay / offline analysis

```bash
# Show interfaces
ip -br link

# Live monitor on a real interface (ONLY on networks you own/are authorized to monitor)
./realtime.sh live eth0
./realtime.sh live eth0 600           # auto-stop after 10 minutes

# Replay sealed cases on the dashboard
./realtime.sh replay 2                 # case 2 at 20x
./realtime.sh replay 4 50              # case 4 at 50x

# Full offline forensic pipeline on a capture (runs in a workspace copy, not the sealed repo)
./realtime.sh analyze ~/forensics-live/<session>/evidence/session_merged.pcap
./realtime.sh analyze 2                # analyze a sealed case pcap
```

## How to verify my work (60 seconds)

```bash
cd /home/kali/Forensics-Final
for f in cases/*/raw/*.sha256; do (cd "$(dirname "$f")" && sha256sum -c "$(basename "$f")"); done
zeek-cut uid query < cases/case03_dns_tunnel/zeek/tsv/dns.log | head -n 3
tshark -r cases/case02_web_sqli/raw/case02.pcap -Y 'http.request.method=="POST"' \
  -T fields -e urlencoded-form.key -e urlencoded-form.value
sha256sum cases/case02_web_sqli/tshark/http_objects/customers.csv
```

Expected: 4 × `OK`; `dnscat.<hex...>` query names; `username/password/Login` and
`admin/password/Login`; `9b44747e8edc117647021d0730dbde052c09374d15c0280308d3cd32763ca4c6`.

## Presenting this project

For a 25–30 minute live session, follow `docs/PRESENTATION_RUNBOOK.md`: pre-flight checks,
a minute-by-minute script, and Q&A guardrails. The demo generates Scapy pcaps, captures real
loopback traffic with dumpcap, analyzes every new pcap into a full case tree, and rebuilds
every artifact in a disposable clone. One-command start:

```bash
./tools/run_live_demo.sh /tmp/opencode/forensics-demo /tmp/opencode/live-traffic
```

## Layout

```text
.
├── cases/
│   ├── case01_ssh_sessions/   # REAL loopback SSH capture
│   ├── case02_web_sqli/         # synthetic SQLi + CSV exfil
│   ├── case03_dns_tunnel/       # REAL loopback dnscat2 capture
│   └── case04_c2_beacon/        # synthetic TLS beaconing
│       ├── raw/                 # sealed pcap + .sha256
│       ├── zeek/{tsv,json}/     # Zeek 9.0.1 logs + queries.md
│       ├── tshark/ tcpdump/     # cross-tool output
│       ├── timeline/            # evidence-referenced timeline.csv
│       ├── viz/                 # 220-dpi PNG
│       ├── flows/               # Zeek-derived flow export + README
│       ├── netflow/             # independent nfdump/nfpcapd exporter records
│       ├── excerpts/            # filtered pcap excerpts + SHA256SUMS.txt
│       └── report/              # per-case report, notes, verification
├── supplementary/               # superseded SYNTHETIC case01/case03 (labelled)
├── custody/custody_log.csv
├── realtime.sh                  # one-command launcher for the real-time monitor
├── tools/                       # sealing, Zeek, verification, timelines, exports
│   ├── realtime/                # live monitor, detectors, dashboard, attack simulator, self-test
│   └── deliverables/            # figure, DOCX report and PPTX deck builders
└── report/
    ├── FINAL_REPORT.md / .pdf   # final deliverable
    ├── PRESENTATION.md / .pdf   # presenter slide deck
    ├── methodology.md
    ├── confidence_matrix.md     # 41 findings, one rating each
    ├── data_provenance.md
    ├── tool_versions.md
    ├── flows_reconciliation.md
    ├── excerpts_index.md
    ├── hash_manifest.md
    ├── APPENDIX_A_raw_evidence.md
    └── figures/case01.mmd … case04.mmd
```

## Reproduction

```bash
export TZ=UTC; export PATH=/opt/zeek/bin:$PATH

for pair in "case01_ssh_sessions case01" "case02_web_sqli case02" \
            "case03_dns_tunnel case03" "case04_c2_beacon case04"; do
  c=${pair%% *}; n=${pair##* }
  ./tools/run_zeek.sh "$c" "$n"
  python3 ./tools/verify_counts.py "$c" "$n" | tee "cases/$c/report/verify_counts.md"
done

python3 ./tools/generate_timelines.py
python3 ./tools/export_flows.py
python3 ./tools/make_excerpts.py
python3 ./tools/export_pdf.py
python3 ./tools/make_appendix.py         # regenerate appendix + hash manifest
```

`ground_truth/` and `lab/` are not needed for the analysis; acquisition notes for the real captures are in each case's `report/pcap_notes.md`.

## Results at a glance

- All 4 Zeek↔tshark reconciliations: **CONFIRMED** (flows, packets, IP bytes).
- Case 01: 3 real SSH sessions, 107 packets, 18/18 per-stream counters match; no scan/burst.
- Case 02: 17 HTTP requests, 11 SQLi; 28,370 B CSV with identical hash from two tools.
- Case 03: real dnscat2, 445 query/response pairs, 890 packets; dnscat2 Certain from signature.
- Case 04: 46 C2-port attempts; 45 intervals from 46 timestamps (median 56.91 s); 86,263 B upload.
- 41 findings: 21 Certain, 15 Likely, 5 Inferred.

## Honesty note

The synthetic cases are modelled on the attacks described; never describe them as real tool
captures. The real captures are loopback lab exercises, not traffic from a real victim.
