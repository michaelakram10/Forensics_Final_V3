# How to Run Project 09 — Step by Step

This guide takes you from a fresh Kali Linux machine to a running real-time forensic
monitor, a live attack demonstration, and the full offline forensic pipeline.
Every command runs from the repository root (`cd Forensics-Final`).

---

## Step 1 — Install the prerequisites (one time)

```bash
sudo apt update
sudo apt install -y tshark wireshark-common tcpdump nfdump openssh-server curl openssl jq
python3 -m pip install -r requirements.txt        # flask, paramiko, pandas, matplotlib, python-docx, python-pptx …
```

Zeek 9.0.1 is needed only for the **offline** pipeline (Step 8). It is expected at
`/opt/zeek/bin/zeek`. If it is missing, the real-time monitor still works.

## Step 2 — Allow packet capture without sudo (one time)

```bash
sudo usermod -aG wireshark $USER
```

Log out and log back in, then confirm with `groups`: the list should include `wireshark`.

## Step 3 — Check the environment

```bash
./realtime.sh check
```

Every line should show `[ok]` and the last line should say **All required components present.**
If port 5000 is busy, put `WEB_PORT=5050` in front of any command, for example
`WEB_PORT=5050 ./realtime.sh demo`.

## Step 4 — Verify the sealed evidence

```bash
for f in cases/*/raw/*.sha256; do (cd "$(dirname "$f")" && sha256sum -c "$(basename "$f")"); done
```

Expected: four lines ending in `OK`.

## Step 5 — Run the detection self-test

```bash
./realtime.sh test
```

This streams each of the four sealed case pcaps through the real-time detection engine.
Expected output:

```text
PASS  case01_ssh_sessions      107 pkts ...  fired=SSH-001,SSH-003
PASS  case02_web_sqli          203 pkts ...  fired=WEB-001,WEB-002,WEB-003,WEB-004,WEB-005
PASS  case03_dns_tunnel        890 pkts ...  fired=DNS-001,DNS-002
PASS  case04_c2_beacon        2032 pkts ...  fired=C2-001,C2-002,C2-003
Wrote report/REALTIME_TEST_RESULTS.md — ALL PASS
```

## Step 6 — Run the live real-time demo (the main presentation step)

```bash
./realtime.sh demo
```

What happens:

1. The monitor starts capturing the loopback interface `lo`.
2. The dashboard opens at **http://127.0.0.1:5000** (open it by hand if no browser starts).
3. After 5 seconds the attack simulator runs six scenarios on `127.0.0.1`: benign browsing,
   a port scan, an SSH brute force, SQL injection with CSV exfiltration, a dnscat2-style DNS
   tunnel, and TLS beaconing to two C2 addresses that ends in a 90 KB upload.
4. Alerts appear in the terminal and on the dashboard **while each attack is running**.
   Click an alert row to see its packet evidence.
5. When the simulator finishes, the dashboard stays live. Press **Ctrl-C** to stop.

On exit the monitor writes a session folder, `~/forensics-live/<UTC-time>_live_lo/`:

| File | Content |
|---|---|
| `INCIDENT_REPORT.md` | Alerts, traffic profile, evidence hashes, next steps |
| `alerts.csv`, `alerts.jsonl` | Every alert (spreadsheet / machine-readable) |
| `summary.json` | Full final dashboard state |
| `custody_log.csv` | Chain of custody for the session |
| `evidence/live_*.pcapng` + `.sha256` | Sealed, read-only 60 s capture segments |
| `evidence/session_merged.pcap` | All segments merged (classic pcap for Zeek/nfdump) |

Check the evidence integrity:

```bash
cd ~/forensics-live/<session>/evidence && sha256sum -c *.sha256
```

### Two-terminal version (more control on stage)

```bash
# Terminal 1 — monitor
./realtime.sh live lo

# Terminal 2 — launch attacks one at a time while you talk
./realtime.sh attack scan
./realtime.sh attack ssh
./realtime.sh attack sqli
./realtime.sh attack dns
./realtime.sh attack beacon
```

## Step 7 — Monitor a real network interface

```bash
ip -br link                       # find your interface, e.g. eth0
./realtime.sh live eth0           # until Ctrl-C
./realtime.sh live eth0 600       # stop automatically after 10 minutes
```

Advanced options (thresholds, BPF filter, segment length):

```bash
python3 tools/realtime/monitor.py live -i eth0 -f "not port 22" --segment 300 \
        --ssh-brute 20 --beacon-cv 0.25
python3 tools/realtime/monitor.py live -h        # all options
```

> Only monitor networks you own or are authorised to monitor.

## Step 8 — Replay a sealed case on the dashboard

```bash
./realtime.sh replay 2            # Case 02 at 20× speed
./realtime.sh replay 4 50         # Case 04 (43 minutes of traffic) at 50× speed
./realtime.sh replay ~/forensics-live/<session>/evidence/session_merged.pcap 5
```

`replay` keeps the dashboard open after the pcap ends; press Ctrl-C to exit.

## Step 9 — Run the full offline forensic pipeline on any capture

```bash
./realtime.sh analyze ~/forensics-live/<session>/evidence/session_merged.pcap
```

This seals the pcap and runs Zeek, TShark, tcpdump, nfdump, timeline, charts, flow export,
excerpts, Zeek↔TShark reconciliation and a confidence-rated case report. It works in a
**workspace copy** (`~/forensics-live/workspace`) so the sealed submission repository is never
modified. Results: `~/forensics-live/workspace/cases/case05_.../`.

To rebuild every artifact of the original four cases (in a disposable clone):

```bash
./tools/run_live_demo.sh /tmp/opencode/forensics-demo /tmp/opencode/live-traffic
```

## Step 10 — Rebuild the report and the presentation

```bash
python3 tools/deliverables/make_figures.py     # charts in report/figures/pro/
python3 tools/deliverables/build_report.py     # report/Project09_Forensic_Report.docx
python3 tools/deliverables/build_deck.py       # report/Project09_Presentation.pptx
```

Open the `.docx` in Word and press **F9** to refresh the table of contents and page numbers.

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| `dumpcap failed to start` / permission denied | Step 2, then log out and back in |
| `Address already in use` on 5000 | `WEB_PORT=5050 ./realtime.sh demo` |
| `Address already in use` on 2222/8080/8443/53531 | Stop the other program, or use `./realtime.sh attack --ssh-port 2223 --http-port 8081 ...` |
| SSH scenario fails | `sudo apt install openssh-server` (the simulator runs its own unprivileged sshd on 2222) |
| No alerts during the demo | Make sure the monitor uses `lo` (default) and the simulator runs on the same machine |
| Dashboard shows "reconnecting…" | The monitor has stopped; the incident report is in the session folder |
| `zeek: command not found` for `analyze` | Install Zeek 9 to `/opt/zeek` or add it to `PATH` |

## Command summary

| Command | Purpose |
|---|---|
| `./realtime.sh check` | Check tools and permissions |
| `./realtime.sh test` | Self-test on the sealed cases |
| `./realtime.sh demo` | Live monitor + attack simulator + dashboard |
| `./realtime.sh live [iface] [secs]` | Live monitoring only |
| `./realtime.sh attack [scenario…]` | Simulator only: benign, scan, ssh, sqli, dns, beacon |
| `./realtime.sh replay <1-4 \| pcap> [speed]` | Replay a case on the dashboard |
| `./realtime.sh analyze <pcap>` | Full offline forensic pipeline |
