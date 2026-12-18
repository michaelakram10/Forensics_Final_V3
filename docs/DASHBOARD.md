# Forensics Dashboard — three modes

One web app covers the whole project:

```bash
./realtime.sh dashboard            # http://127.0.0.1:5000  (WEB_PORT=5050 to change, NO_BROWSER=1)
# or: python3 tools/forensics_app/server.py --port 5000 --open
```

The header shows tool status (tshark, Zeek, capture permission) and switches between the modes.

| Mode | Input | What you see | Reports written to |
|---|---|---|---|
| **Case Library** | the 4 sealed case pcaps + all committed artifacts | case cards, cross-case detection matrix, findings by confidence; per case: traffic timeline with alert markers, protocol mix, talkers, alerts (ATT&CK), case detail (SSH sessions / HTTP requests / DNS tunnel / beacon intervals), findings, flows, key-event timeline, **committed data** (integrity check, Zeek logs, NetFlow, analyst timeline, Zeek flows, excerpts, tshark outputs, chart, custody), project documents | `output/cases/<case>/` + `output/cases/CASES_REPORT.md` |
| **Real-Time** | a live interface (dumpcap ring buffer) **or** a paced replay of any case/uploaded pcap | live KPIs, packets/s, the four case cards lighting up as rules fire, alerts, application-event feed, sealed evidence + custody, built-in loopback attack simulator; on **Stop** the sealed capture is analysed in full | `output/realtime/<session>/` (`INCIDENT_REPORT.md`, `evidence/`) and `.../report/` |
| **PCAP Analysis** | upload a `.pcap` / `.pcapng` (drag & drop) | progress, then the same full analysis view as the Case Library; "Replay in Real-Time" streams it through the live monitor | `output/pcap/<job>/report/` (`evidence/` holds the sealed upload) |

## Report bundle (every mode)

| File | Content |
|---|---|
| `REPORT.md` | full forensic report: mode, evidence hash, provenance, executive summary, case classification, findings with Certain/Likely/Inferred ratings, alerts + evidence, per-case detail, traffic profile, key-event timeline, Zeek↔tshark cross-check, mode-specific section (committed artifacts / real-time session & sealed segments / acquisition), chain of custody, capinfos |
| `case_<id>_<profile>.md` | one file per case type detected in the traffic |
| `confidence_matrix.md` | findings table only |
| `timeline.csv`, `alerts.csv`, `flows.csv`, `http_requests.csv`, `dns_queries.csv`, `iocs.csv` | machine-readable exports |
| `summary.json` | the complete analysis (what the dashboard renders) |
| `SHA256SUMS.txt` | hashes of every generated file (also appended to the custody log) |

## How traffic is matched to the four cases

Every packet goes through the same detection engine as the real-time monitor
(`tools/realtime/detectors.py`). Each case owns a set of rules; a case is **Detected** when one
of its rules fires at medium severity or above, **Indicators** when only weaker evidence exists:

| Case | Rules | ATT&CK |
|---|---|---|
| case01 SSH brute force | SSH-001 repeated sessions, SSH-002 brute force, SSH-003 scripted client banner | T1110.001 |
| case02 SQLi + exfil | WEB-001 SQLi, WEB-002 scanner UA, WEB-003 INTO OUTFILE, WEB-004 download after SQLi, WEB-005 cleartext creds | T1190, T1074.001, T1048.003 |
| case03 DNS tunnel | DNS-001 dnscat2 signature, DNS-002 long/high-entropy query rate | T1071.004, T1572 |
| case04 C2 beacon | C2-001 periodic beaconing, C2-002 SNI on several IPs, C2-003 large upload to beacon | T1071.001, T1571, T1041 |

A capture can match several cases (e.g. the attack simulator produces all four). Port scans
(NET-001) are reported as an additional finding.

## Command line equivalents

```bash
./realtime.sh report cases                 # rebuild output/cases/ (Case Library)
./realtime.sh report capture.pcap          # seal + analyse + report into output/pcap/<job>/
./realtime.sh report capture.pcap --no-zeek
```

## Safety notes

- The server binds to `127.0.0.1`. State-changing requests require a custom header, so other
  web pages cannot start captures. Documents are rendered with raw HTML escaped inside a
  sandboxed iframe, because reports quote attacker-controlled strings (URIs, DNS names).
- Uploaded files are checked for a pcap/pcapng magic number, hashed and set read-only before
  analysis. The committed `cases/` tree is never modified by any mode.
- The attack simulator only generates traffic on `127.0.0.1` and only runs while a live
  capture on `lo` is active.
