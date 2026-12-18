# Case Library — case01_ssh_sessions

**Mode:** Case Library report (committed project evidence)  
**Generated:** 2026-12-18T15:20:29Z by `tools/forensics_app` (analysis schema 3)  
**Analyst:** kali  
**Evidence:** `case01.pcap` — SHA-256 `771e90d78db4d11cfda58d345b490f612986c06c4e72627252f2c916de280c99` (19,150 B)  
**Provenance:** Real loopback capture of local sshd (presenter-generated), sealed as case01.pcap  
**Traffic window (UTC):** 2026-11-16 16:20:54.608Z → 2026-11-16 16:21:28.993Z (34.4 s)

This report was generated from one of the project's four sealed case captures. The pcap was re-analysed with the same engine used for live traffic and the results are cross-referenced with the committed case artifacts (Zeek, NetFlow, analyst timeline and case report).

## 1. Executive summary

Activity matching the following project case types was found:

- **CASE01 SSH sessions / brute force** — Detected (medium); rules SSH-001, SSH-003; ATT&CK T1110.001

- Packets: **107** (17.0 KB), flows: **3**, hosts: **1**
- Alerts: **2** — critical 0, high 0, medium 1, low 1
- Rules fired: SSH-001, SSH-003

> Sealed pcap integrity: OK (sidecar `cases/case01_ssh_sessions/raw/case01.pcap.sha256`).

## 2. Case classification

| Case | Type | Verdict | Score | Rules fired | ATT&CK |
|---|---|---|---:|---|---|
| case01 | SSH sessions / brute force | **Detected** | 21 | SSH-001, SSH-003 | T1110.001 |
| case02 | Web SQL injection & CSV exfiltration | **Not observed** | 0 | — | T1190, T1074.001, T1048.003 |
| case03 | DNS tunnelling (dnscat2) | **Not observed** | 0 | — | T1071.004, T1572, T1048 |
| case04 | C2 beaconing & large upload | **Not observed** | 0 | — | T1071.001, T1571, T1041 |

## 3. Findings and confidence

**Certain** = directly observed in packet fields and countable; **Likely** = strong pattern with one interpretive step; **Inferred** = consistent with the evidence but not provable from traffic alone (report/methodology.md §5).

| ID | Finding | ATT&CK | Rating | Evidence | Justification |
|---|---|---|---|---|---|
| OBS-01 | 107 packets in 3 reconstructed flows over 34.4 s | n/a | **Certain** | tshark field export of the sealed pcap; flows.csv | Counted directly from the capture; the pcap hash is recorded in the custody log. |
| OBS-02 | 3 SSH connection attempts from 1 client→server pair(s); busiest 127.0.0.1 → 127.0.0.1:22 (3 in 20.2 s) | n/a | **Certain** | SYN packets to SSH ports; ssh_sessions in summary.json | Each TCP SYN to the SSH port is a separate, countable session. |
| OBS-03 | SSH banners: 'SSH-2.0-libssh_0.12.2' ×3, 'SSH-2.0-OpenSSH_10.6p1 Debian-1' ×3 | n/a | **Certain** | SSH protocol identification strings (cleartext) | Banners are sent unencrypted before key exchange. |
| INT-04 | Pattern is consistent with automated password guessing (brute force) | T1110.001 | **Inferred** | alert SSH-001/002/003; session rate per pair | Session count/rate and a library client banner are measured; authentication results are encrypted, so success or failure of each attempt is not observable. |

## 4. Alerts (highest severity first)

| # | Severity | Rule | Title | Source → Target | ATT&CK | Hits | First seen (UTC) |
|---|---|---|---|---|---|---:|---|
| 2 | **MEDIUM** | SSH-001 | Repeated SSH authentication sessions | 127.0.0.1 → 127.0.0.1:22 | T1110.001 (consistent with) | 1 | 2026-11-16 16:21:14.796Z |
| 1 | **LOW** | SSH-003 | Scripted SSH client banner | 127.0.0.1 → 127.0.0.1:22 | T1059 (consistent with) | 3 | 2026-11-16 16:20:54.608Z |

### Alert evidence

**#1 SSH-003 — Scripted SSH client banner** (low): Client banner 'SSH-2.0-libssh_0.12.2' is a library, typical of automated tools.  
- `frame 4: SSH-2.0-libssh_0.12.2`
- `frame 29: SSH-2.0-libssh_0.12.2`
- `frame 69: SSH-2.0-libssh_0.12.2`

**#2 SSH-001 — Repeated SSH authentication sessions** (medium): 3 SSH sessions from 127.0.0.1 within 120 s.  
- `frame 66: SYN #3`

## 5. Case detail

### CASE01 — SSH sessions / brute force

**Verdict:** Detected (score 21/100)  
**Rules fired:** SSH-001, SSH-003 of SSH-001, SSH-002, SSH-003  
**ATT&CK:** T1110.001

Indicators:

- 3 SSH sessions 127.0.0.1 → 127.0.0.1:22 in 20.2 s
- banner 'SSH-2.0-libssh_0.12.2' ×3
- banner 'SSH-2.0-OpenSSH_10.6p1 Debian-1' ×3

| Client | Server | Sessions | First (UTC) | Last (UTC) | Span (s) | Sessions/min |
|---|---|---:|---|---|---:|---:|
| 127.0.0.1 | 127.0.0.1:22 | 3 | 2026-11-16 16:20:54.608Z | 2026-11-16 16:21:14.796Z | 20.2 | 8.9 |

| SSH banner | Role | Count |
|---|---|---:|
| `SSH-2.0-libssh_0.12.2` | client | 3 |
| `SSH-2.0-OpenSSH_10.6p1 Debian-1` | server | 3 |

| # | Start (UTC) | Client | Server | Packets | Bytes | Duration (s) |
|---:|---|---|---|---:|---:|---:|
| 1 | 2026-11-16 16:20:54.608Z | 127.0.0.1 | 127.0.0.1:22 | 25 | 4,634 | 0.121 |
| 2 | 2026-11-16 16:20:54.939Z | 127.0.0.1 | 127.0.0.1:22 | 42 | 6,544 | 19.859 |
| 3 | 2026-11-16 16:21:14.796Z | 127.0.0.1 | 127.0.0.1:22 | 40 | 6,236 | 14.196 |

*Limits:* SSH payloads are encrypted; commands, credentials and per-attempt authentication results are not recoverable from traffic.

## 6. Traffic profile

| Protocol | Packets | Bytes |
|---|---:|---:|
| SSH | 107 | 17,414 |

| Top talker (src → dst) | Bytes | Packets |
|---|---:|---:|
| 127.0.0.1 → 127.0.0.1 | 17,414 | 107 |

| Service | Packets |
|---|---:|
| tcp/22 | 107 |

| Connection state | Flows |
|---|---:|
| SF | 3 |

*Connection states are approximated from TCP flags (SF, S0, S1, REJ, RSTO, OTH); see `flows.csv`.*

## 7. Timeline of key events (UTC)

| Time (UTC) | Source | Destination | Event | Reference |
|---|---|---|---|---|
| 2026-11-16 16:20:54.608Z | 127.0.0.1:34416 | 127.0.0.1:22 | First SSH connection (SYN) for this pair | frame 1 |
| 2026-11-16 16:20:54.608Z |  |  | First packet in capture | frame 1 |
| 2026-11-16 16:20:54.608Z | 127.0.0.1 | 127.0.0.1 | SSH client banner 'SSH-2.0-libssh_0.12.2' (scripted / library client) | frame 4 |
| 2026-11-16 16:20:54.608Z | 127.0.0.1 | 127.0.0.1:22 | ALERT SSH-003 Scripted SSH client banner (low) | alert #1 |
| 2026-11-16 16:20:54.624Z | 127.0.0.1 | 127.0.0.1 | SSH server banner 'SSH-2.0-OpenSSH_10.6p1 Debian-1' | frame 6 |
| 2026-11-16 16:21:14.796Z | 127.0.0.1 | 127.0.0.1:22 | ALERT SSH-001 Repeated SSH authentication sessions (medium) | alert #2 |
| 2026-11-16 16:21:28.993Z |  |  | Last packet in capture | frame 107 |

## 8. Cross-tool verification

Zeek (committed conn.log) vs tshark on the same pcap — Zeek flows: 3. Status: **CONFIRMED**.

| Metric | Zeek | tshark | Delta |
|---|---:|---:|---:|
| TCP/UDP packets | 107 | 107 | 0 |
| IP-layer bytes | 15,916 | 15,916 | 0 |

## 9. Committed case artifacts

The committed analysis of this case (Zeek, tshark, NetFlow, analyst timeline, chart) is in:

- Case folder: `cases/case01_ssh_sessions`
- Committed report: `cases/case01_ssh_sessions/report/report.md`
- Zeek logs: `cases/case01_ssh_sessions/zeek`
- NetFlow export: `cases/case01_ssh_sessions/netflow/export`
- Analyst timeline: `cases/case01_ssh_sessions/timeline/timeline.csv`
- Flows (Zeek): `cases/case01_ssh_sessions/flows`
- Excerpts: `cases/case01_ssh_sessions/excerpts`
- Chart: `cases/case01_ssh_sessions/viz/case01_ssh_sessions_timeline.png`

## 10. Chain of custody

| UTC | Action | Item | SHA-256 | By | Note |
|---|---|---|---|---|---|
| 2026-11-16T16:21:29Z | real loopback SSH capture acquired with tcpdump on lo; operator-reported | `case01.pcap` | `771e90d78db4d11c`… | kali | acquisition note: cases/case01_ssh_sessions/report/pcap_notes.md; VM clock UTC-5 plus 5h equals UTC; VM name not recorded |
| 2026-11-18T19:06:05Z | generated and sealed by Presenter | `case01.pcap` | `09e1de1777d611de`… | kali | superseded synthetic capture; preserved under supplementary/synthetic_case01/; replaced at 19:29:12Z |
| 2026-11-18T19:12:04Z | Zeek + tshark + tcpdump analysis session | `case01.pcap` | `09e1de1777d611de`… | kali | superseded synthetic hash; see replacement and acquisition rows for the real capture |
| 2026-11-18T19:29:12Z | replaced synthetic with real loopback SSH lab capture | `case01.pcap` | `771e90d78db4d11c`… | kali | sealed evidence is the real 107-packet capture; primary folder renamed to case01_ssh_sessions in re-audit |
| 2026-11-18T19:56:23Z | re-audit: acquisition notes added, case01 folder renamed to case01_ssh_sessions | `case01.pcap` | `n/a`… | kali | documentation-only custody entry; no pcap changed |

## Appendix A — capinfos

```
File name:           /home/kali/Forensics-Final/cases/case01_ssh_sessions/raw/case01.pcap
File type:           pcap
File encapsulation:  ether
File timestamp precision:  microseconds (6)
Packet size limit:   file hdr: 262144 bytes
Number of packets:   107
File size:           19150 bytes
Data size:           17414 bytes
Capture duration:    34.385135 seconds
Earliest packet time: 2026-11-16 16:20:54.608130
Latest packet time:   2026-11-16 16:21:28.993265
Data byte rate:      506.44 bytes/sec
Data bit rate:       4051.52 bits/sec
Average packet size: 162.75 bytes
Average packet rate: 3.11 packets/sec
SHA256:              771e90d78db4d11cfda58d345b490f612986c06c4e72627252f2c916de280c99
SHA1:                cc36230db2495436e276617aa74d7b35bf956250
Strict time order:   True
Number of interfaces in file: 1
Interface #0 info:
                     Encapsulation = Ethernet (1 - ether)
                     Capture length = 262144
                     Time precision = microseconds (6)
                     Time ticks per second = 1000000
                     Number of stat entries = 0
                     Number of packets = 107
```

## Limits

All times are UTC. Findings are derived from packet metadata and cleartext fields only. Encrypted payloads (SSH, TLS, dnscat2), host-side outcomes and operator intent are not claimed. Real-time alerts are triage leads; the rating column states how strongly each finding is supported.

## Files in this bundle

`REPORT.md`, `confidence_matrix.md`, `case_*.md`, `timeline.csv`, `alerts.csv`, `flows.csv`, `http_requests.csv`, `dns_queries.csv`, `iocs.csv`, `summary.json`, `SHA256SUMS.txt`.

