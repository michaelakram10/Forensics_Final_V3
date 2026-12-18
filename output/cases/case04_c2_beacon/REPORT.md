# Case Library — case04_c2_beacon

**Mode:** Case Library report (committed project evidence)  
**Generated:** 2026-12-18T15:20:30Z by `tools/forensics_app` (analysis schema 3)  
**Analyst:** kali  
**Evidence:** `case04.pcap` — SHA-256 `eb59e98b1fcf78c39cdc39ffc96d3c81dfffcc96d899f3206152e04ddf7cd675` (910,376 B)  
**Provenance:** Synthetic reconstruction generated with Scapy (private lab generator, not captured live)  
**Traffic window (UTC):** 2026-11-04 14:00:00.000Z → 2026-11-04 14:43:13.178Z (2,593.2 s)

This report was generated from one of the project's four sealed case captures. The pcap was re-analysed with the same engine used for live traffic and the results are cross-referenced with the committed case artifacts (Zeek, NetFlow, analyst timeline and case report).

## 1. Executive summary

Activity matching the following project case types was found:

- **CASE04 C2 beaconing & large upload** — Detected (critical); rules C2-001, C2-002, C2-003; ATT&CK T1071.001, T1571, T1041

- Packets: **2,032** (857.3 KB), flows: **52**, hosts: **4**
- Alerts: **4** — critical 1, high 2, medium 1, low 0
- Rules fired: C2-001, C2-002, C2-003

> Sealed pcap integrity: OK (sidecar `cases/case04_c2_beacon/raw/case04.pcap.sha256`).

## 2. Case classification

| Case | Type | Verdict | Score | Rules fired | ATT&CK |
|---|---|---|---:|---|---|
| case01 | SSH sessions / brute force | **Not observed** | 0 | — | T1110.001 |
| case02 | Web SQL injection & CSV exfiltration | **Not observed** | 0 | — | T1190, T1074.001, T1048.003 |
| case03 | DNS tunnelling (dnscat2) | **Not observed** | 0 | — | T1071.004, T1572, T1048 |
| case04 | C2 beaconing & large upload | **Detected** | 90 | C2-001, C2-002, C2-003 | T1071.001, T1571, T1041 |

## 3. Findings and confidence

**Certain** = directly observed in packet fields and countable; **Likely** = strong pattern with one interpretive step; **Inferred** = consistent with the evidence but not provable from traffic alone (report/methodology.md §5).

| ID | Finding | ATT&CK | Rating | Evidence | Justification |
|---|---|---|---|---|---|
| OBS-01 | 2,032 packets in 52 reconstructed flows over 2593.2 s | n/a | **Certain** | tshark field export of the sealed pcap; flows.csv | Counted directly from the capture; the pcap hash is recorded in the custody log. |
| OBS-02 | 26 connections 192.168.56.40 → 203.0.113.50:8443 at a median interval of 55.8 s (MAD 7.1 s, CV 0.11) | T1071.001 | **Certain** | SYN timestamps (beacon chart); alert C2-001 | Intervals are measured, not estimated. |
| OBS-03 | 24 connections 192.168.56.40 → 203.0.113.51:8443 at a median interval of 57.1 s (MAD 2.4 s, CV 0.09) | T1071.001 | **Certain** | SYN timestamps (beacon chart); alert C2-001 | Intervals are measured, not estimated. |
| OBS-04 | TLS SNI 'updates.cdn-lab.test' contacted on 2 IPs (203.0.113.50, 203.0.113.51) | T1008, T1568 | **Certain** | ClientHello SNI; alert C2-002 | SNI is cleartext in the handshake. |
| OBS-05 | 86,263 B uploaded in one session to beacon endpoint 203.0.113.51:8443 | T1041 | **Certain** | TCP payload byte count; alert C2-003 | Byte counts are measured. |
| INT-06 | The upload is data exfiltration over the C2 channel | T1041 | **Likely** | Upload to an endpoint already showing periodic beaconing | TLS payload is encrypted; the nature of the uploaded data cannot be shown. |
| INT-07 | Regular, low-jitter timing indicates automated C2 beaconing | T1071.001 | **Likely** | Interval statistics | Periodicity is measured; operator tasking is not observable. |

## 4. Alerts (highest severity first)

| # | Severity | Rule | Title | Source → Target | ATT&CK | Hits | First seen (UTC) |
|---|---|---|---|---|---|---:|---|
| 4 | **CRITICAL** | C2-003 | Large upload to beacon endpoint (possible exfiltration) | 192.168.56.40 → 203.0.113.51:8443 | T1041 | 1 | 2026-11-04 14:31:38.807Z |
| 1 | **HIGH** | C2-001 | Periodic C2 beaconing | 192.168.56.40 → 203.0.113.50:8443 | T1071.001, T1571 | 22 | 2026-11-04 14:04:03.569Z |
| 3 | **HIGH** | C2-001 | Periodic C2 beaconing | 192.168.56.40 → 203.0.113.51:8443 | T1071.001, T1571 | 20 | 2026-11-04 14:24:45.409Z |
| 2 | **MEDIUM** | C2-002 | Same TLS SNI served from multiple IPs (infrastructure rotation) | 192.168.56.40 → updates.cdn-lab.test | T1008, T1568 | 24 | 2026-11-04 14:21:05.044Z |

### Alert evidence

**#1 C2-001 — Periodic C2 beaconing** (high): 5 connections, median interval 59.16 s, jitter CV 0.10 (threshold 0.35).  
- `frame 649: connection #21`
- `frame 650: connection #22`
- `frame 651: connection #23`
- `frame 652: connection #24`
- `frame 653: connection #25`
- `frame 654: connection #26`

**#2 C2-002 — Same TLS SNI served from multiple IPs (infrastructure rotation)** (medium): SNI 'updates.cdn-lab.test' contacted on 2 IPs: 203.0.113.50, 203.0.113.51.  
- `frame 1703: SNI updates.cdn-lab.test -> 203.0.113.51`
- `frame 1722: SNI updates.cdn-lab.test -> 203.0.113.51`
- `frame 1741: SNI updates.cdn-lab.test -> 203.0.113.51`
- `frame 1760: SNI updates.cdn-lab.test -> 203.0.113.51`
- `frame 1779: SNI updates.cdn-lab.test -> 203.0.113.51`
- `frame 1798: SNI updates.cdn-lab.test -> 203.0.113.51`

**#3 C2-001 — Periodic C2 beaconing** (high): 5 connections, median interval 53.79 s, jitter CV 0.08 (threshold 0.35).  
- `frame 1700: connection #19`
- `frame 1719: connection #20`
- `frame 1738: connection #21`
- `frame 1757: connection #22`
- `frame 1776: connection #23`
- `frame 1795: connection #24`

**#4 C2-003 — Large upload to beacon endpoint (possible exfiltration)** (critical): 51,048 B sent client->server in one session to an endpoint already flagged for beaconing.  
- `tcp.stream 37 up to frame 1283`

## 5. Case detail

### CASE04 — C2 beaconing & large upload

**Verdict:** Detected (score 90/100)  
**Rules fired:** C2-001, C2-002, C2-003 of C2-001, C2-002, C2-003  
**ATT&CK:** T1071.001, T1571, T1041

Indicators:

- 192.168.56.40 → 203.0.113.50:8443 n=26 median 55.8 s CV 0.11
- 192.168.56.40 → 203.0.113.51:8443 n=24 median 57.1 s CV 0.09
- upload 86,263 B to 203.0.113.51:8443
- SNI updates.cdn-lab.test on 2 IPs

| Source | Destination | Conns | Median interval (s) | MAD (s) | Jitter CV | Beacon |
|---|---|---:|---:|---:|---:|---|
| 192.168.56.40 | 203.0.113.50:8443 | 26 | 55.76 | 7.08 | 0.11 | **yes** |
| 192.168.56.40 | 203.0.113.51:8443 | 24 | 57.13 | 2.45 | 0.09 | **yes** |
| 192.168.56.40 | 198.51.100.20:443 | 6 | 465.61 | 20.68 | 0.14 | no |

| TLS SNI | Server IPs |
|---|---|
| `updates.cdn-lab.test` | 203.0.113.50, 203.0.113.51 |
| `www.example.test` | 198.51.100.20 |

| Upload source | Destination | Client→server bytes | Start (UTC) | To beacon endpoint |
|---|---|---:|---|---|
| 192.168.56.40 | 203.0.113.51:8443 | 86,263 | 2026-11-04 14:31:37.763Z | **yes** |

*Limits:* TLS payloads are encrypted; tasking and uploaded content are not observable.

## 6. Traffic profile

| Protocol | Packets | Bytes |
|---|---:|---:|
| TLS | 2,032 | 877,840 |

| Top talker (src → dst) | Bytes | Packets |
|---|---:|---:|
| 198.51.100.20 → 192.168.56.40 | 664,370 | 525 |
| 192.168.56.40 → 203.0.113.51 | 116,181 | 304 |
| 192.168.56.40 → 198.51.100.20 | 33,673 | 531 |
| 192.168.56.40 → 203.0.113.50 | 24,682 | 209 |
| 203.0.113.51 → 192.168.56.40 | 20,544 | 280 |
| 203.0.113.50 → 192.168.56.40 | 18,390 | 183 |

| Service | Packets |
|---|---:|
| tcp/443 | 1,056 |
| tcp/8443 | 976 |

| Connection state | Flows |
|---|---:|
| SF | 50 |
| S0 | 2 |

*Connection states are approximated from TCP flags (SF, S0, S1, REJ, RSTO, OTH); see `flows.csv`.*

## 7. Timeline of key events (UTC)

| Time (UTC) | Source | Destination | Event | Reference |
|---|---|---|---|---|
| 2026-11-04 14:00:00.000Z | 192.168.56.40 | 203.0.113.50:8443 | Periodic connections begin (n=26, median 55.8 s, CV 0.11) | SYN timing |
| 2026-11-04 14:00:00.000Z |  |  | First packet in capture | frame 1 |
| 2026-11-04 14:00:00.047Z | 192.168.56.40 | 203.0.113.50:8443 | TLS ClientHello SNI 'updates.cdn-lab.test' | frame 4 |
| 2026-11-04 14:01:00.044Z | 192.168.56.40 | 198.51.100.20:443 | TLS ClientHello SNI 'www.example.test' | frame 23 |
| 2026-11-04 14:04:03.569Z | 192.168.56.40 | 203.0.113.50:8443 | ALERT C2-001 Periodic C2 beaconing (high) | alert #1 |
| 2026-11-04 14:21:04.997Z | 192.168.56.40 | 203.0.113.51:8443 | Periodic connections begin (n=24, median 57.1 s, CV 0.09) | SYN timing |
| 2026-11-04 14:21:05.044Z | 192.168.56.40 | 203.0.113.51:8443 | SNI 'updates.cdn-lab.test' now served from 2 IPs | frame 658 |
| 2026-11-04 14:21:05.044Z | 192.168.56.40 | updates.cdn-lab.test | ALERT C2-002 Same TLS SNI served from multiple IPs (infrastructure rotation) (medium) | alert #2 |
| 2026-11-04 14:24:45.409Z | 192.168.56.40 | 203.0.113.51:8443 | ALERT C2-001 Periodic C2 beaconing (high) | alert #3 |
| 2026-11-04 14:31:37.763Z | 192.168.56.40 | 203.0.113.51:8443 | Large upload 86,263 B to beacon endpoint | tcp.stream 37 |
| 2026-11-04 14:31:38.807Z | 192.168.56.40 | 203.0.113.51:8443 | ALERT C2-003 Large upload to beacon endpoint (possible exfiltration) (critical) | alert #4 |
| 2026-11-04 14:43:13.178Z |  |  | Last packet in capture | frame 2032 |

## 8. Cross-tool verification

Zeek (committed conn.log) vs tshark on the same pcap — Zeek flows: 52. Status: **CONFIRMED**.

| Metric | Zeek | tshark | Delta |
|---|---:|---:|---:|
| TCP/UDP packets | 2,032 | 2,032 | 0 |
| IP-layer bytes | 849,392 | 849,392 | 0 |

## 9. Committed case artifacts

The committed analysis of this case (Zeek, tshark, NetFlow, analyst timeline, chart) is in:

- Case folder: `cases/case04_c2_beacon`
- Committed report: `cases/case04_c2_beacon/report/report.md`
- Zeek logs: `cases/case04_c2_beacon/zeek`
- NetFlow export: `cases/case04_c2_beacon/netflow/export`
- Analyst timeline: `cases/case04_c2_beacon/timeline/timeline.csv`
- Flows (Zeek): `cases/case04_c2_beacon/flows`
- Excerpts: `cases/case04_c2_beacon/excerpts`
- Chart: `cases/case04_c2_beacon/viz/case04_c2_beacon_timeline.png`

## 10. Chain of custody

| UTC | Action | Item | SHA-256 | By | Note |
|---|---|---|---|---|---|
| 2026-11-18T19:06:05Z | generated and sealed by Presenter | `case04.pcap` | `eb59e98b1fcf78c3`… | kali | synthetic Scapy primary case; unchanged by the re-audit |
| 2026-11-18T19:12:04Z | Zeek + tshark + tcpdump analysis session | `case04.pcap` | `eb59e98b1fcf78c3`… | kali | synthetic primary case |

## Appendix A — capinfos

```
File name:           /home/kali/Forensics-Final/cases/case04_c2_beacon/raw/case04.pcap
File type:           pcap
File encapsulation:  ether
File timestamp precision:  microseconds (6)
Packet size limit:   file hdr: 65535 bytes
Number of packets:   2032
File size:           910376 bytes
Data size:           877840 bytes
Capture duration:    2593.178417 seconds
Earliest packet time: 2026-11-04 14:00:00.000000
Latest packet time:   2026-11-04 14:43:13.178417
Data byte rate:      338.52 bytes/sec
Data bit rate:       2708.15 bits/sec
Average packet size: 432.01 bytes
Average packet rate: 0.78 packets/sec
SHA256:              eb59e98b1fcf78c39cdc39ffc96d3c81dfffcc96d899f3206152e04ddf7cd675
SHA1:                a173c9f33a93233a35e7bd358858a68fcb10eca0
Strict time order:   True
Number of interfaces in file: 1
Interface #0 info:
                     Encapsulation = Ethernet (1 - ether)
                     Capture length = 65535
                     Time precision = microseconds (6)
                     Time ticks per second = 1000000
                     Number of stat entries = 0
                     Number of packets = 2032
```

## Limits

All times are UTC. Findings are derived from packet metadata and cleartext fields only. Encrypted payloads (SSH, TLS, dnscat2), host-side outcomes and operator intent are not claimed. Real-time alerts are triage leads; the rating column states how strongly each finding is supported.

## Files in this bundle

`REPORT.md`, `confidence_matrix.md`, `case_*.md`, `timeline.csv`, `alerts.csv`, `flows.csv`, `http_requests.csv`, `dns_queries.csv`, `iocs.csv`, `summary.json`, `SHA256SUMS.txt`.

