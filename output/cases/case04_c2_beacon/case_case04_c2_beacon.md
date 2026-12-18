# CASE04 — C2 beaconing & large upload (case04_c2_beacon)

**Mode:** Case Library report (committed project evidence)  
**Evidence:** `case04.pcap` SHA-256 `eb59e98b1fcf78c39cdc39ffc96d3c81dfffcc96d899f3206152e04ddf7cd675`  
**Generated:** 2026-12-18T15:20:30Z

## CASE04 — C2 beaconing & large upload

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

## Alerts

| # | Severity | Rule | Title | Source → Target | ATT&CK | Hits | First seen (UTC) |
|---|---|---|---|---|---|---:|---|
| 4 | **CRITICAL** | C2-003 | Large upload to beacon endpoint (possible exfiltration) | 192.168.56.40 → 203.0.113.51:8443 | T1041 | 1 | 2026-11-04 14:31:38.807Z |
| 1 | **HIGH** | C2-001 | Periodic C2 beaconing | 192.168.56.40 → 203.0.113.50:8443 | T1071.001, T1571 | 22 | 2026-11-04 14:04:03.569Z |
| 3 | **HIGH** | C2-001 | Periodic C2 beaconing | 192.168.56.40 → 203.0.113.51:8443 | T1071.001, T1571 | 20 | 2026-11-04 14:24:45.409Z |
| 2 | **MEDIUM** | C2-002 | Same TLS SNI served from multiple IPs (infrastructure rotation) | 192.168.56.40 → updates.cdn-lab.test | T1008, T1568 | 24 | 2026-11-04 14:21:05.044Z |

## Findings

| ID | Finding | ATT&CK | Rating | Evidence | Justification |
|---|---|---|---|---|---|
| OBS-01 | 2,032 packets in 52 reconstructed flows over 2593.2 s | n/a | **Certain** | tshark field export of the sealed pcap; flows.csv | Counted directly from the capture; the pcap hash is recorded in the custody log. |
| OBS-02 | 26 connections 192.168.56.40 → 203.0.113.50:8443 at a median interval of 55.8 s (MAD 7.1 s, CV 0.11) | T1071.001 | **Certain** | SYN timestamps (beacon chart); alert C2-001 | Intervals are measured, not estimated. |
| OBS-03 | 24 connections 192.168.56.40 → 203.0.113.51:8443 at a median interval of 57.1 s (MAD 2.4 s, CV 0.09) | T1071.001 | **Certain** | SYN timestamps (beacon chart); alert C2-001 | Intervals are measured, not estimated. |
| OBS-04 | TLS SNI 'updates.cdn-lab.test' contacted on 2 IPs (203.0.113.50, 203.0.113.51) | T1008, T1568 | **Certain** | ClientHello SNI; alert C2-002 | SNI is cleartext in the handshake. |
| OBS-05 | 86,263 B uploaded in one session to beacon endpoint 203.0.113.51:8443 | T1041 | **Certain** | TCP payload byte count; alert C2-003 | Byte counts are measured. |
| INT-06 | The upload is data exfiltration over the C2 channel | T1041 | **Likely** | Upload to an endpoint already showing periodic beaconing | TLS payload is encrypted; the nature of the uploaded data cannot be shown. |
| INT-07 | Regular, low-jitter timing indicates automated C2 beaconing | T1071.001 | **Likely** | Interval statistics | Periodicity is measured; operator tasking is not observable. |

## Alert timeline (UTC)

| Time | Event |
|---|---|
| 2026-11-04 14:04:03.569Z | ALERT C2-001 Periodic C2 beaconing (high) |
| 2026-11-04 14:21:05.044Z | ALERT C2-002 Same TLS SNI served from multiple IPs (infrastructure rotation) (medium) |
| 2026-11-04 14:24:45.409Z | ALERT C2-001 Periodic C2 beaconing (high) |
| 2026-11-04 14:31:38.807Z | ALERT C2-003 Large upload to beacon endpoint (possible exfiltration) (critical) |
