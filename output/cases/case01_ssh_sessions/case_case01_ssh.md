# CASE01 — SSH sessions / brute force (case01_ssh_sessions)

**Mode:** Case Library report (committed project evidence)  
**Evidence:** `case01.pcap` SHA-256 `771e90d78db4d11cfda58d345b490f612986c06c4e72627252f2c916de280c99`  
**Generated:** 2026-12-18T15:20:29Z

## CASE01 — SSH sessions / brute force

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

## Alerts

| # | Severity | Rule | Title | Source → Target | ATT&CK | Hits | First seen (UTC) |
|---|---|---|---|---|---|---:|---|
| 2 | **MEDIUM** | SSH-001 | Repeated SSH authentication sessions | 127.0.0.1 → 127.0.0.1:22 | T1110.001 (consistent with) | 1 | 2026-11-16 16:21:14.796Z |
| 1 | **LOW** | SSH-003 | Scripted SSH client banner | 127.0.0.1 → 127.0.0.1:22 | T1059 (consistent with) | 3 | 2026-11-16 16:20:54.608Z |

## Findings

| ID | Finding | ATT&CK | Rating | Evidence | Justification |
|---|---|---|---|---|---|
| OBS-01 | 107 packets in 3 reconstructed flows over 34.4 s | n/a | **Certain** | tshark field export of the sealed pcap; flows.csv | Counted directly from the capture; the pcap hash is recorded in the custody log. |
| OBS-02 | 3 SSH connection attempts from 1 client→server pair(s); busiest 127.0.0.1 → 127.0.0.1:22 (3 in 20.2 s) | n/a | **Certain** | SYN packets to SSH ports; ssh_sessions in summary.json | Each TCP SYN to the SSH port is a separate, countable session. |
| OBS-03 | SSH banners: 'SSH-2.0-libssh_0.12.2' ×3, 'SSH-2.0-OpenSSH_10.6p1 Debian-1' ×3 | n/a | **Certain** | SSH protocol identification strings (cleartext) | Banners are sent unencrypted before key exchange. |
| INT-04 | Pattern is consistent with automated password guessing (brute force) | T1110.001 | **Inferred** | alert SSH-001/002/003; session rate per pair | Session count/rate and a library client banner are measured; authentication results are encrypted, so success or failure of each attempt is not observable. |

## Alert timeline (UTC)

| Time | Event |
|---|---|
| 2026-11-16 16:20:54.608Z | ALERT SSH-003 Scripted SSH client banner (low) |
| 2026-11-16 16:21:14.796Z | ALERT SSH-001 Repeated SSH authentication sessions (medium) |
