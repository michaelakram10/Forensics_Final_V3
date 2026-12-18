# Case Library — overview of the four project cases

**Generated:** 2026-12-18T15:20:30Z by `tools/forensics_app`  
**Mode:** Case Library (committed project evidence)

Each sealed case pcap was integrity-checked against its committed SHA-256 sidecar, re-analysed with the real-time detection engine and profiled against all four case types. Per-case bundles are in `output/cases/<case>/`.

## Summary

| Case | Type | Provenance | Integrity | Packets | Flows | Duration (s) | Alerts | Rules fired | Own-case verdict |
|---|---|---|---|---:|---:|---:|---:|---|---|
| case01 | SSH sessions / brute force | Real loopback capture of local sshd (presenter-generated), s | OK | 107 | 3 | 34.4 | 2 | SSH-001, SSH-003 | **Detected** |
| case02 | Web SQL injection & CSV exfiltration | Synthetic reconstruction generated with Scapy (private lab g | OK | 203 | 3 | 132.9 | 5 | WEB-001, WEB-002, WEB-003, WEB-004, WEB-005 | **Detected** |
| case03 | DNS tunnelling (dnscat2) | Real loopback capture of dnscat2 DNS traffic (presenter-gene | OK | 890 | 1 | 298.5 | 2 | DNS-001, DNS-002 | **Detected** |
| case04 | C2 beaconing & large upload | Synthetic reconstruction generated with Scapy (private lab g | OK | 2,032 | 52 | 2,593.2 | 4 | C2-001, C2-002, C2-003 | **Detected** |

## Cross-case detection matrix

Rows are evidence files, columns are case types: a cell shows the verdict of that case type on that file. Only the diagonal should be detected.

| Evidence \ case type | SSH brute force | SQLi + exfil | DNS tunnel | C2 beacon |
|---|---|---|---|---|
| case01_ssh_sessions | Detected | Not observed | Not observed | Not observed |
| case02_web_sqli | Not observed | Detected | Not observed | Not observed |
| case03_dns_tunnel | Not observed | Not observed | Detected | Not observed |
| case04_c2_beacon | Not observed | Not observed | Not observed | Detected |

## Findings by confidence

| Case | Certain | Likely | Inferred |
|---|---:|---:|---:|
| case01 | 3 | 0 | 1 |
| case02 | 6 | 1 | 0 |
| case03 | 3 | 1 | 0 |
| case04 | 5 | 2 | 0 |

## CASE01 — SSH sessions / brute force

Evidence `case01.pcap` SHA-256 `771e90d78db4d11cfda58d345b490f612986c06c4e72627252f2c916de280c99`; 2026-11-16 16:20:54.608Z → 2026-11-16 16:21:28.993Z. Full bundle: `output/cases/case01_ssh_sessions/REPORT.md`; committed report: `cases/case01_ssh_sessions/report/report.md`.

| ID | Finding | ATT&CK | Rating | Evidence | Justification |
|---|---|---|---|---|---|
| OBS-01 | 107 packets in 3 reconstructed flows over 34.4 s | n/a | **Certain** | tshark field export of the sealed pcap; flows.csv | Counted directly from the capture; the pcap hash is recorded in the custody log. |
| OBS-02 | 3 SSH connection attempts from 1 client→server pair(s); busiest 127.0.0.1 → 127.0.0.1:22 (3 in 20.2 s) | n/a | **Certain** | SYN packets to SSH ports; ssh_sessions in summary.json | Each TCP SYN to the SSH port is a separate, countable session. |
| OBS-03 | SSH banners: 'SSH-2.0-libssh_0.12.2' ×3, 'SSH-2.0-OpenSSH_10.6p1 Debian-1' ×3 | n/a | **Certain** | SSH protocol identification strings (cleartext) | Banners are sent unencrypted before key exchange. |
| INT-04 | Pattern is consistent with automated password guessing (brute force) | T1110.001 | **Inferred** | alert SSH-001/002/003; session rate per pair | Session count/rate and a library client banner are measured; authentication results are encrypted, so success or failure of each attempt is not observable. |

| # | Severity | Rule | Title | Source → Target | ATT&CK | Hits | First seen (UTC) |
|---|---|---|---|---|---|---:|---|
| 2 | **MEDIUM** | SSH-001 | Repeated SSH authentication sessions | 127.0.0.1 → 127.0.0.1:22 | T1110.001 (consistent with) | 1 | 2026-11-16 16:21:14.796Z |
| 1 | **LOW** | SSH-003 | Scripted SSH client banner | 127.0.0.1 → 127.0.0.1:22 | T1059 (consistent with) | 3 | 2026-11-16 16:20:54.608Z |

## CASE02 — Web SQL injection & CSV exfiltration

Evidence `case02.pcap` SHA-256 `e7980e5a135355fe2535a7df9bebb7dfbf73805edafd51a011a3e0fa3d5823c9`; 2026-11-03 13:20:00.000Z → 2026-11-03 13:22:12.889Z. Full bundle: `output/cases/case02_web_sqli/REPORT.md`; committed report: `cases/case02_web_sqli/report/report.md`.

| ID | Finding | ATT&CK | Rating | Evidence | Justification |
|---|---|---|---|---|---|
| OBS-01 | 203 packets in 3 reconstructed flows over 132.9 s | n/a | **Certain** | tshark field export of the sealed pcap; flows.csv | Counted directly from the capture; the pcap hash is recorded in the custody log. |
| OBS-02 | 10 of 17 HTTP requests contain SQL-injection syntax | T1190 | **Certain** | HTTP request URIs (http_requests.csv); alert WEB-001 | Injection strings are visible in cleartext request lines. |
| OBS-03 | 11 requests carry an offensive-tool User-Agent (sqlmap/1.7.11#stable (https://sqlmap.org), Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0) | T1595.002 | **Certain** | HTTP User-Agent header; alert WEB-002 | Header value is directly observed. |
| OBS-04 | 1 request(s) use SQL INTO OUTFILE | T1074.001 | **Certain** | Request URI; alert WEB-003 | The staging statement is directly visible. |
| OBS-05 | 1 file download(s) answered 2xx after injection | T1048.003 | **Certain** | HTTP response code/content-type; alert WEB-004 | Request and successful response are both in the capture. |
| INT-06 | Database contents were staged to a file and exfiltrated over HTTP | T1074.001, T1048.003 | **Likely** | Sequence OUTFILE → download in timeline.csv | Strong sequence, but server-side file contents/origin are not proven by traffic alone. |
| OBS-07 | 1 form submission(s) send password fields in cleartext | T1078, T1040 | **Certain** | urlencoded form keys; alert WEB-005 | Form keys are visible. |

| # | Severity | Rule | Title | Source → Target | ATT&CK | Hits | First seen (UTC) |
|---|---|---|---|---|---|---:|---|
| 4 | **CRITICAL** | WEB-003 | Data staging via SQL INTO OUTFILE | 192.168.56.10 → 192.168.56.30:80 | T1074.001 | 1 | 2026-11-03 13:21:42.067Z |
| 5 | **CRITICAL** | WEB-004 | Data exfiltration after SQL injection | 192.168.56.10 → 192.168.56.30:80 | T1048.003 | 1 | 2026-11-03 13:22:12.887Z |
| 3 | **HIGH** | WEB-001 | SQL injection attempt | 192.168.56.10 → 192.168.56.30:80 | T1190 | 10 | 2026-11-03 13:21:36.085Z |
| 1 | **MEDIUM** | WEB-005 | Cleartext credentials over HTTP | 192.168.56.10 → 192.168.56.30:80 | T1078, T1040 | 1 | 2026-11-03 13:20:04.205Z |
| 2 | **MEDIUM** | WEB-002 | Attack tool user agent | 192.168.56.10 → 192.168.56.30:80 | T1595.002 | 11 | 2026-11-03 13:21:35.455Z |

## CASE03 — DNS tunnelling (dnscat2)

Evidence `case03.pcap` SHA-256 `e06cac58e6204357992523b8b75f8c22503c7a82e313f00697c2bf74f7ed44eb`; 2026-11-18 18:25:25.008Z → 2026-11-18 18:30:23.514Z. Full bundle: `output/cases/case03_dns_tunnel/REPORT.md`; committed report: `cases/case03_dns_tunnel/report/report.md`.

| ID | Finding | ATT&CK | Rating | Evidence | Justification |
|---|---|---|---|---|---|
| OBS-01 | 890 packets in 1 reconstructed flows over 298.5 s | n/a | **Certain** | tshark field export of the sealed pcap; flows.csv | Counted directly from the capture; the pcap hash is recorded in the custody log. |
| OBS-02 | 445 DNS queries (445 unique); 445 carry the 'dnscat.' label; longest name 240 chars | T1071.004 | **Certain** | DNS query names (dns_queries.csv); alert DNS-001 | Names and record types are cleartext. |
| OBS-03 | 445 queries are long or high-entropy (mean entropy 2.6 bits/char); record types CNAME 164, MX 150, TXT 131 | T1048 | **Certain** | Length/entropy measured per name; alert DNS-002 | Measured from the wire. |
| INT-04 | DNS is used as a covert command/data channel (tunnel) | T1572 | **Likely** | dnscat2 signature + volume/entropy pattern | Signature and structure match dnscat2; payload is encrypted so content is not recoverable. |

| # | Severity | Rule | Title | Source → Target | ATT&CK | Hits | First seen (UTC) |
|---|---|---|---|---|---|---:|---|
| 1 | **CRITICAL** | DNS-001 | dnscat2 DNS tunnel signature | 127.0.0.1 → 127.0.0.1 | T1071.004, T1572 | 445 | 2026-11-18 18:25:25.008Z |
| 2 | **HIGH** | DNS-002 | DNS tunnelling (long / high-entropy queries) | 127.0.0.1 → 127.0.0.1 | T1071.004, T1048 | 436 | 2026-11-18 18:25:33.099Z |

## CASE04 — C2 beaconing & large upload

Evidence `case04.pcap` SHA-256 `eb59e98b1fcf78c39cdc39ffc96d3c81dfffcc96d899f3206152e04ddf7cd675`; 2026-11-04 14:00:00.000Z → 2026-11-04 14:43:13.178Z. Full bundle: `output/cases/case04_c2_beacon/REPORT.md`; committed report: `cases/case04_c2_beacon/report/report.md`.

| ID | Finding | ATT&CK | Rating | Evidence | Justification |
|---|---|---|---|---|---|
| OBS-01 | 2,032 packets in 52 reconstructed flows over 2593.2 s | n/a | **Certain** | tshark field export of the sealed pcap; flows.csv | Counted directly from the capture; the pcap hash is recorded in the custody log. |
| OBS-02 | 26 connections 192.168.56.40 → 203.0.113.50:8443 at a median interval of 55.8 s (MAD 7.1 s, CV 0.11) | T1071.001 | **Certain** | SYN timestamps (beacon chart); alert C2-001 | Intervals are measured, not estimated. |
| OBS-03 | 24 connections 192.168.56.40 → 203.0.113.51:8443 at a median interval of 57.1 s (MAD 2.4 s, CV 0.09) | T1071.001 | **Certain** | SYN timestamps (beacon chart); alert C2-001 | Intervals are measured, not estimated. |
| OBS-04 | TLS SNI 'updates.cdn-lab.test' contacted on 2 IPs (203.0.113.50, 203.0.113.51) | T1008, T1568 | **Certain** | ClientHello SNI; alert C2-002 | SNI is cleartext in the handshake. |
| OBS-05 | 86,263 B uploaded in one session to beacon endpoint 203.0.113.51:8443 | T1041 | **Certain** | TCP payload byte count; alert C2-003 | Byte counts are measured. |
| INT-06 | The upload is data exfiltration over the C2 channel | T1041 | **Likely** | Upload to an endpoint already showing periodic beaconing | TLS payload is encrypted; the nature of the uploaded data cannot be shown. |
| INT-07 | Regular, low-jitter timing indicates automated C2 beaconing | T1071.001 | **Likely** | Interval statistics | Periodicity is measured; operator tasking is not observable. |

| # | Severity | Rule | Title | Source → Target | ATT&CK | Hits | First seen (UTC) |
|---|---|---|---|---|---|---:|---|
| 4 | **CRITICAL** | C2-003 | Large upload to beacon endpoint (possible exfiltration) | 192.168.56.40 → 203.0.113.51:8443 | T1041 | 1 | 2026-11-04 14:31:38.807Z |
| 1 | **HIGH** | C2-001 | Periodic C2 beaconing | 192.168.56.40 → 203.0.113.50:8443 | T1071.001, T1571 | 22 | 2026-11-04 14:04:03.569Z |
| 3 | **HIGH** | C2-001 | Periodic C2 beaconing | 192.168.56.40 → 203.0.113.51:8443 | T1071.001, T1571 | 20 | 2026-11-04 14:24:45.409Z |
| 2 | **MEDIUM** | C2-002 | Same TLS SNI served from multiple IPs (infrastructure rotation) | 192.168.56.40 → updates.cdn-lab.test | T1008, T1568 | 24 | 2026-11-04 14:21:05.044Z |

## Project documents

- Final report: `report/FINAL_REPORT.md`
- Methodology: `report/methodology.md`
- Confidence matrix: `report/confidence_matrix.md`
- Data provenance: `report/data_provenance.md`
- Test results: `report/TEST_RESULTS.md`
- Real-time test results: `report/REALTIME_TEST_RESULTS.md`
- Hash manifest: `report/hash_manifest.md`
- Flows reconciliation: `report/flows_reconciliation.md`
- NetFlow reconciliation: `report/netflow_reconciliation.md`
- Excerpts index: `report/excerpts_index.md`
- Tool versions: `report/tool_versions.md`
- Appendix A — raw evidence: `report/APPENDIX_A_raw_evidence.md`
- Presentation notes: `report/PRESENTATION.md`
- How to run: `docs/HOW_TO_RUN.md`
- Presentation runbook: `docs/PRESENTATION_RUNBOOK.md`
- New case pipeline: `docs/NEW_CASE_PIPELINE.md`
- Two-host capture runbook: `docs/TWO_HOST_CAPTURE_RUNBOOK.md`
