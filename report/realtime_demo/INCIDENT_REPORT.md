# Real-Time Incident Report

**Session:** `20261218T120959Z_live_livedemo`  
**Mode:** live — source `lo`  
**Monitor run:** 2026-12-18T12:09:59Z → 2026-12-18T12:12:27Z (UTC)  
**Traffic window (packet time):** 2026-12-18T12:10:03Z → 2026-12-18T12:12:05Z (122.3 s)  
**Analyst:** kali

## 1. Summary

- Packets analysed: **946** (293,296 frame bytes)
- Alerts: **15** — critical 4, high 6, medium 4, low 1
- Rules fired: C2-001, C2-002, C2-003, DNS-001, DNS-002, NET-001, SSH-001, SSH-002, SSH-003, WEB-001, WEB-002, WEB-003, WEB-004, WEB-005

## 2. Alerts (highest severity first)

| # | Severity | Rule | Title | Source → Target | ATT&CK | Hits | First seen (UTC) |
|---|---|---|---|---|---|---:|---|
| 15 | **CRITICAL** | C2-003 | Large upload to beacon endpoint (possible exfiltration) | 127.0.0.1 → 127.0.0.2:8443 | T1041 | 1 | 2026-12-18 12:10:58.654Z |
| 10 | **CRITICAL** | DNS-001 | dnscat2 DNS tunnel signature | 127.0.0.1 → 127.0.0.1 | T1071.004, T1572 | 40 | 2026-12-18 12:10:25.927Z |
| 9 | **CRITICAL** | WEB-004 | Data exfiltration after SQL injection | 127.0.0.1 → 127.0.0.1:8080 | T1048.003 | 1 | 2026-12-18 12:10:23.424Z |
| 8 | **CRITICAL** | WEB-003 | Data staging via SQL INTO OUTFILE | 127.0.0.1 → 127.0.0.1:8080 | T1074.001 | 1 | 2026-12-18 12:10:22.005Z |
| 14 | **HIGH** | C2-001 | Periodic C2 beaconing | 127.0.0.1 → 127.0.0.2:8443 | T1071.001, T1571 | 3 | 2026-12-18 12:10:54.714Z |
| 12 | **HIGH** | C2-001 | Periodic C2 beaconing | 127.0.0.1 → 127.0.0.1:8443 | T1071.001, T1571 | 2 | 2026-12-18 12:10:42.400Z |
| 1 | **HIGH** | NET-001 | TCP port scan | 127.0.0.1 → 127.0.0.1 | T1046 | 57 | 2026-12-18 12:10:07.414Z |
| 11 | **HIGH** | DNS-002 | DNS tunnelling (long / high-entropy queries) | 127.0.0.1 → 127.0.0.1 | T1071.004, T1048 | 31 | 2026-12-18 12:10:27.284Z |
| 7 | **HIGH** | WEB-001 | SQL injection attempt | 127.0.0.1 → 127.0.0.1:8080 | T1190 | 7 | 2026-12-18 12:10:19.510Z |
| 4 | **HIGH** | SSH-002 | SSH brute-force attack | 127.0.0.1 → 127.0.0.1:2222 | T1110.001 | 5 | 2026-12-18 12:10:14.714Z |
| 13 | **MEDIUM** | C2-002 | Same TLS SNI served from multiple IPs (infrastructure rotation) | 127.0.0.1 → updates.cdn-lab.test | T1008, T1568 | 7 | 2026-12-18 12:10:46.535Z |
| 6 | **MEDIUM** | WEB-002 | Attack tool user agent | 127.0.0.1 → 127.0.0.1:8080 | T1595.002 | 9 | 2026-12-18 12:10:18.678Z |
| 5 | **MEDIUM** | WEB-005 | Cleartext credentials over HTTP | 127.0.0.1 → 127.0.0.1:8080 | T1078, T1040 | 1 | 2026-12-18 12:10:18.662Z |
| 3 | **MEDIUM** | SSH-001 | Repeated SSH authentication sessions | 127.0.0.1 → 127.0.0.1:2222 | T1110.001 (consistent with) | 7 | 2026-12-18 12:10:11.673Z |
| 2 | **LOW** | SSH-003 | Scripted SSH client banner | 127.0.0.1 → 127.0.0.1:2222 | T1059 (consistent with) | 13 | 2026-12-18 12:10:11.186Z |

### Alert detail

**#1 NET-001 — TCP port scan** (high)  
127.0.0.1 sent SYNs to 15 distinct ports in 30 s.  
- `frame 588: port 8080`
- `frame 600: port 8080`
- `frame 612: port 8080`
- `frame 624: port 8080`
- `frame 716: port 8443`
- `frame 733: port 8443`

**#2 SSH-003 — Scripted SSH client banner** (low)  
Client banner 'SSH-2.0-paramiko_5.0.0' is a library, typical of automated tools.  
- `frame 324: SSH-2.0-paramiko_5.0.0`
- `frame 350: SSH-2.0-paramiko_5.0.0`
- `frame 376: SSH-2.0-paramiko_5.0.0`
- `frame 402: SSH-2.0-paramiko_5.0.0`
- `frame 428: SSH-2.0-paramiko_5.0.0`
- `frame 454: SSH-2.0-paramiko_5.0.0`

**#3 SSH-001 — Repeated SSH authentication sessions** (medium)  
3 SSH sessions from 127.0.0.1 within 120 s.  
- `frame 191: SYN #4`
- `frame 217: SYN #5`
- `frame 243: SYN #6`
- `frame 269: SYN #7`
- `frame 295: SYN #8`
- `frame 321: SYN #9`

**#4 SSH-002 — SSH brute-force attack** (high)  
10 SSH sessions from 127.0.0.1 within 120 s (threshold 10).  
- `frame 347: SYN #10`
- `frame 373: SYN #11`
- `frame 399: SYN #12`
- `frame 425: SYN #13`
- `frame 451: SYN #14`

**#5 WEB-005 — Cleartext credentials over HTTP** (medium)  
POST with form fields 'username,password,Login' sent unencrypted.  
- `frame 500: POST /login.php`

**#6 WEB-002 — Attack tool user agent** (medium)  
User-Agent 'sqlmap/1.8.4#stable (https://sqlmap.org)' belongs to an offensive tool.  
- `frame 554: GET /vulnerabilities/sqli/?id=1' ORDER BY 2-- -&Submit=Submit&x=1`
- `frame 567: GET /vulnerabilities/sqli/?id=1' ORDER BY 3-- -&Submit=Submit&x=1`
- `frame 579: GET /vulnerabilities/sqli/?id=1' UNION SELECT 1,2-- -&Submit=Submit&x=1`
- `frame 591: GET /vulnerabilities/sqli/?id=1' UNION SELECT table_name,2 FROM information_schema.t`
- `frame 603: GET /vulnerabilities/sqli/?id=1' UNION SELECT user,password FROM users-- -&x=1`
- `frame 615: GET /vulnerabilities/sqli/?id=1' UNION SELECT id,email FROM customers INTO OUTFILE '`

**#7 WEB-001 — SQL injection attempt** (high)  
Request URI contains SQL injection syntax.  
- `frame 554: /vulnerabilities/sqli/?id=1' ORDER BY 2-- -&Submit=Submit&x=1`
- `frame 567: /vulnerabilities/sqli/?id=1' ORDER BY 3-- -&Submit=Submit&x=1`
- `frame 579: /vulnerabilities/sqli/?id=1' UNION SELECT 1,2-- -&Submit=Submit&x=1`
- `frame 591: /vulnerabilities/sqli/?id=1' UNION SELECT table_name,2 FROM information_schema.tables-- -&x=1`
- `frame 603: /vulnerabilities/sqli/?id=1' UNION SELECT user,password FROM users-- -&x=1`
- `frame 615: /vulnerabilities/sqli/?id=1' UNION SELECT id,email FROM customers INTO OUTFILE '/var/www/html/dump/customers.c`

**#8 WEB-003 — Data staging via SQL INTO OUTFILE** (critical)  
Injected query writes database rows to a file on the server.  
- `frame 615: /vulnerabilities/sqli/?id=1' UNION SELECT id,email FROM customers INTO OUTFILE '/var/www/html/dump/customers.c`

**#9 WEB-004 — Data exfiltration after SQL injection** (critical)  
Server returned text/csv (21,215 B) for '/dump/customers.csv' to a client that performed SQL injection.  
- `frame 631: HTTP 200 text/csv`

**#10 DNS-001 — dnscat2 DNS tunnel signature** (critical)  
Query name starts with the dnscat2 direct-mode label 'dnscat.'.  
- `frame 704: dnscat.bb7300228a331fdde7032f33a71e1b2e257d80166e348e00fcb17914.ff.exf...`
- `frame 706: dnscat.bb730023334359b90efed75da5f0ada1d5e6b256f4a6bd0aee7eb39c.ff.exf...`
- `frame 708: dnscat.bb73002409fc96082d34c2dfc1295d92073b5ea1dc8ef8da95f14dfd.ff.exf...`
- `frame 710: dnscat.bb730025bbf3f11cb5b43e700273a78d12de55e4a7eab741ed2abf13.ff.exf...`
- `frame 712: dnscat.bb730026951dcee3a7a4f3aac67ec76a2ce4469cc76df650f134bf25.ff.exf...`
- `frame 714: dnscat.bb730027265fda17a34611b1533d8a281ff680dc5791b0ce0a11c25b.ff.exf...`

**#11 DNS-002 — DNS tunnelling (long / high-entropy queries)** (high)  
10 long or high-entropy queries in 60 s (name 81 chars, entropy 3.79); record types: TXT 4, A 3, CNAME 3, MX 3.  
- `frame 704: dnscat.bb7300228a331fdde7032f33a71e1b2e257d80166e348e00fcb17914.ff.exf`
- `frame 706: dnscat.bb730023334359b90efed75da5f0ada1d5e6b256f4a6bd0aee7eb39c.ff.exf`
- `frame 708: dnscat.bb73002409fc96082d34c2dfc1295d92073b5ea1dc8ef8da95f14dfd.ff.exf`
- `frame 710: dnscat.bb730025bbf3f11cb5b43e700273a78d12de55e4a7eab741ed2abf13.ff.exf`
- `frame 712: dnscat.bb730026951dcee3a7a4f3aac67ec76a2ce4469cc76df650f134bf25.ff.exf`
- `frame 714: dnscat.bb730027265fda17a34611b1533d8a281ff680dc5791b0ce0a11c25b.ff.exf`

**#12 C2-001 — Periodic C2 beaconing** (high)  
5 connections, median interval 2.07 s, jitter CV 0.06 (threshold 0.35).  
- `frame 778: connection #5`
- `frame 793: connection #6`

**#13 C2-002 — Same TLS SNI served from multiple IPs (infrastructure rotation)** (medium)  
SNI 'updates.cdn-lab.test' contacted on 2 IPs: 127.0.0.1, 127.0.0.2.  
- `frame 826: SNI updates.cdn-lab.test -> 127.0.0.2`
- `frame 849: SNI updates.cdn-lab.test -> 127.0.0.2`
- `frame 864: SNI updates.cdn-lab.test -> 127.0.0.2`
- `frame 879: SNI updates.cdn-lab.test -> 127.0.0.2`
- `frame 894: SNI updates.cdn-lab.test -> 127.0.0.2`
- `frame 909: SNI updates.cdn-lab.test -> 127.0.0.2`

**#14 C2-001 — Periodic C2 beaconing** (high)  
5 connections, median interval 2.08 s, jitter CV 0.07 (threshold 0.35).  
- `frame 876: connection #5`
- `frame 891: connection #6`
- `frame 906: connection #7`

**#15 C2-003 — Large upload to beacon endpoint (possible exfiltration)** (critical)  
50,985 B sent client->server in one session to an endpoint already flagged for beaconing.  
- `tcp.stream 88 up to frame 916`

## 3. Traffic profile

| Protocol | Packets |
|---|---:|
| SSH | 360 |
| TLS | 199 |
| HTTP | 179 |
| TCP | 122 |
| DNS | 86 |

| Top talker | Bytes | Packets |
|---|---:|---:|
| 127.0.0.1 → 127.0.0.1 | 162,250 | 837 |
| 127.0.0.1 → 127.0.0.2 | 106,694 | 58 |
| 127.0.0.2 → 127.0.0.1 | 24,352 | 51 |

## 4. Evidence and chain of custody

| File | SHA-256 | Bytes | Sealed (UTC) |
|---|---|---:|---|
| `live_00001_20261218120959.pcapng` | `6723193432a5f4f1c51d3b597752650898ce0445f30a707f656d42b7f61322fb` | 143,272 | 2026-12-18T12:10:30Z |
| `live_00002_20261218121029.pcapng` | `c82e96689b07c2ad9cb8dafe2a0c593abf22231258bd21da12ecb7e0ab7e4a66` | 180,660 | 2026-12-18T12:11:00Z |
| `live_00003_20261218121059.pcapng` | `25ad87f7dd28f33e8c214e60a51c352f741cb82715156f7fe78857ffc7f7d46f` | 1,292 | 2026-12-18T12:11:30Z |
| `live_00004_20261218121129.pcapng` | `f8d8f74ab67d7b436298d45a8a2f5e52530e8e5dff02866b6d2c826f2f361aad` | 1,292 | 2026-12-18T12:12:00Z |
| `live_00005_20261218121159.pcapng` | `430a3c3cc82481759a1cec424cbba1f0797332f26dfc148f2b4b7acca4c4c2e0` | 488 | 2026-12-18T12:12:21Z |
| `session_merged.pcap` | `c13b2d821a683525678615eee90c8e338690ecfc6704e00905044a4880fbaca9` | 308,616 | 2026-12-18T12:12:26Z |

Full custody log: `custody_log.csv`. Verify with `cd 20261218T120959Z_live_livedemo/evidence && sha256sum -c *.sha256`.

## 5. Next steps

Run the full offline pipeline (Zeek, tshark, nfdump, timeline, confidence report) on the sealed capture:

```bash
python3 tools/analyze_pcap.py 20261218T120959Z_live_livedemo/evidence/session_merged.pcap
```

*Real-time alerts are triage leads. Each one should be confirmed with the offline pipeline and rated Certain / Likely / Inferred before it is reported as a finding.*
