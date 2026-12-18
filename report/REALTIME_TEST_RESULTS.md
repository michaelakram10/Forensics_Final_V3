# Real-Time Detection Engine — Test Results

Generated 2026-12-18 14:39:37Z by `tools/realtime/selftest.py`. Each sealed case pcap is streamed packet-by-packet through `tools/realtime/detectors.py` exactly as live traffic would be; timings use packet timestamps.

| Case | Packets | Engine time (s) | Rules fired | Expected rules present | Forbidden rules absent | Result |
|---|---:|---:|---|---|---|---|
| case01_ssh_sessions | 107 | 0.26 | SSH-001, SSH-003 | yes | yes | **PASS** |
| case02_web_sqli | 203 | 0.13 | WEB-001, WEB-002, WEB-003, WEB-004, WEB-005 | yes | yes | **PASS** |
| case03_dns_tunnel | 890 | 0.17 | DNS-001, DNS-002 | yes | yes | **PASS** |
| case04_c2_beacon | 2,032 | 0.24 | C2-001, C2-002, C2-003 | yes | yes | **PASS** |

## Alerts per case

### case01_ssh_sessions

| Rule | Severity | Title | Source → Target | ATT&CK | Hits | Time from first packet to alert |
|---|---|---|---|---|---:|---:|
| SSH-003 | low | Scripted SSH client banner | 127.0.0.1 → 127.0.0.1:22 | T1059 (consistent with) | 3 | 0.0 s |
| SSH-001 | medium | Repeated SSH authentication sessions | 127.0.0.1 → 127.0.0.1:22 | T1110.001 (consistent with) | 1 | 20.2 s |

### case02_web_sqli

| Rule | Severity | Title | Source → Target | ATT&CK | Hits | Time from first packet to alert |
|---|---|---|---|---|---:|---:|
| WEB-005 | medium | Cleartext credentials over HTTP | 192.168.56.10 → 192.168.56.30:80 | T1078, T1040 | 1 | 4.2 s |
| WEB-002 | medium | Attack tool user agent | 192.168.56.10 → 192.168.56.30:80 | T1595.002 | 11 | 95.5 s |
| WEB-001 | high | SQL injection attempt | 192.168.56.10 → 192.168.56.30:80 | T1190 | 10 | 96.1 s |
| WEB-003 | critical | Data staging via SQL INTO OUTFILE | 192.168.56.10 → 192.168.56.30:80 | T1074.001 | 1 | 102.1 s |
| WEB-004 | critical | Data exfiltration after SQL injection | 192.168.56.10 → 192.168.56.30:80 | T1048.003 | 1 | 132.9 s |

### case03_dns_tunnel

| Rule | Severity | Title | Source → Target | ATT&CK | Hits | Time from first packet to alert |
|---|---|---|---|---|---:|---:|
| DNS-001 | critical | dnscat2 DNS tunnel signature | 127.0.0.1 → 127.0.0.1 | T1071.004, T1572 | 445 | 0.0 s |
| DNS-002 | high | DNS tunnelling (long / high-entropy queries) | 127.0.0.1 → 127.0.0.1 | T1071.004, T1048 | 436 | 8.1 s |

### case04_c2_beacon

| Rule | Severity | Title | Source → Target | ATT&CK | Hits | Time from first packet to alert |
|---|---|---|---|---|---:|---:|
| C2-001 | high | Periodic C2 beaconing | 192.168.56.40 → 203.0.113.50:8443 | T1071.001, T1571 | 22 | 243.6 s |
| C2-002 | medium | Same TLS SNI served from multiple IPs (infrastructure rotation) | 192.168.56.40 → updates.cdn-lab.test | T1008, T1568 | 24 | 1265.0 s |
| C2-001 | high | Periodic C2 beaconing | 192.168.56.40 → 203.0.113.51:8443 | T1071.001, T1571 | 20 | 1485.4 s |
| C2-003 | critical | Large upload to beacon endpoint (possible exfiltration) | 192.168.56.40 → 203.0.113.51:8443 | T1041 | 1 | 1898.8 s |

**Overall: ALL PASS**
