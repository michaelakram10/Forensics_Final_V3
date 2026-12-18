# Case Library — case03_dns_tunnel

**Mode:** Case Library report (committed project evidence)  
**Generated:** 2026-12-18T15:20:30Z by `tools/forensics_app` (analysis schema 3)  
**Analyst:** kali  
**Evidence:** `case03.pcap` — SHA-256 `e06cac58e6204357992523b8b75f8c22503c7a82e313f00697c2bf74f7ed44eb` (131,029 B)  
**Provenance:** Real loopback capture of dnscat2 DNS traffic (presenter-generated), sealed as case03.pcap  
**Traffic window (UTC):** 2026-11-18 18:25:25.008Z → 2026-11-18 18:30:23.514Z (298.5 s)

This report was generated from one of the project's four sealed case captures. The pcap was re-analysed with the same engine used for live traffic and the results are cross-referenced with the committed case artifacts (Zeek, NetFlow, analyst timeline and case report).

## 1. Executive summary

Activity matching the following project case types was found:

- **CASE03 DNS tunnelling (dnscat2)** — Detected (critical); rules DNS-001, DNS-002; ATT&CK T1071.004, T1572, T1048

- Packets: **890** (114.0 KB), flows: **1**, hosts: **1**
- Alerts: **2** — critical 1, high 1, medium 0, low 0
- Rules fired: DNS-001, DNS-002

> Sealed pcap integrity: OK (sidecar `cases/case03_dns_tunnel/raw/case03.pcap.sha256`).

## 2. Case classification

| Case | Type | Verdict | Score | Rules fired | ATT&CK |
|---|---|---|---:|---|---|
| case01 | SSH sessions / brute force | **Not observed** | 0 | — | T1110.001 |
| case02 | Web SQL injection & CSV exfiltration | **Not observed** | 0 | — | T1190, T1074.001, T1048.003 |
| case03 | DNS tunnelling (dnscat2) | **Detected** | 75 | DNS-001, DNS-002 | T1071.004, T1572, T1048 |
| case04 | C2 beaconing & large upload | **Not observed** | 0 | — | T1071.001, T1571, T1041 |

## 3. Findings and confidence

**Certain** = directly observed in packet fields and countable; **Likely** = strong pattern with one interpretive step; **Inferred** = consistent with the evidence but not provable from traffic alone (report/methodology.md §5).

| ID | Finding | ATT&CK | Rating | Evidence | Justification |
|---|---|---|---|---|---|
| OBS-01 | 890 packets in 1 reconstructed flows over 298.5 s | n/a | **Certain** | tshark field export of the sealed pcap; flows.csv | Counted directly from the capture; the pcap hash is recorded in the custody log. |
| OBS-02 | 445 DNS queries (445 unique); 445 carry the 'dnscat.' label; longest name 240 chars | T1071.004 | **Certain** | DNS query names (dns_queries.csv); alert DNS-001 | Names and record types are cleartext. |
| OBS-03 | 445 queries are long or high-entropy (mean entropy 2.6 bits/char); record types CNAME 164, MX 150, TXT 131 | T1048 | **Certain** | Length/entropy measured per name; alert DNS-002 | Measured from the wire. |
| INT-04 | DNS is used as a covert command/data channel (tunnel) | T1572 | **Likely** | dnscat2 signature + volume/entropy pattern | Signature and structure match dnscat2; payload is encrypted so content is not recoverable. |

## 4. Alerts (highest severity first)

| # | Severity | Rule | Title | Source → Target | ATT&CK | Hits | First seen (UTC) |
|---|---|---|---|---|---|---:|---|
| 1 | **CRITICAL** | DNS-001 | dnscat2 DNS tunnel signature | 127.0.0.1 → 127.0.0.1 | T1071.004, T1572 | 445 | 2026-11-18 18:25:25.008Z |
| 2 | **HIGH** | DNS-002 | DNS tunnelling (long / high-entropy queries) | 127.0.0.1 → 127.0.0.1 | T1071.004, T1048 | 436 | 2026-11-18 18:25:33.099Z |

### Alert evidence

**#1 DNS-001 — dnscat2 DNS tunnel signature** (critical): Query name starts with the dnscat2 direct-mode label 'dnscat.'.  
- `frame 879: dnscat.7c84019658ef809ae4de9300aff08244f3`
- `frame 881: dnscat.7b160196582bb754c9ee5c00b060e613ce`
- `frame 883: dnscat.2397019658263a0924160600b1b805bd21`
- `frame 885: dnscat.b3060196585cebf0e9b1c600b2093189d0`
- `frame 887: dnscat.fb59019658b05e957197d700b3dc93067d`
- `frame 889: dnscat.dbb30196584ef82b8ed59a00b452340488`

**#2 DNS-002 — DNS tunnelling (long / high-entropy queries)** (high): 10 long or high-entropy queries in 60 s (name 41 chars, entropy 2.58); record types: TXT 7, MX 2, CNAME 1.  
- `frame 879: dnscat.7c84019658ef809ae4de9300aff08244f3`
- `frame 881: dnscat.7b160196582bb754c9ee5c00b060e613ce`
- `frame 883: dnscat.2397019658263a0924160600b1b805bd21`
- `frame 885: dnscat.b3060196585cebf0e9b1c600b2093189d0`
- `frame 887: dnscat.fb59019658b05e957197d700b3dc93067d`
- `frame 889: dnscat.dbb30196584ef82b8ed59a00b452340488`

## 5. Case detail

### CASE03 — DNS tunnelling (dnscat2)

**Verdict:** Detected (score 75/100)  
**Rules fired:** DNS-001, DNS-002 of DNS-001, DNS-002  
**ATT&CK:** T1071.004, T1572, T1048

Indicators:

- 445 DNS queries, 445 unique, 445 dnscat-tagged, 445 long/high-entropy, longest 240 chars

445 queries, 445 unique names, 445 dnscat-tagged, 445 long/high-entropy; mean length 43.4, longest 240 chars, mean entropy 2.6 bits/char.

| Record type | Queries |
|---|---:|
| CNAME | 164 |
| MX | 150 |
| TXT | 131 |

| Base domain | Queries |
|---|---:|
| `b86d38264bde3c1cbcc94e8bec2d0c05e62443f7938905b7d04b44952a50.9f741f9cf17edcdde4b0ac85f7` | 1 |
| `bfaa03bb731bd0a9b82c790000532222e2e9256897372d52dcb1e2c7e01c.dd5b47730bea27887f25b55d5e135ccf423fab` | 1 |
| `947700bb73e8808cf1bcfc000159fc043e6c6d63c156c106ac2d0078337c.fd7d` | 1 |
| `dnscat.a28e01bb739da4787723b60002c83ab9fa` | 1 |
| `dnscat.1db401bb734184745b98d7000317cbe4c6` | 1 |
| `dnscat.c4cd01bb7335bb9d2220aa00040946a0e9` | 1 |
| `dnscat.885e01bb73d0db2dfd7c930005d6335631` | 1 |
| `dnscat.5b7b01bb733ee1dbcc2eb0000684bbf95f` | 1 |

| Time (UTC) | Type | Len | Entropy | Query name (truncated) |
|---|---|---:|---:|---|
| 2026-11-18 18:25:25.008Z | TXT | 155 | 3.92 | `dnscat.87ff03bb73000000005fa2769a17431349604b950c74cf27751cb25e3987.b86d38264bde3c1cbcc94e` |
| 2026-11-18 18:25:26.052Z | MX | 106 | 2.58 | `dnscat.bfaa03bb731bd0a9b82c790000532222e2e9256897372d52dcb1e2c7e01c.dd5b47730bea27887f25b5` |
| 2026-11-18 18:25:27.059Z | TXT | 72 | 2.58 | `dnscat.947700bb73e8808cf1bcfc000159fc043e6c6d63c156c106ac2d0078337c.fd7d` |
| 2026-11-18 18:25:27.061Z | TXT | 41 | 2.58 | `dnscat.a28e01bb739da4787723b60002c83ab9fa` |
| 2026-11-18 18:25:28.067Z | TXT | 41 | 2.58 | `dnscat.1db401bb734184745b98d7000317cbe4c6` |
| 2026-11-18 18:25:29.072Z | TXT | 41 | 2.58 | `dnscat.c4cd01bb7335bb9d2220aa00040946a0e9` |
| 2026-11-18 18:25:30.078Z | TXT | 41 | 2.58 | `dnscat.885e01bb73d0db2dfd7c930005d6335631` |
| 2026-11-18 18:25:31.084Z | MX | 41 | 2.58 | `dnscat.5b7b01bb733ee1dbcc2eb0000684bbf95f` |
| 2026-11-18 18:25:32.093Z | TXT | 41 | 2.58 | `dnscat.ebdb01bb739fd297079e4c0007bd8d99a3` |
| 2026-11-18 18:25:33.099Z | CNAME | 41 | 2.58 | `dnscat.4e5c01bb73ba96ede1378400082364fed6` |
| 2026-11-18 18:25:34.106Z | MX | 41 | 2.58 | `dnscat.d65b01bb73cc5fb9e330160009e69ab08c` |
| 2026-11-18 18:25:35.113Z | MX | 41 | 2.58 | `dnscat.160701bb73d0d7c89d07c7000a06f6fc3f` |
| 2026-11-18 18:25:36.119Z | TXT | 41 | 2.58 | `dnscat.2a7e01bb73fced32c98294000b0cde1426` |
| 2026-11-18 18:25:37.124Z | TXT | 41 | 2.58 | `dnscat.742601bb7361e557ab8148000c1326f478` |
| 2026-11-18 18:25:38.128Z | CNAME | 41 | 2.58 | `dnscat.7fa001bb731844e044a97b000d89c200ae` |

*Limits:* dnscat2 payloads are encrypted; only framing and volume are observable.

## 6. Traffic profile

| Protocol | Packets | Bytes |
|---|---:|---:|
| DNS | 890 | 116,765 |

| Top talker (src → dst) | Bytes | Packets |
|---|---:|---:|
| 127.0.0.1 → 127.0.0.1 | 116,765 | 890 |

| Service | Packets |
|---|---:|
| udp/53 | 890 |

| Connection state | Flows |
|---|---:|
| SF | 1 |

*Connection states are approximated from TCP flags (SF, S0, S1, REJ, RSTO, OTH); see `flows.csv`.*

## 7. Timeline of key events (UTC)

| Time (UTC) | Source | Destination | Event | Reference |
|---|---|---|---|---|
| 2026-11-18 18:25:25.008Z | 127.0.0.1 | 127.0.0.1 | First dnscat2-tagged query (155 chars) | frame 1 |
| 2026-11-18 18:25:25.008Z | 127.0.0.1 | 127.0.0.1 | ALERT DNS-001 dnscat2 DNS tunnel signature (critical) | alert #1 |
| 2026-11-18 18:25:25.008Z |  |  | First packet in capture | frame 1 |
| 2026-11-18 18:25:33.099Z | 127.0.0.1 | 127.0.0.1 | ALERT DNS-002 DNS tunnelling (long / high-entropy queries) (high) | alert #2 |
| 2026-11-18 18:30:23.514Z |  |  | Last packet in capture | frame 890 |

## 8. Cross-tool verification

Zeek (committed conn.log) vs tshark on the same pcap — Zeek flows: 1. Status: **CONFIRMED**.

| Metric | Zeek | tshark | Delta |
|---|---:|---:|---:|
| TCP/UDP packets | 890 | 890 | 0 |
| IP-layer bytes | 104,305 | 104,305 | 0 |

## 9. Committed case artifacts

The committed analysis of this case (Zeek, tshark, NetFlow, analyst timeline, chart) is in:

- Case folder: `cases/case03_dns_tunnel`
- Committed report: `cases/case03_dns_tunnel/report/report.md`
- Zeek logs: `cases/case03_dns_tunnel/zeek`
- NetFlow export: `cases/case03_dns_tunnel/netflow/export`
- Analyst timeline: `cases/case03_dns_tunnel/timeline/timeline.csv`
- Flows (Zeek): `cases/case03_dns_tunnel/flows`
- Excerpts: `cases/case03_dns_tunnel/excerpts`
- Chart: `cases/case03_dns_tunnel/viz/case03_dns_tunnel_timeline.png`

## 10. Chain of custody

| UTC | Action | Item | SHA-256 | By | Note |
|---|---|---|---|---|---|
| 2026-11-18T18:30:24Z | real loopback dnscat2 DNS capture acquired; exact tcpdump command not retained | `case03.pcap` | `e06cac58e6204357`… | kali | acquisition note: cases/case03_dns_tunnel/report/pcap_notes.md; direct-mode --dns server=127.0.0.1; secret omitted; VM clock UTC-5 plus 5h equals UTC |
| 2026-11-18T19:06:05Z | generated and sealed by Presenter | `case03.pcap` | `00dbcc9650c4f4a8`… | kali | superseded synthetic capture; preserved under supplementary/synthetic_case03/; replaced at 19:29:12Z |
| 2026-11-18T19:12:04Z | Zeek + tshark + tcpdump analysis session | `case03.pcap` | `00dbcc9650c4f4a8`… | kali | superseded synthetic hash; see replacement and acquisition rows for the real capture |
| 2026-11-18T19:29:12Z | replaced synthetic with real loopback dnscat2 capture | `case03.pcap` | `e06cac58e6204357`… | kali | sealed evidence is the real 890-packet capture; acquisition note records operator-reported setup |
| 2026-11-18T19:56:23Z | re-audit: acquisition notes added and polling-rate phases documented | `case03.pcap` | `n/a`… | kali | documentation-only custody entry; no pcap changed |

## Appendix A — capinfos

```
File name:           /home/kali/Forensics-Final/cases/case03_dns_tunnel/raw/case03.pcap
File type:           pcap
File encapsulation:  ether
File timestamp precision:  microseconds (6)
Packet size limit:   file hdr: 262144 bytes
Number of packets:   890
File size:           131029 bytes
Data size:           116765 bytes
Capture duration:    298.506573 seconds
Earliest packet time: 2026-11-18 18:25:25.008145
Latest packet time:   2026-11-18 18:30:23.514718
Data byte rate:      391.16 bytes/sec
Data bit rate:       3129.31 bits/sec
Average packet size: 131.20 bytes
Average packet rate: 2.98 packets/sec
SHA256:              e06cac58e6204357992523b8b75f8c22503c7a82e313f00697c2bf74f7ed44eb
SHA1:                3b672992c68e1abde5f00b445b22841450398e26
Strict time order:   True
Number of interfaces in file: 1
Interface #0 info:
                     Encapsulation = Ethernet (1 - ether)
                     Capture length = 262144
                     Time precision = microseconds (6)
                     Time ticks per second = 1000000
                     Number of stat entries = 0
                     Number of packets = 890
```

## Limits

All times are UTC. Findings are derived from packet metadata and cleartext fields only. Encrypted payloads (SSH, TLS, dnscat2), host-side outcomes and operator intent are not claimed. Real-time alerts are triage leads; the rating column states how strongly each finding is supported.

## Files in this bundle

`REPORT.md`, `confidence_matrix.md`, `case_*.md`, `timeline.csv`, `alerts.csv`, `flows.csv`, `http_requests.csv`, `dns_queries.csv`, `iocs.csv`, `summary.json`, `SHA256SUMS.txt`.

