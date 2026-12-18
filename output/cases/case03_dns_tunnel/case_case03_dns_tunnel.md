# CASE03 — DNS tunnelling (dnscat2) (case03_dns_tunnel)

**Mode:** Case Library report (committed project evidence)  
**Evidence:** `case03.pcap` SHA-256 `e06cac58e6204357992523b8b75f8c22503c7a82e313f00697c2bf74f7ed44eb`  
**Generated:** 2026-12-18T15:20:30Z

## CASE03 — DNS tunnelling (dnscat2)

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

## Alerts

| # | Severity | Rule | Title | Source → Target | ATT&CK | Hits | First seen (UTC) |
|---|---|---|---|---|---|---:|---|
| 1 | **CRITICAL** | DNS-001 | dnscat2 DNS tunnel signature | 127.0.0.1 → 127.0.0.1 | T1071.004, T1572 | 445 | 2026-11-18 18:25:25.008Z |
| 2 | **HIGH** | DNS-002 | DNS tunnelling (long / high-entropy queries) | 127.0.0.1 → 127.0.0.1 | T1071.004, T1048 | 436 | 2026-11-18 18:25:33.099Z |

## Findings

| ID | Finding | ATT&CK | Rating | Evidence | Justification |
|---|---|---|---|---|---|
| OBS-01 | 890 packets in 1 reconstructed flows over 298.5 s | n/a | **Certain** | tshark field export of the sealed pcap; flows.csv | Counted directly from the capture; the pcap hash is recorded in the custody log. |
| OBS-02 | 445 DNS queries (445 unique); 445 carry the 'dnscat.' label; longest name 240 chars | T1071.004 | **Certain** | DNS query names (dns_queries.csv); alert DNS-001 | Names and record types are cleartext. |
| OBS-03 | 445 queries are long or high-entropy (mean entropy 2.6 bits/char); record types CNAME 164, MX 150, TXT 131 | T1048 | **Certain** | Length/entropy measured per name; alert DNS-002 | Measured from the wire. |
| INT-04 | DNS is used as a covert command/data channel (tunnel) | T1572 | **Likely** | dnscat2 signature + volume/entropy pattern | Signature and structure match dnscat2; payload is encrypted so content is not recoverable. |

## Alert timeline (UTC)

| Time | Event |
|---|---|
| 2026-11-18 18:25:25.008Z | ALERT DNS-001 dnscat2 DNS tunnel signature (critical) |
| 2026-11-18 18:25:33.099Z | ALERT DNS-002 DNS tunnelling (long / high-entropy queries) (high) |
