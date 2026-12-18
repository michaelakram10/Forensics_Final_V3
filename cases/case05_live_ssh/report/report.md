# Case analysis — SSH sessions (case05_live_ssh)

**Generated:** 2026-12-18T14:45:09Z
**Profile:** ssh (auto-detected from traffic; override with `--profile`)
**Provenance:** supplied pcap (analysis performed live)
**SHA-256:** `bb0239e0e0049c4ea0f2af02ce834619768ee57828cc3ca7505b1fb86c4eb6bf`  **Size:** 309232 B
**UTC span:** 2026-12-18 14:39:47 – 2026-12-18 14:42:38

| Metric | Zeek | tshark | Delta |
|---|---:|---:|---:|
| Connections / flows | 142 | — | — |
| Packets | 955 | 955 | 0 |
| IP-layer bytes | 280558 | 280558 | 0 |

Sanity: 293928 frame bytes − 14 × 955 packets = 280558 IP bytes.

## Findings and confidence

| ID | Finding | ATT&CK | Rating | Evidence | Justification |
|---|---|---|---|---|---|
| OBS-01 | 142 Zeek connections, 955 packets, 280558 IP bytes | T1110.001 (consistent with) | **Certain** | Zeek conn.log; tshark 955 packets / 280558 IP bytes; report/verify_counts.md | Counts agree between two independent tools with zero delta. |
| OBS-02 | SSH banners observed: {'SSH-2.0-paramiko_5.0.0': 13, 'SSH-2.0-OpenSSH_10.6p2 Debian-1': 13} | n/a | **Certain** | Zeek ssh.log; tshark/ssh_banners.txt | Plaintext protocol banners are directly visible. |
| INT-01 | Auth-like exchange patterns are visible; no commands or credentials are recoverable | T1110.001 (consistent with) | **Inferred** | ssh.log auth_success heuristic; tcpdump/full_text_dump.txt | Zeek's SSH fields are packet-pattern heuristics, not decrypted content. |

## Limits

Times are UTC. Protocol metadata and flow structure are measured from the pcap;
host-side outcomes, credentials inside encrypted payloads and operator intent are
not claimed. This is traffic-only analysis, not a blind exercise.

## Artifacts

`zeek/{tsv,json}/`, `tshark/`, `tcpdump/`, `netflow/`, `timeline/timeline.csv`,
`viz/`, `flows/`, `excerpts/`, `report/verify_counts.md`, `report/verification.md`,
`report/queries.md`, `report/confidence_matrix.md`.
