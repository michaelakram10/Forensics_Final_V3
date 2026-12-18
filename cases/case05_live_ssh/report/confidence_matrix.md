# Confidence matrix — case05_live_ssh

| ID | Finding | ATT&CK | Rating | Evidence | Justification |
|---|---|---|---|---|---|
| OBS-01 | 142 Zeek connections, 955 packets, 280558 IP bytes | T1110.001 (consistent with) | **Certain** | Zeek conn.log; tshark 955 packets / 280558 IP bytes; report/verify_counts.md | Counts agree between two independent tools with zero delta. |
| OBS-02 | SSH banners observed: {'SSH-2.0-paramiko_5.0.0': 13, 'SSH-2.0-OpenSSH_10.6p2 Debian-1': 13} | n/a | **Certain** | Zeek ssh.log; tshark/ssh_banners.txt | Plaintext protocol banners are directly visible. |
| INT-01 | Auth-like exchange patterns are visible; no commands or credentials are recoverable | T1110.001 (consistent with) | **Inferred** | ssh.log auth_success heuristic; tcpdump/full_text_dump.txt | Zeek's SSH fields are packet-pattern heuristics, not decrypted content. |
