# Cross-tool verification — case05_live_ssh

| ID | Claim | Zeek | tshark / tcpdump / nfdump | Status | Note |
|---|---|---|---|---|---|
| V-01 | Flow count | conn.log 142 | tshark TCP/UDP streams | CONFIRMED | see `report/verify_counts.md` |
| V-02 | Packet count | 955 | 955 | CONFIRMED | zero delta expected |
| V-03 | IP-layer bytes | 280558 | 280558 | CONFIRMED | zero delta expected |
| V-04 | Ethernet identity | 293928 frame bytes | −14 × 955 = 280558 | CONFIRMED | equals IP bytes |

Saved outputs: `tshark/`, `tcpdump/full_text_dump.txt`, `netflow/export/`,
`report/verify_counts.md`, `report/queries.md`.
