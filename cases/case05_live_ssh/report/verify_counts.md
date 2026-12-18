### Reconciliation for case05_live_ssh

| Metric | Zeek | tshark | Delta | Status |
|---|---:|---:|---:|---|
| Flows: Zeek conn.log rows vs tshark tcp/udp streams | 142 | 142 | 0 | CONFIRMED |
| Packets: Zeek orig_pkts+resp_pkts vs tshark frames | 955 | 955 | 0 | CONFIRMED |
| IP bytes: Zeek *_ip_bytes vs tshark ip.len | 280558 | 280558 | 0 | CONFIRMED |

Sanity: tshark frame bytes 293928 - 14 x 955 packets = 280558 (must equal tshark IP bytes 280558).
