# Confidence matrix — case03_dns_tunnel

Mode: Case Library report (committed project evidence). Evidence SHA-256 `e06cac58e6204357992523b8b75f8c22503c7a82e313f00697c2bf74f7ed44eb`.

**Certain** = directly observed in packet fields and countable; **Likely** = strong pattern with one interpretive step; **Inferred** = consistent with the evidence but not provable from traffic alone (report/methodology.md §5).

| ID | Finding | ATT&CK | Rating | Evidence | Justification |
|---|---|---|---|---|---|
| OBS-01 | 890 packets in 1 reconstructed flows over 298.5 s | n/a | **Certain** | tshark field export of the sealed pcap; flows.csv | Counted directly from the capture; the pcap hash is recorded in the custody log. |
| OBS-02 | 445 DNS queries (445 unique); 445 carry the 'dnscat.' label; longest name 240 chars | T1071.004 | **Certain** | DNS query names (dns_queries.csv); alert DNS-001 | Names and record types are cleartext. |
| OBS-03 | 445 queries are long or high-entropy (mean entropy 2.6 bits/char); record types CNAME 164, MX 150, TXT 131 | T1048 | **Certain** | Length/entropy measured per name; alert DNS-002 | Measured from the wire. |
| INT-04 | DNS is used as a covert command/data channel (tunnel) | T1572 | **Likely** | dnscat2 signature + volume/entropy pattern | Signature and structure match dnscat2; payload is encrypted so content is not recoverable. |
