# Confidence matrix — case04_c2_beacon

Mode: Case Library report (committed project evidence). Evidence SHA-256 `eb59e98b1fcf78c39cdc39ffc96d3c81dfffcc96d899f3206152e04ddf7cd675`.

**Certain** = directly observed in packet fields and countable; **Likely** = strong pattern with one interpretive step; **Inferred** = consistent with the evidence but not provable from traffic alone (report/methodology.md §5).

| ID | Finding | ATT&CK | Rating | Evidence | Justification |
|---|---|---|---|---|---|
| OBS-01 | 2,032 packets in 52 reconstructed flows over 2593.2 s | n/a | **Certain** | tshark field export of the sealed pcap; flows.csv | Counted directly from the capture; the pcap hash is recorded in the custody log. |
| OBS-02 | 26 connections 192.168.56.40 → 203.0.113.50:8443 at a median interval of 55.8 s (MAD 7.1 s, CV 0.11) | T1071.001 | **Certain** | SYN timestamps (beacon chart); alert C2-001 | Intervals are measured, not estimated. |
| OBS-03 | 24 connections 192.168.56.40 → 203.0.113.51:8443 at a median interval of 57.1 s (MAD 2.4 s, CV 0.09) | T1071.001 | **Certain** | SYN timestamps (beacon chart); alert C2-001 | Intervals are measured, not estimated. |
| OBS-04 | TLS SNI 'updates.cdn-lab.test' contacted on 2 IPs (203.0.113.50, 203.0.113.51) | T1008, T1568 | **Certain** | ClientHello SNI; alert C2-002 | SNI is cleartext in the handshake. |
| OBS-05 | 86,263 B uploaded in one session to beacon endpoint 203.0.113.51:8443 | T1041 | **Certain** | TCP payload byte count; alert C2-003 | Byte counts are measured. |
| INT-06 | The upload is data exfiltration over the C2 channel | T1041 | **Likely** | Upload to an endpoint already showing periodic beaconing | TLS payload is encrypted; the nature of the uploaded data cannot be shown. |
| INT-07 | Regular, low-jitter timing indicates automated C2 beaconing | T1071.001 | **Likely** | Interval statistics | Periodicity is measured; operator tasking is not observable. |
