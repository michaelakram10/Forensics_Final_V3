# pcap notes — case05_live_ssh

**Source:** supplied pcap (analysis performed live)
**SHA-256:** `bb0239e0e0049c4ea0f2af02ce834619768ee57828cc3ca7505b1fb86c4eb6bf` (recorded in `raw/case05.pcap.sha256`)
**First/last UTC:** 2026-12-18 14:39:47 / 2026-12-18 14:42:38
**Packets:** 955 (Zeek), 955 (tshark)

The pcap was sealed (SHA-256 sidecar, mode 444) before analysis. Zeek TSV and JSON
are separate runs, so UIDs differ between them; join by timestamp, ports and bytes.
Times printed by `tcpdump`/`capinfos` may use the host's local timezone; all
analysis timestamps here are UTC.
