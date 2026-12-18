# Confidence matrix — case02_web_sqli

Mode: Case Library report (committed project evidence). Evidence SHA-256 `e7980e5a135355fe2535a7df9bebb7dfbf73805edafd51a011a3e0fa3d5823c9`.

**Certain** = directly observed in packet fields and countable; **Likely** = strong pattern with one interpretive step; **Inferred** = consistent with the evidence but not provable from traffic alone (report/methodology.md §5).

| ID | Finding | ATT&CK | Rating | Evidence | Justification |
|---|---|---|---|---|---|
| OBS-01 | 203 packets in 3 reconstructed flows over 132.9 s | n/a | **Certain** | tshark field export of the sealed pcap; flows.csv | Counted directly from the capture; the pcap hash is recorded in the custody log. |
| OBS-02 | 10 of 17 HTTP requests contain SQL-injection syntax | T1190 | **Certain** | HTTP request URIs (http_requests.csv); alert WEB-001 | Injection strings are visible in cleartext request lines. |
| OBS-03 | 11 requests carry an offensive-tool User-Agent (sqlmap/1.7.11#stable (https://sqlmap.org), Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0) | T1595.002 | **Certain** | HTTP User-Agent header; alert WEB-002 | Header value is directly observed. |
| OBS-04 | 1 request(s) use SQL INTO OUTFILE | T1074.001 | **Certain** | Request URI; alert WEB-003 | The staging statement is directly visible. |
| OBS-05 | 1 file download(s) answered 2xx after injection | T1048.003 | **Certain** | HTTP response code/content-type; alert WEB-004 | Request and successful response are both in the capture. |
| INT-06 | Database contents were staged to a file and exfiltrated over HTTP | T1074.001, T1048.003 | **Likely** | Sequence OUTFILE → download in timeline.csv | Strong sequence, but server-side file contents/origin are not proven by traffic alone. |
| OBS-07 | 1 form submission(s) send password fields in cleartext | T1078, T1040 | **Certain** | urlencoded form keys; alert WEB-005 | Form keys are visible. |
