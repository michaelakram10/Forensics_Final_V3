# Live presentation runbook — Network Session Reconstruction

**Audience:** instructor / classmates. **Slot:** 25–30 minutes.
**Rule:** nothing in `/home/kali/Forensics-Final` is rewritten by the demo. All generated
traffic, new cases and rebuilt artifacts live in `/tmp/opencode/...`.

This replaces the old static "show committed outputs" runbook. The project now runs
end to end in front of the audience: traffic is created live, a new pcap is analyzed
into a full case tree, and every artifact in the tree is rebuilt.

---

## 0. What the audience will see

1. Four fresh Scapy pcaps minted on stage from the private lab generators.
2. Four real loopback captures taken with `dumpcap` (no sudo needed).
3. All eight pcaps auto-classified into the four case profiles and expanded into
   complete case directories (sealed pcap, Zeek, tshark, tcpdump, NetFlow, timeline,
   chart, flows, excerpts, findings, confidence-rated reports).
4. A full rebuild of the four committed cases **plus** the eight new cases:
   Zeek → cross-tool checks → tshark/tcpdump → nfdump → timelines → flows →
   excerpts → narrative reports/matrix/deck → PDFs → hash manifest.
5. A final `git diff --stat` showing derived files changed while the sealed pcaps
   still verify `OK`.

---

## 1. Preconditions (check once, before the audience arrives)

```bash
cd /home/kali/Forensics-Final
command -v zeek tshark tcpdump dumpcap nfpcapd nfdump jq python3 editcap
python3 -c 'import scapy, paramiko, matplotlib, pandas; print("python deps OK")'
ls /home/kali/forensics-p09/lab/gen_case0*.py
for f in cases/*/raw/*.sha256; do (cd "$(dirname "$f")" && sha256sum -c "$(basename "$f")"); done
```

Expected: Zeek 9.0.1, tshark 4.6.9, tcpdump 4.99.6, Scapy 2.8.0; all four sealed
pcaps report `OK`. `dnscat2-server` is installed but its interactive console is not
reliable in this VM, so the live DNS capture uses protocol-shaped UDP queries to
`127.0.0.1:53` (see caveat 4 below).

---

## 2. One-command stage run

```bash
cd /home/kali/Forensics-Final
./tools/run_live_demo.sh /tmp/opencode/forensics-demo /tmp/opencode/live-traffic
```

The script refuses any clone path outside `/tmp/opencode/`. It deletes and recreates
the clone and traffic directory each time. Typical runtime is 3–5 minutes; the rest
of the slot is explanation, cross-tool checks and Q&A.

If you want to pace each phase manually, use the commands in the minute-by-minute
script below instead of the one-liner.

---

## 3. Minute-by-minute script (25–30 min)

### 00:00–02:00 — Frame the problem

Say: "Four cases, four profiles: SSH sessions, SQL injection with CSV exfiltration,
DNS tunnelling, and a periodic TLS beacon. I will not read saved answers. I create
traffic now, hand a fresh pcap to the analyzer, and rebuild every artifact."

Show the source tree and the hash sidecars:

```bash
cd /home/kali/Forensics-Final
ls cases
for f in cases/*/raw/*.sha256; do (cd "$(dirname "$f")" && sha256sum -c "$(basename "$f")"); done
```

Point out: source evidence is read-only; the demo will work in a copy.

### 02:00–04:00 — Make the disposable clone

```bash
rm -rf /tmp/opencode/forensics-demo /tmp/opencode/live-traffic
mkdir -p /tmp/opencode
cp -a /home/kali/Forensics-Final /tmp/opencode/forensics-demo
cd /tmp/opencode/forensics-demo
```

Say: "Everything from here is in `/tmp/opencode/forensics-demo`. The sealed originals
in `/home/kali/Forensics-Final` are untouched."

### 04:00–07:00 — Scapy traffic, generated live

```bash
python3 tools/live_traffic.py scapy --out /tmp/opencode/live-traffic
head -n 30 /tmp/opencode/live-traffic/capture_log.md
```

Show the four `scapy_case0N.pcap` files and their hashes. Explain that the private
generator scripts are copied into a staging directory and only the resulting pcaps
leave it; no ground truth enters the repository.

### 07:00–10:00 — Real capture with dumpcap

```bash
python3 tools/live_traffic.py capture --out /tmp/opencode/live-traffic
cat /tmp/opencode/live-traffic/capture.json | python3 -m json.tool | head -n 40
```

Talk through the four live captures:

| Pcap | What actually happened on `lo` |
|---|---|
| `capture_case01.pcap` | local `sshd` on 2222, three `paramiko` clients, two commands each |
| `capture_case02.pcap` | Python HTTP server on 8080, six `curl` requests with SQLi URIs and sqlmap UA |
| `capture_case03.pcap` | twenty real UDP DNS queries to `127.0.0.1:53`, `dnscat.`-prefixed, TXT/CNAME/MX |
| `capture_case04.pcap` | local TLS server on 8443, six clients ~1.2 s apart, SNI `updates.cdn-lab.test` |

Show the `dumpcap ... && editcap -F pcap ...` command in the log. Explain:
`dumpcap` needs no sudo here; `editcap` converts pcapng/nanosecond output into the
classic microsecond pcap that `nfpcapd` 1.7.10 can read. High ports are used because
this account cannot bind 22/80/443; tshark decode-as rules make them comparable.

### 10:00–14:00 — Analyze every new pcap

```bash
cd /tmp/opencode/forensics-demo
python3 tools/analyze_pcap.py /tmp/opencode/live-traffic/*_case0*.pcap
ls cases | tail -n 12
cat cases/case05_capture_ssh/report/profile.txt
cat cases/case05_capture_ssh/report/source.txt
```

Say: "Auto-classification uses only traffic features: SSH banners, SQLi strings,
`dnscat.` DNS labels, and repeated SYN to a beacon port. Nothing reads the manual."

Open one generated report and one verification file:

```bash
sed -n '1,60p' cases/case05_capture_ssh/report/report.md
cat cases/case05_capture_ssh/report/verify_counts.md
```

Point at the zero deltas: Zeek packets and IP bytes equal tshark exactly, and
`frame.len − 14 × packets = ip.len`.

### 14:00–20:00 — Rebuild the whole tree live

```bash
./tools/live_pipeline.sh
```

Narrate the ten banners as they run:

1. sealed-hash check,
2. Zeek TSV + JSON and Zeek-vs-tshark reconciliation,
3. tshark/tcpdump regeneration,
4. independent `nfpcapd`/`nfdump` export,
5. timeline CSVs and 220-dpi charts,
6. flow CSVs and hashed excerpts,
7. narrative reports, matrix, methodology and slide deck from computed metrics,
8. PDFs,
9. appendix + hash manifest, then refresh `TEST_RESULTS.md` against it and re-seal the manifest,
10. final manifest verification.

Pause at the cross-tool table and say: "Flow counts differ between Zeek and nfdump
because one is bidirectional and the other unidirectional and rotates files. Packet
and byte totals agree — that is the check that matters."

### 20:00–24:00 — Show that artifacts really changed

```bash
git diff --stat | tail -n 25
head -n 12 report/hash_manifest.md
cat report/TEST_RESULTS.md
pdfinfo report/FINAL_REPORT.pdf | grep Pages
pdfinfo report/PRESENTATION.pdf | grep Pages
```

Expected: no sealed pcap appears as modified; Zeek logs, tshark/tcpdump text, NetFlow
files, timelines, PNGs, reports, matrix, PDFs and manifest all show changes.
`TEST_RESULTS.md` should be all PASS and the manifest check should say
`manifest: all entries OK`.

### 24:00–28:00 — Interpretation and confidence

Open `report/confidence_matrix.md` and `report/FINAL_REPORT.md`.

Say: "Every row has exactly one rating. Certain means directly visible and reproduced
by a second tool; Likely means a decisive field is absent; Inferred means statistics
or analogy only. Observation and interpretation are separate rows. This was manual-
guided, not blind — we make no frozen-before-unsealing claim."

Highlight honest limits: encrypted SSH/dnscat2/TLS payloads, loopback-only real
captures, no host evidence, synthetic cases are reconstructions, and staged file-write
success or exfiltration intent is an inference.

### 28:00–30:00 — Close / Q&A guardrails

- "Real vs synthetic is stated per case in `report/data_provenance.md`."
- "Generated prose is structurally equivalent to the committed prose, not byte-identical.
  Counts, hashes and timestamps come from the bytes seen on stage."
- "The dnscat2 server console is unreliable in this VM, so the live DNS segment is
  protocol-shaped UDP queries; the committed Case 03 remains the real dnscat2 capture."
- "Scapy lab generators are deterministic, so their packet bytes repeat; the real
  loopback captures produce new hashes and timestamps every run."
- "The rebuild overwrote the manually written committed timelines inside the clone;
  the originals in the source repository are unchanged."

---

## 4. Manual equivalents (if a step must be run alone)

```bash
export TZ=UTC; export PATH=/opt/zeek/bin:$PATH
cd /tmp/opencode/forensics-demo

# one new pcap, named case explicitly
python3 tools/analyze_pcap.py /tmp/opencode/live-traffic/capture_case02.pcap \
  -o case13_my_case --profile web_sqli --provenance "supplied by audience"

# rebuild only, no new traffic
./tools/live_pipeline.sh

# only regenerate the narrative (after derived outputs exist)
python3 tools/regenerate_narrative.py

# final manifest verification
awk '/^```/{f=!f; next} f' report/hash_manifest.md | sha256sum -c - \
  | grep -E 'FAILED|WARNING' || echo 'manifest: all entries OK'
```

---

## 5. Known caveats to state out loud

1. **No sudo.** `dumpcap` works because the `kali` user has
   `cap_net_admin,cap_net_raw` via the wireshark group. We do not change capabilities.
2. **High ports.** Live services use 2222/8080/8443. Decode-as rules in
   `analyze_pcap.py` and `regen_capture_outputs.py` make tshark treat them as
   SSH/HTTP/TLS exactly like the committed captures.
3. **nfpcapd format.** `editcap -F pcap` is required after `dumpcap`; otherwise
   nfdump reports `MAGIC mismatch`.
4. **dnscat2 server.** `/usr/bin/dnscat` and the Ruby server exist, but the server
   console does not answer the client reliably in this VM. Live DNS uses real UDP
   queries with dnscat-shaped labels, not a full decrypted dnscat2 session.
5. **Authored prose.** `regenerate_narrative.py` rebuilds reports, matrix, deck,
   methodology and provenance from computed metrics. They are structurally faithful,
   not byte-identical to the committed prose. A blind independent check and a
   slide-size legibility review remain human-only and are not claimed complete.
6. **Compressed timing.** Live beacon intervals are ~1.2 s so the demo fits the slot;
   the committed Case 04 uses ~57 s intervals.
7. **Deterministic Scapy.** The lab generators seed their RNG; repeated runs mint the
   same bytes. Their hashes still differ from the sealed committed cases where the
   committed case is a real capture.

---

## 6. Definition of done for the demo

- Eight new pcaps exist in `/tmp/opencode/live-traffic/` and are hashed/logged.
- Twelve case directories exist in the clone (four committed + eight new).
- Every case has `raw/*.sha256`, `zeek/{tsv,json}`, `tshark/`, `tcpdump/`, `netflow/`,
  `timeline/`, `viz/`, `flows/`, `excerpts/`, `report/report.md`,
  `report/verification.md`, `report/confidence_matrix.md` and `report/queries.md`.
- Every `report/verify_counts.md` shows zero flow/packet/IP-byte deltas and
  `CONFIRMED`.
- `report/TEST_RESULTS.md` is all PASS; the hash manifest verifies with no failures.
- `git diff --stat` shows derived artifacts changed and no sealed pcap modified.
