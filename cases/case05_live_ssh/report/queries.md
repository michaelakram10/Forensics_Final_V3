# Queries — case05_live_ssh

```bash
export TZ=UTC; export PATH=/opt/zeek/bin:$PATH
cd "$(git rev-parse --show-toplevel)"

for f in cases/case05_live_ssh/raw/*.sha256; do (cd "$(dirname "$f")" && sha256sum -c "$(basename "$f")"); done
zeek-cut ts id.orig_h id.resp_h id.resp_p conn_state < cases/case05_live_ssh/zeek/tsv/conn.log | head -n 10
python3 tools/verify_counts.py case05_live_ssh case05
python3 tools/beacon_stats.py case05_live_ssh          # c2 profile
zeek-cut query < cases/case05_live_ssh/zeek/tsv/dns.log | python3 tools/dns_stats.py   # dns profile
```

Profile: `ssh`. All generated evidence is under `cases/case05_live_ssh/`.
