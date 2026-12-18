#!/usr/bin/env bash
# One-command stage demo: fresh clone -> live traffic -> analyze all pcaps -> full rebuild.
# The sealed source repository is only read; everything written is in $CLONE or $TRAFFIC.
set -euo pipefail
SRC="$(cd "$(dirname "$0")/.." && pwd)"
CLONE="${1:-/tmp/opencode/forensics-demo}"
TRAFFIC="${2:-/tmp/opencode/live-traffic}"

case "$CLONE" in
  /tmp/opencode/*) ;;
  *) echo "refusing to use $CLONE as a disposable clone (must be under /tmp/opencode)" >&2; exit 1 ;;
esac

echo "Source (read-only in this script): $SRC"
echo "Disposable clone: $CLONE"
echo "Live traffic:     $TRAFFIC"
rm -rf "$CLONE" "$TRAFFIC"
mkdir -p /tmp/opencode
cp -a "$SRC" "$CLONE"
cd "$CLONE"

echo
echo "=== A. Generate fresh Scapy pcaps ==="
LAB="${FORENSICS_LAB:-/home/kali/forensics-p09/lab}"
if [ -d "$LAB" ]; then
  python3 tools/live_traffic.py scapy --out "$TRAFFIC" --lab "$LAB"
else
  echo "private Scapy lab not found at $LAB (set FORENSICS_LAB=...); skipping step A"
fi

echo
echo "=== B. Capture real loopback traffic with dumpcap ==="
python3 tools/live_traffic.py capture --out "$TRAFFIC"

mapfile -t PCAPS < <(find "$TRAFFIC" -maxdepth 1 -name '*_case0*.pcap' | sort)
echo
echo "=== C. Analyze ${#PCAPS[@]} new pcaps into full case trees ==="
python3 tools/analyze_pcap.py "${PCAPS[@]}"

echo
echo "=== D. Rebuild every artifact in the clone ==="
./tools/live_pipeline.sh

echo
echo "=== STAGE READY ==="
echo "Clone: $CLONE"
echo "Traffic log: $TRAFFIC/capture_log.md"
echo "Cases: $(find cases -mindepth 1 -maxdepth 1 -type d | wc -l)"
echo "Manifest entries: $(grep -c '^[0-9a-f]\{64\}  ' report/hash_manifest.md)"
