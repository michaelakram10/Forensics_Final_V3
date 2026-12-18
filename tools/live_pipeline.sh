#!/usr/bin/env bash
# Rebuild EVERY machine-derived and narrative artifact live from the pcaps.
# Intended for a DISPOSABLE CLONE, never the sealed main repository.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export TZ=UTC
export PATH="/opt/zeek/bin:$PATH"

banner() { printf '\n=== %s ===\n' "$1"; }
cases_cmd() { python3 -c 'import sys; sys.path.insert(0,"tools"); import case_meta as cm; print("\n".join(cm.all_cases()))'; }
base_of() { python3 -c 'import sys; sys.path.insert(0,"tools"); import case_meta as cm; print(cm.base(sys.argv[1]))' "$1"; }
mapfile -t CASES < <(cases_cmd)

banner "0. Sealed evidence integrity"
for f in cases/*/raw/*.sha256; do (cd "$(dirname "$f")" && sha256sum -c "$(basename "$f")"); done

banner "1. Zeek TSV + JSON, then Zeek-vs-tshark reconciliation"
for c in "${CASES[@]}"; do
  n="$(base_of "$c")"
  ./tools/run_zeek.sh "$c" "$n"
  python3 ./tools/verify_counts.py "$c" "$n" | tee "cases/$c/report/verify_counts.md"
done

banner "2. tshark and tcpdump cross-tool outputs"
python3 ./tools/regen_capture_outputs.py "${CASES[@]}"

banner "3. Independent nfpcapd/nfdump flow export"
python3 ./tools/export_netflow.py "${CASES[@]}"

banner "4. Timeline CSVs and 220-dpi charts (from Zeek JSON only)"
for c in "${CASES[@]}"; do python3 ./tools/build_timeline.py "$c"; done
python3 ./tools/generate_timelines.py "${CASES[@]}"

banner "5. Zeek-derived flow CSVs and focused pcap excerpts"
python3 ./tools/export_flows.py "${CASES[@]}"
python3 ./tools/make_excerpts.py "${CASES[@]}"

banner "6. Authored reports, matrix, deck and methodology from computed metrics"
python3 ./tools/regenerate_narrative.py

banner "7. PDFs (FINAL_REPORT + PRESENTATION)"
python3 ./tools/export_pdf.py

banner "8. Raw-evidence appendix + hash manifest (must be last)"
python3 ./tools/make_appendix.py

banner "9. Refresh TEST_RESULTS against the manifest, then re-seal the manifest"
python3 ./tools/regenerate_narrative.py --verify-only >/dev/null
python3 ./tools/make_appendix.py >/dev/null

banner "10. Final verification"
if awk '/^```/{f=!f; next} f' report/hash_manifest.md | sha256sum -c - | grep -E 'FAILED|WARNING'; then
  echo "MANIFEST MISMATCH"; exit 1
else
  echo "manifest: all entries OK"
fi
echo
echo "Live rebuild complete. Derived files changed; sealed pcaps did not."
git diff --stat || true
