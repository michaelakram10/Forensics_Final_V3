#!/usr/bin/env bash
# Project 09 — one-command launcher for the real-time forensic monitor.
#
#   ./realtime.sh dashboard             UNIFIED DASHBOARD: Case Library + Real-Time + PCAP Analysis
#                                       (http://127.0.0.1:5000, reports under output/)
#   ./realtime.sh report cases          regenerate the Case Library report bundles (output/cases/)
#   ./realtime.sh report <file.pcap>    seal + analyse a pcap, write a report bundle (output/pcap/)
#   ./realtime.sh check                 verify tools, permissions and Python packages
#   ./realtime.sh test                  replay the 4 sealed cases through the detectors (PASS/FAIL)
#   ./realtime.sh demo                  live monitor on loopback + attack simulator + dashboard
#   ./realtime.sh live [IFACE] [SECS]   live monitor only (default lo, until Ctrl-C)
#   ./realtime.sh replay <1|2|3|4|file.pcap> [SPEED]   replay a case on the dashboard
#   ./realtime.sh attack [scenario...]  attack simulator only (run while 'live' is running)
#   ./realtime.sh analyze <pcap>        full offline pipeline (Zeek, tshark, nfdump, report) on a pcap,
#                                       run in a workspace copy (~/forensics-live/workspace) so the
#                                       sealed submission repository is never modified
#
# Dashboard: http://127.0.0.1:5000     Sessions: ~/forensics-live/<timestamp>_<mode>_<label>/
# Environment: WEB_PORT=5050 (dashboard port)  NO_BROWSER=1 (do not open a browser)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"
export TZ=UTC
export PATH="/opt/zeek/bin:$PATH"
PY=python3
MON="tools/realtime/monitor.py"
SIM="tools/realtime/attack_sim.py"
PORT="${WEB_PORT:-5000}"

open_browser() {
  [ -n "${NO_BROWSER:-}" ] && return 0      # NO_BROWSER=1 ./realtime.sh demo  -> do not open a browser
  ( sleep 2; command -v xdg-open >/dev/null && xdg-open "http://127.0.0.1:$PORT" >/dev/null 2>&1 ) &
}

case_pcap() {
  case "$1" in
    1|01) echo cases/case01_ssh_sessions/raw/case01.pcap ;;
    2|02) echo cases/case02_web_sqli/raw/case02.pcap ;;
    3|03) echo cases/case03_dns_tunnel/raw/case03.pcap ;;
    4|04) echo cases/case04_c2_beacon/raw/case04.pcap ;;
    *) echo "$1" ;;
  esac
}

check() {
  local ok=1
  for t in tshark dumpcap mergecap editcap capinfos curl openssl ssh-keygen; do
    if command -v "$t" >/dev/null; then printf '  [ok]   %s\n' "$t"; else printf '  [MISS] %s\n' "$t"; ok=0; fi
  done
  if [ -x /usr/sbin/sshd ]; then echo "  [ok]   sshd"; else echo "  [MISS] openssh-server (needed only for the SSH scenario)"; fi
  if command -v zeek >/dev/null; then echo "  [ok]   zeek (offline pipeline)"; else echo "  [warn] zeek not found (needed only for './realtime.sh analyze')"; fi
  for m in flask paramiko; do
    if $PY -c "import $m" 2>/dev/null; then echo "  [ok]   python: $m"; else echo "  [MISS] python: $m  ->  pip install -r requirements.txt"; ok=0; fi
  done
  if dumpcap -D >/dev/null 2>&1 && timeout 3 dumpcap -i lo -a duration:1 -w /dev/null -q 2>/dev/null; then
    echo "  [ok]   capture permission on lo"
  else
    echo "  [MISS] capture permission: sudo usermod -aG wireshark \$USER  (then log out/in)"; ok=0
  fi
  if ss -ltn 2>/dev/null | grep -q ":$PORT "; then echo "  [warn] port $PORT busy; use WEB_PORT=5050 ./realtime.sh ..."; fi
  [ $ok = 1 ] && echo "All required components present." || { echo "Fix the [MISS] items above."; return 1; }
}

cmd="${1:-help}"; shift || true
case "$cmd" in
  dashboard|ui)
    # Unified dashboard: Case Library + Real-Time + PCAP Analysis (reports under output/)
    open_browser
    $PY tools/forensics_app/server.py --port "$PORT" ;;
  report)
    [ $# -ge 1 ] || { echo "usage: $0 report <cases|file.pcap> [--no-zeek]"; exit 1; }
    if [ "$1" = cases ]; then shift; $PY tools/forensics_app/cli.py cases "$@"
    else $PY tools/forensics_app/cli.py pcap "$@"; fi ;;
  check) check ;;
  test)  $PY tools/realtime/selftest.py ;;
  live)
    IFACE="${1:-lo}"; SECS="${2:-0}"
    open_browser
    $PY "$MON" live -i "$IFACE" --duration "$SECS" --web-port "$PORT" ;;
  replay)
    [ $# -ge 1 ] || { echo "usage: $0 replay <1|2|3|4|file.pcap> [speed]"; exit 1; }
    P="$(case_pcap "$1")"; SPEED="${2:-20}"
    open_browser
    $PY "$MON" replay "$P" --speed "$SPEED" --max-gap 1.5 --hold --web-port "$PORT" ;;
  attack) $PY "$SIM" "$@" ;;
  demo)
    echo ">>> Starting live monitor on loopback (dashboard http://127.0.0.1:$PORT)"
    $PY "$MON" live -i lo --web-port "$PORT" &
    MPID=$!
    trap 'kill -INT $MPID 2>/dev/null; wait $MPID 2>/dev/null' INT TERM EXIT
    sleep 4
    open_browser
    echo ">>> Launching attack simulator in 5 s (benign, scan, ssh, sqli, dns, beacon)"
    sleep 5
    $PY "$SIM" --pause 4 "$@"
    echo ">>> Attacks finished. Dashboard stays live — press Ctrl-C to stop and write the incident report."
    wait $MPID ;;
  analyze)
    [ $# -ge 1 ] || { echo "usage: $0 analyze <pcap>"; exit 1; }
    PCAP="$(readlink -f "$(case_pcap "$1")")"; shift
    WS="${WORKSPACE:-$HOME/forensics-live/workspace}"
    if [ ! -d "$WS/cases" ]; then
      echo ">>> Creating workspace copy of the repository: $WS"
      mkdir -p "$(dirname "$WS")"; cp -a "$ROOT" "$WS"
    fi
    cd "$WS"
    $PY tools/analyze_pcap.py "$PCAP" "$@"
    echo ">>> Case tree written under $WS/cases/ (newest case folder above)." ;;
  *)
    sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//' ;;
esac
