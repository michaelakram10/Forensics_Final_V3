#!/usr/bin/env python3
"""Real-time network forensics monitor (Project 09).

Live mode   : capture an interface with tshark, detect attacks as packets arrive,
              and keep sealed evidence (dumpcap ring buffer, SHA-256, custody log).
Replay mode : stream a pcap through the same engine at real or accelerated speed.

A web dashboard (default http://127.0.0.1:5000) shows traffic, protocols, top
talkers, alerts with MITRE ATT&CK mapping and the sealed evidence segments. When
the monitor stops (Ctrl-C, --duration, or end of replay) it writes an incident
report (Markdown + JSON + CSV) into the session folder.

Examples
  python3 tools/realtime/monitor.py live -i lo
  python3 tools/realtime/monitor.py live -i eth0 --duration 600
  python3 tools/realtime/monitor.py replay cases/case04_c2_beacon/raw/case04.pcap --speed 50
  python3 tools/realtime/monitor.py replay cases/case02_web_sqli/raw/case02.pcap --instant --no-web
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import queue
import shutil
import signal
import subprocess
import sys
import threading
import time
from collections import Counter, deque
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from detectors import Engine, Packet, SEVERITY_ORDER  # noqa: E402

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
DEFAULT_SESSIONS = Path.home() / "forensics-live"

# Live lab services run on unprivileged ports; dissect them like the standard ones.
DECODE = ["-d", "tcp.port==2222,ssh", "-d", "tcp.port==8080,http", "-d", "tcp.port==8443,tls",
          "-d", "udp.port==53531,dns"]
FIELDS = ["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "ip.proto", "tcp.srcport", "tcp.dstport",
          "udp.srcport", "udp.dstport", "frame.len", "tcp.len", "udp.length", "tcp.flags.syn",
          "tcp.flags.ack", "tcp.flags.reset", "tcp.flags.fin", "tcp.stream", "dns.qry.name", "dns.qry.type",
          "dns.flags.response", "http.request.method", "http.request.uri", "http.user_agent", "http.host",
          "http.response.code", "http.content_type", "http.content_length", "urlencoded-form.key",
          "ssh.protocol", "tls.handshake.extensions_server_name", "ipv6.src", "ipv6.dst"]
AGG = "\x1f"

C = dict(info="\033[37m", low="\033[36m", medium="\033[33m", high="\033[91m", critical="\033[1;97;41m",
         reset="\033[0m", dim="\033[2m", bold="\033[1m", green="\033[92m")


def utc(ts=None):
    return datetime.fromtimestamp(ts if ts is not None else time.time(), timezone.utc)


def iso(ts=None):
    return utc(ts).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _int(v):
    try:
        return int(v.split(",")[0]) if v else 0
    except ValueError:
        return 0


def _first(v):
    return v.split(AGG)[0] if v else ""


def parse_line(line: str) -> Packet | None:
    f = line.rstrip("\n").split("\t")
    if len(f) < len(FIELDS):
        f += [""] * (len(FIELDS) - len(f))
    d = dict(zip(FIELDS, f))
    try:
        ts = float(_first(d["frame.time_epoch"]))
    except ValueError:
        return None
    proto_num = _first(d["ip.proto"])
    if d["tcp.srcport"]:
        proto = "tcp"
    elif d["udp.srcport"]:
        proto = "udp"
    elif proto_num == "1":
        proto = "icmp"
    else:
        proto = "other"
    flag = lambda k: _first(d[k]) in ("1", "True")
    payload = _int(_first(d["tcp.len"])) if proto == "tcp" else max(_int(_first(d["udp.length"])) - 8, 0)
    return Packet(
        ts=ts, frame=_int(_first(d["frame.number"])),
        src=_first(d["ip.src"]) or _first(d["ipv6.src"]), dst=_first(d["ip.dst"]) or _first(d["ipv6.dst"]),
        proto=proto, sport=_int(_first(d["tcp.srcport"]) or _first(d["udp.srcport"])),
        dport=_int(_first(d["tcp.dstport"]) or _first(d["udp.dstport"])),
        length=_int(_first(d["frame.len"])), payload=payload,
        syn=flag("tcp.flags.syn"), ack=flag("tcp.flags.ack"), rst=flag("tcp.flags.reset"),
        fin=flag("tcp.flags.fin"), stream=_first(d["tcp.stream"]),
        dns_name=_first(d["dns.qry.name"]), dns_type=_first(d["dns.qry.type"]),
        dns_response=flag("dns.flags.response"),
        http_method=_first(d["http.request.method"]), http_uri=_first(d["http.request.uri"]),
        http_ua=_first(d["http.user_agent"]), http_host=_first(d["http.host"]),
        http_code=_first(d["http.response.code"]), http_ctype=_first(d["http.content_type"]),
        http_clen=_int(_first(d["http.content_length"])),
        form_keys=",".join(k for k in d["urlencoded-form.key"].split(AGG) if k),
        ssh_banner=_first(d["ssh.protocol"]), sni=_first(d["tls.handshake.extensions_server_name"]),
    )


def tshark_cmd(source_args):
    cmd = ["tshark", "-n", "-l", *source_args, *DECODE, "-T", "fields", "-E", "separator=/t",
           "-E", "occurrence=a", "-E", f"aggregator={AGG}"]
    for fld in FIELDS:
        cmd += ["-e", fld]
    return cmd


# =============================================================== state

class Monitor:
    def __init__(self, args):
        self.args = args
        self.mode = args.mode
        self.started_wall = time.time()
        self.lock = threading.RLock()
        self.engine = Engine(on_alert=self._on_alert, wall_clock=time.time,
                             ssh_repeat=args.ssh_repeat, ssh_brute=args.ssh_brute,
                             scan_ports=args.scan_ports, dns_threshold=args.dns_threshold,
                             beacon_min=args.beacon_min, beacon_cv=args.beacon_cv,
                             upload_bytes=args.upload_bytes)
        self.packets = 0
        self.bytes = 0
        self.first_ts = None
        self.last_ts = None
        self.protocols = Counter()
        self.talkers = Counter()
        self.talker_pkts = Counter()
        self.ports = Counter()
        self.rate = deque(maxlen=120)        # (wall second, packets, bytes)
        self._sec = None
        self._sec_pk = 0
        self._sec_by = 0
        self.segments = []                   # sealed evidence segments
        self.custody = []
        self.stopped = threading.Event()
        self.finished = False
        self.alert_events = deque(maxlen=500)
        self.events = deque(maxlen=300)      # notable application-layer events (live feed)
        self.event_count = Counter()
        self.status = "starting"
        label = args.label or (Path(args.pcap).stem if self.mode == "replay" else args.interface)
        stamp = utc().strftime("%Y%m%dT%H%M%SZ")
        self.session = Path(args.out).expanduser() / f"{stamp}_{self.mode}_{label}"
        self.session.mkdir(parents=True, exist_ok=True)
        (self.session / "evidence").mkdir(exist_ok=True)
        self.alert_log = (self.session / "alerts.jsonl").open("a")
        self.custody_path = self.session / "custody_log.csv"
        with self.custody_path.open("w", newline="") as f:
            csv.writer(f).writerow(["utc", "action", "item", "sha256", "size_bytes", "by", "note"])
        self.analyst = os.environ.get("USER", "analyst")
        self.log_custody("session-start", str(self.session), "", 0,
                         f"mode={self.mode} source={args.pcap if self.mode == 'replay' else args.interface}")

    # ---------------------------------------------------------- custody
    def log_custody(self, action, item, digest, size, note=""):
        row = [iso(), action, item, digest, size, self.analyst, note]
        with self.lock:
            self.custody.append(dict(zip(["utc", "action", "item", "sha256", "size_bytes", "by", "note"], row)))
        with self.custody_path.open("a", newline="") as f:
            csv.writer(f).writerow(row)

    def seal(self, path: Path, note=""):
        digest = sha256_file(path)
        size = path.stat().st_size
        Path(str(path) + ".sha256").write_text(f"{digest}  {path.name}\n")
        os.chmod(path, 0o444)
        seg = dict(file=path.name, sha256=digest, size_bytes=size, sealed_utc=iso(), note=note)
        with self.lock:
            self.segments.append(seg)
        self.log_custody("seal", path.name, digest, size, note)
        return seg

    # ---------------------------------------------------------- packets
    def _on_alert(self, a):
        line = json.dumps(a.to_dict())
        self.alert_log.write(line + "\n")
        self.alert_log.flush()
        self.alert_events.append(a.id)
        if not self.args.quiet:
            col = C.get(a.severity, "")
            print(f"{col} {a.severity.upper():8} {C['reset']} {C['bold']}{a.rule}{C['reset']} {a.title}  "
                  f"{C['dim']}{a.src} -> {a.dst}  [{a.mitre}]  pkt-time {utc(a.first_seen):%H:%M:%S}{C['reset']}",
                  flush=True)
            print(f"           {a.description}", flush=True)

    def ingest(self, p: Packet):
        with self.lock:
            self.packets += 1
            self.bytes += p.length
            self.first_ts = p.ts if self.first_ts is None else self.first_ts
            self.last_ts = p.ts
            self.protocols[p.app] += 1
            if p.src:
                self.talkers[f"{p.src} → {p.dst}"] += p.length
                self.talker_pkts[f"{p.src} → {p.dst}"] += 1
            if p.sport and p.dport:
                self.ports[f"{p.proto}/{min(p.sport, p.dport)}"] += 1
            sec = int(time.time())
            if self._sec is None:
                self._sec = sec
            if sec != self._sec:
                self._flush_rate(sec)
            self._sec_pk += 1
            self._sec_by += p.length
            self._feed(p)
            self.engine.process(p)

    def _feed(self, p: Packet):
        """Record notable application-layer events for the dashboard's live feed."""
        if p.http_method:
            kind, text = "HTTP", f"{p.http_method} {p.http_uri[:140]}"
        elif p.http_code:
            kind, text = "HTTP", f"{p.http_code} {p.http_ctype} {p.http_clen:,} B"
        elif p.dns_name and not p.dns_response:
            kind, text = "DNS", f"query {p.dns_name[:120]}"
        elif p.ssh_banner:
            kind, text = "SSH", f"banner {p.ssh_banner[:80]}"
        elif p.sni:
            kind, text = "TLS", f"ClientHello SNI {p.sni}"
        elif p.proto == "tcp" and p.syn and not p.ack:
            kind, text = "TCP", f"SYN to port {p.dport}"
        else:
            return
        self.event_count[kind] += 1
        self.events.append(dict(ts=p.ts, kind=kind, src=f"{p.src}:{p.sport}" if p.sport else p.src,
                                dst=f"{p.dst}:{p.dport}" if p.dport else p.dst, text=text))

    def _flush_rate(self, now_sec):
        self.rate.append((self._sec, self._sec_pk, self._sec_by))
        for s in range(self._sec + 1, min(now_sec, self._sec + 120)):
            self.rate.append((s, 0, 0))
        self._sec, self._sec_pk, self._sec_by = now_sec, 0, 0

    def tick(self):
        with self.lock:
            sec = int(time.time())
            if self._sec is not None and sec != self._sec:
                self._flush_rate(sec)

    # ---------------------------------------------------------- snapshot
    def snapshot(self):
        with self.lock:
            alerts = self.engine.alert_dicts()
            sev = Counter(a["severity"] for a in alerts)
            alerts_sorted = sorted(alerts, key=lambda a: (-SEVERITY_ORDER[a["severity"]], -a["last_seen"]))
            rate = list(self.rate)[-90:]
            return dict(
                mode=self.mode, status=self.status, session=str(self.session),
                source=self.args.pcap if self.mode == "replay" else self.args.interface,
                started_utc=iso(self.started_wall), now_utc=iso(), uptime=round(time.time() - self.started_wall, 1),
                packets=self.packets, bytes=self.bytes,
                first_ts=self.first_ts, last_ts=self.last_ts,
                capture_span=round((self.last_ts - self.first_ts), 3) if self.first_ts else 0,
                pps=rate[-1][1] if rate else 0, bps=rate[-1][2] if rate else 0,
                rate=[dict(t=s, p=pk, b=by) for s, pk, by in rate],
                protocols=self.protocols.most_common(8),
                talkers=[dict(pair=k, bytes=v, packets=self.talker_pkts[k]) for k, v in self.talkers.most_common(8)],
                ports=self.ports.most_common(8),
                severity={k: sev.get(k, 0) for k in ("critical", "high", "medium", "low", "info")},
                alerts=alerts_sorted, alert_total=len(alerts),
                rules_fired=sorted({a["rule"] for a in alerts}),
                segments=list(self.segments), custody=list(self.custody)[-12:],
                events=list(self.events)[-80:], event_count=dict(self.event_count),
                finished=self.finished,
            )

    # ---------------------------------------------------------- report
    def write_report(self):
        snap = self.snapshot()
        (self.session / "summary.json").write_text(json.dumps(snap, indent=2) + "\n")
        with (self.session / "alerts.csv").open("w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["id", "severity", "rule", "title", "src", "dst", "mitre", "count",
                        "first_seen_utc", "last_seen_utc", "description"])
            for a in sorted(snap["alerts"], key=lambda a: a["id"]):
                w.writerow([a["id"], a["severity"], a["rule"], a["title"], a["src"], a["dst"], a["mitre"],
                            a["count"], a["first_seen_utc"], a["last_seen_utc"], a["description"]])
        L = []
        L.append("# Real-Time Incident Report\n")
        L.append(f"**Session:** `{self.session.name}`  ")
        L.append(f"**Mode:** {self.mode} — source `{snap['source']}`  ")
        L.append(f"**Monitor run:** {snap['started_utc']} → {iso()} (UTC)  ")
        if snap["first_ts"]:
            L.append(f"**Traffic window (packet time):** {iso(snap['first_ts'])} → {iso(snap['last_ts'])} "
                     f"({snap['capture_span']:.1f} s)  ")
        L.append(f"**Analyst:** {self.analyst}\n")
        L.append("## 1. Summary\n")
        s = snap["severity"]
        L.append(f"- Packets analysed: **{snap['packets']:,}** ({snap['bytes']:,} frame bytes)")
        L.append(f"- Alerts: **{snap['alert_total']}** — critical {s['critical']}, high {s['high']}, "
                 f"medium {s['medium']}, low {s['low']}")
        L.append(f"- Rules fired: {', '.join(snap['rules_fired']) or 'none'}\n")
        L.append("## 2. Alerts (highest severity first)\n")
        L.append("| # | Severity | Rule | Title | Source → Target | ATT&CK | Hits | First seen (UTC) |")
        L.append("|---|---|---|---|---|---|---:|---|")
        for a in snap["alerts"]:
            L.append(f"| {a['id']} | **{a['severity'].upper()}** | {a['rule']} | {a['title']} | "
                     f"{a['src']} → {a['dst']} | {a['mitre']} | {a['count']} | {a['first_seen_utc']} |")
        L.append("\n### Alert detail\n")
        for a in sorted(snap["alerts"], key=lambda a: a["id"]):
            L.append(f"**#{a['id']} {a['rule']} — {a['title']}** ({a['severity']})  ")
            L.append(f"{a['description']}  ")
            for e in a["evidence"]:
                L.append(f"- `{e}`")
            L.append("")
        L.append("## 3. Traffic profile\n")
        L.append("| Protocol | Packets |\n|---|---:|")
        for k, v in snap["protocols"]:
            L.append(f"| {k} | {v:,} |")
        L.append("\n| Top talker | Bytes | Packets |\n|---|---:|---:|")
        for t in snap["talkers"]:
            L.append(f"| {t['pair']} | {t['bytes']:,} | {t['packets']:,} |")
        L.append("\n## 4. Evidence and chain of custody\n")
        if snap["segments"]:
            L.append("| File | SHA-256 | Bytes | Sealed (UTC) |\n|---|---|---:|---|")
            for g in snap["segments"]:
                L.append(f"| `{g['file']}` | `{g['sha256']}` | {g['size_bytes']:,} | {g['sealed_utc']} |")
        else:
            L.append("Replay mode: the source pcap was read only; its hash is in the custody log.")
        L.append(f"\nFull custody log: `custody_log.csv`. Verify with "
                 f"`cd {self.session}/evidence && sha256sum -c *.sha256`.\n")
        L.append("## 5. Next steps\n")
        L.append("Run the full offline pipeline (Zeek, tshark, nfdump, timeline, confidence report) on the "
                 "sealed capture:\n")
        if self.mode == "live" and snap["segments"]:
            L.append(f"```bash\npython3 tools/analyze_pcap.py {self.session}/evidence/session_merged.pcap\n```")
        else:
            L.append(f"```bash\npython3 tools/analyze_pcap.py {snap['source']}\n```")
        L.append("\n*Real-time alerts are triage leads. Each one should be confirmed with the offline "
                 "pipeline and rated Certain / Likely / Inferred before it is reported as a finding.*")
        (self.session / "INCIDENT_REPORT.md").write_text("\n".join(L) + "\n")
        return self.session / "INCIDENT_REPORT.md"


# =============================================================== sources

def pump(mon: Monitor, proc, pace=None):
    """Read tshark lines and feed the engine. pace=(speed, max_gap) replays in packet time."""
    prev_ts = None
    for line in proc.stdout:
        if mon.stopped.is_set():
            break
        p = parse_line(line)
        if not p:
            continue
        if pace and prev_ts is not None:
            speed, max_gap = pace
            gap = min(max(p.ts - prev_ts, 0) / speed, max_gap)
            if gap > 0:
                end = time.time() + gap
                while not mon.stopped.is_set():
                    left = end - time.time()
                    if left <= 0:
                        break
                    time.sleep(min(0.05, left))
        prev_ts = p.ts
        mon.ingest(p)


def evidence_watcher(mon: Monitor, evdir: Path, dump_proc):
    """Seal every completed ring-buffer segment (all but the one being written)."""
    sealed = set()
    while True:
        done = mon.stopped.is_set() or dump_proc.poll() is not None
        files = sorted(evdir.glob("live_*.pcapng"))
        closed = files if done else files[:-1]
        for f in closed:
            if f.name not in sealed and f.stat().st_size > 0:
                sealed.add(f.name)
                mon.seal(f, "dumpcap ring-buffer segment")
        if done:
            break
        time.sleep(1)


def run_live(mon: Monitor, args):
    evdir = mon.session / "evidence"
    bpf = args.filter
    if not args.no_web and args.web_port and not args.capture_dashboard:
        excl = f"not tcp port {args.web_port}"   # dashboard traffic, over 127.0.0.1 or ::1
        bpf = f"({bpf}) and {excl}" if bpf else excl
    dump_cmd = ["dumpcap", "-q", "-i", args.interface, "-b", f"duration:{args.segment}",
                "-w", str(evdir / "live.pcapng")]
    if bpf:
        dump_cmd += ["-f", bpf]
    ts_args = ["-i", args.interface] + (["-f", bpf] if bpf else [])
    mon.log_custody("capture-start", args.interface, "", 0, " ".join(dump_cmd))
    dump = subprocess.Popen(dump_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    ts = subprocess.Popen(tshark_cmd(ts_args), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                          bufsize=1)
    time.sleep(1.0)
    for name, pr in (("dumpcap", dump), ("tshark", ts)):
        if pr.poll() is not None:
            raise SystemExit(f"{name} failed to start: {pr.stderr.read().strip()}\n"
                             "Hint: your user must be in the 'wireshark' group, or run with sudo.")
    mon.status = "capturing"
    w = threading.Thread(target=evidence_watcher, args=(mon, evdir, dump), daemon=True)
    w.start()
    t = threading.Thread(target=pump, args=(mon, ts), daemon=True)
    t.start()
    try:
        deadline = time.time() + args.duration if args.duration else None
        while not mon.stopped.is_set():
            if deadline and time.time() >= deadline:
                break
            if ts.poll() is not None:
                print("tshark exited:", ts.stderr.read().strip(), file=sys.stderr)
                break
            mon.tick()
            time.sleep(0.25)
    finally:
        mon.status = "stopping"
        for pr in (ts, dump):
            if pr.poll() is None:
                pr.send_signal(signal.SIGINT)
        for pr in (ts, dump):
            try:
                pr.wait(timeout=8)
            except subprocess.TimeoutExpired:
                pr.kill()
        mon.stopped.set()
        w.join(timeout=30)
        t.join(timeout=5)
        segs = sorted(evdir.glob("live_*.pcapng"))
        if segs:
            merged = evdir / "session_merged.pcap"
            r = subprocess.run(["mergecap", "-F", "pcap", "-w", str(merged), *map(str, segs)],
                               capture_output=True, text=True)
            if r.returncode == 0 and merged.exists():
                mon.seal(merged, f"mergecap of {len(segs)} segments (classic pcap for Zeek/nfpcapd)")
        mon.log_custody("capture-stop", args.interface, "", 0, f"{mon.packets} packets analysed")


def run_replay(mon: Monitor, args):
    pcap = Path(args.pcap).resolve()
    if not pcap.exists():
        raise SystemExit(f"no such pcap: {pcap}")
    mon.log_custody("source-hash", str(pcap), sha256_file(pcap), pcap.stat().st_size, "read-only replay source")
    side = Path(str(pcap) + ".sha256")
    if not side.exists():
        side = pcap.with_suffix(pcap.suffix + ".sha256")
    proc = subprocess.Popen(tshark_cmd(["-r", str(pcap)]), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, bufsize=1)
    mon.status = "replaying"
    pace = None if args.instant else (args.speed, args.max_gap)
    t = threading.Thread(target=pump, args=(mon, proc, pace), daemon=True)
    t.start()
    while t.is_alive() and not mon.stopped.is_set():
        mon.tick()
        time.sleep(0.2)
    if proc.poll() is None:
        proc.terminate()
    t.join(timeout=5)


# =============================================================== web

def start_web(mon: Monitor, host, port):
    import logging
    from flask import Flask, Response, jsonify, send_file

    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    app = Flask(__name__)
    html = (HERE / "dashboard.html").read_text()

    @app.route("/")
    def index():
        boot = json.dumps(mon.snapshot()).replace("</", "<\\/")
        return Response(html.replace("/*__BOOT__*/null", boot), mimetype="text/html")

    @app.route("/api/state")
    def state():
        return jsonify(mon.snapshot())

    @app.route("/api/stream")
    def stream():
        def gen():
            while True:
                yield f"data: {json.dumps(mon.snapshot())}\n\n"
                time.sleep(1)
        return Response(gen(), mimetype="text/event-stream", headers={"Cache-Control": "no-cache"})

    @app.route("/api/report")
    def report():
        p = mon.session / "INCIDENT_REPORT.md"
        if not p.exists():
            mon.write_report()
        return send_file(p, mimetype="text/markdown", as_attachment=True, download_name="INCIDENT_REPORT.md")

    @app.route("/api/alerts.csv")
    def alerts_csv():
        mon.write_report()
        return send_file(mon.session / "alerts.csv", mimetype="text/csv", as_attachment=True,
                         download_name="alerts.csv")

    th = threading.Thread(target=lambda: app.run(host=host, port=port, threaded=True, use_reloader=False),
                          daemon=True)
    th.start()
    return th


# =============================================================== main

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="mode", required=True)
    lv = sub.add_parser("live", help="capture and analyse an interface in real time")
    lv.add_argument("-i", "--interface", default="lo")
    lv.add_argument("-f", "--filter", default="", help="BPF capture filter")
    lv.add_argument("--duration", type=int, default=0, help="stop after N seconds (0 = until Ctrl-C)")
    lv.add_argument("--segment", type=int, default=60, help="evidence ring-buffer segment length (s)")
    lv.add_argument("--capture-dashboard", action="store_true", help="do not exclude dashboard traffic on lo")
    rp = sub.add_parser("replay", help="stream a pcap through the detection engine")
    rp.add_argument("pcap")
    rp.add_argument("--speed", type=float, default=1.0, help="replay speed multiplier (packet time)")
    rp.add_argument("--max-gap", type=float, default=2.0, help="cap any idle gap to N wall seconds")
    rp.add_argument("--instant", action="store_true", help="no pacing: as fast as possible")
    rp.add_argument("--hold", action="store_true", help="keep the dashboard up after the replay ends")
    for p in (lv, rp):
        p.add_argument("--out", default=str(DEFAULT_SESSIONS), help="sessions folder (default ~/forensics-live)")
        p.add_argument("--label", default="")
        p.add_argument("--no-web", action="store_true")
        p.add_argument("--web-host", default="127.0.0.1")
        p.add_argument("--web-port", type=int, default=5000)
        p.add_argument("--quiet", action="store_true")
        p.add_argument("--ssh-repeat", type=int, default=3)
        p.add_argument("--ssh-brute", type=int, default=10)
        p.add_argument("--scan-ports", type=int, default=15)
        p.add_argument("--dns-threshold", type=int, default=10)
        p.add_argument("--beacon-min", type=int, default=5)
        p.add_argument("--beacon-cv", type=float, default=0.35)
        p.add_argument("--upload-bytes", type=int, default=50_000)
    args = ap.parse_args()
    if args.mode == "live":
        args.pcap = None

    for tool in ("tshark", "dumpcap", "mergecap"):
        if not shutil.which(tool):
            raise SystemExit(f"{tool} not found: install wireshark/tshark")
    os.environ["TZ"] = "UTC"
    sys.stdout.reconfigure(line_buffering=True)
    mon = Monitor(args)
    print(f"{C['green']}Project 09 real-time forensic monitor{C['reset']} — mode {args.mode}")
    print(f"Session folder: {mon.session}")
    if not args.no_web:
        start_web(mon, args.web_host, args.web_port)
        print(f"Dashboard:      http://{args.web_host}:{args.web_port}")
    print("Press Ctrl-C to stop and write the incident report.\n")

    def on_sigint(*_):
        mon.stopped.set()
    signal.signal(signal.SIGINT, on_sigint)
    signal.signal(signal.SIGTERM, on_sigint)

    try:
        run_live(mon, args) if args.mode == "live" else run_replay(mon, args)
    finally:
        mon.finished = True
        mon.status = "finished"
        mon.log_custody("session-stop", str(mon.session), "", 0, f"{len(mon.engine.order)} alerts")
        report = mon.write_report()
        snap = mon.snapshot()
        print(f"\n{C['bold']}Done.{C['reset']} {snap['packets']:,} packets, {snap['alert_total']} alerts "
              f"({', '.join(f'{k} {v}' for k, v in snap['severity'].items() if v) or 'none'})")
        print(f"Incident report: {report}")
        if args.mode == "replay" and getattr(args, "hold", False) and not args.no_web:
            print("Dashboard still running (--hold). Ctrl-C to exit.")
            mon.stopped.clear()
            while not mon.stopped.is_set():
                time.sleep(0.5)


if __name__ == "__main__":
    main()
