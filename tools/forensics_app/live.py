"""Real-Time mode: start/stop live captures and paced replays from the dashboard.

Wraps tools/realtime/monitor.py (same capture, sealing and detection code as the
command-line monitor). When a session stops, the sealed capture (live) or the
source pcap (replay) is analysed in full and a "realtime" report bundle is written
to <session>/report/ next to the monitor's INCIDENT_REPORT.md.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import threading
import time
from collections import deque
from pathlib import Path

import analysis as A
import reports as R
import monitor as M  # tools/realtime/monitor.py (path set up by analysis.py)

ROOT = A.ROOT
OUT = ROOT / "output" / "realtime"
SIM = ROOT / "tools" / "realtime" / "attack_sim.py"
SCENARIOS = ["benign", "scan", "ssh", "sqli", "dns", "beacon"]
ANSI = re.compile(r"\x1b\[[0-9;]*m")


def interfaces() -> list:
    try:
        r = subprocess.run(["dumpcap", "-D"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return []
    out = []
    for line in r.stdout.splitlines():
        m = re.match(r"\d+\.\s+(\S+)(?:\s+\((.*)\))?", line.strip())
        if m and not m.group(1).startswith(("dbus", "nf", "bluetooth", "usbmon", "ciscodump", "randpkt",
                                            "sshdump", "udpdump", "wifidump", "sdjournal")):
            out.append(dict(name=m.group(1), desc=m.group(2) or ""))
    return out


def capture_permitted(iface="lo") -> bool:
    try:
        r = subprocess.run(["dumpcap", "-i", iface, "-a", "duration:1", "-w", "/dev/null", "-q"],
                           capture_output=True, timeout=6)
        return r.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _args(mode, **kw):
    a = argparse.Namespace(
        mode=mode, interface=kw.get("interface", "lo"), pcap=kw.get("pcap"), filter=kw.get("filter", ""),
        duration=int(kw.get("duration") or 0), segment=int(kw.get("segment") or 60), capture_dashboard=False,
        speed=float(kw.get("speed") or 20), max_gap=float(kw.get("max_gap") or 1.5), instant=bool(kw.get("instant")),
        hold=False, out=str(OUT), label=kw.get("label", ""), no_web=False, web_host="127.0.0.1",
        web_port=int(kw.get("web_port") or 5000), quiet=False, ssh_repeat=3, ssh_brute=10, scan_ports=15,
        dns_threshold=10, beacon_min=5, beacon_cv=0.35, upload_bytes=50_000)
    return a


class LiveManager:
    def __init__(self, web_port: int, zeek_default=True):
        self.web_port = web_port
        self.lock = threading.RLock()
        self.mon: M.Monitor | None = None
        self.kind = None
        self.thread = None
        self.error = None
        self.sim = None
        self.sim_log = deque(maxlen=400)
        self.sim_state = "idle"
        self.post = dict(state="idle")
        self.zeek_default = zeek_default
        self.started = None
        self.stopped_at = None

    # ---------------------------------------------------------- control
    def running(self) -> bool:
        return bool(self.thread and self.thread.is_alive() and self.mon and not self.mon.finished)

    def start(self, kind: str, opts: dict) -> dict:
        with self.lock:
            if self.running() or self.post.get("state") == "running":
                raise RuntimeError("a session is already running — stop it first")
            OUT.mkdir(parents=True, exist_ok=True)
            if kind == "live":
                args = _args("live", interface=opts.get("interface") or "lo", filter=opts.get("filter", ""),
                             duration=opts.get("duration", 0), segment=opts.get("segment", 30),
                             label=opts.get("label", ""), web_port=self.web_port)
                args.pcap = None
            elif kind == "replay":
                pcap = Path(opts.get("pcap", ""))
                if not pcap.is_absolute():
                    pcap = ROOT / pcap
                pcap = pcap.resolve()
                if not pcap.is_file() or ROOT not in pcap.parents:
                    raise RuntimeError("replay source must be a pcap inside the project")
                args = _args("replay", pcap=str(pcap), speed=opts.get("speed", 20), max_gap=opts.get("max_gap", 1.5),
                             instant=opts.get("instant", False), label=opts.get("label") or pcap.stem,
                             web_port=self.web_port)
            else:
                raise RuntimeError(f"unknown session kind {kind}")
            self.error = None
            self.post = dict(state="idle")
            self.kind = kind
            self.zeek = bool(opts.get("zeek", self.zeek_default))
            self.mon = M.Monitor(args)
            self.args = args
            self.started = time.time()
            self.stopped_at = None
            self.thread = threading.Thread(target=self._run, daemon=True)
            self.thread.start()
            return dict(session=self.mon.session.name)

    def stop(self) -> dict:
        with self.lock:
            self._stop_sim()
            if self.mon and not self.mon.finished:
                self.mon.stopped.set()
            return dict(ok=True)

    def _run(self):
        mon, args = self.mon, self.args
        try:
            if self.kind == "live":
                M.run_live(mon, args)
            else:
                M.run_replay(mon, args)
        except SystemExit as e:
            self.error = str(e)
        except Exception as e:  # noqa: BLE001 - surfaced to the dashboard
            self.error = f"{type(e).__name__}: {e}"
        finally:
            self._stop_sim()
            mon.finished = True
            mon.status = "finished" if not self.error else "error"
            mon.log_custody("session-stop", str(mon.session), "", 0, f"{len(mon.engine.order)} alerts")
            mon.write_report()
            self.stopped_at = time.time()
            try:
                mon.alert_log.close()
            except OSError:
                pass
        self._post_analysis()

    def _post_analysis(self):
        mon = self.mon
        if self.kind == "live":
            pcap = mon.session / "evidence" / "session_merged.pcap"
        else:
            pcap = Path(self.args.pcap)
        if not pcap.exists() or mon.packets == 0:
            self.post = dict(state="skipped", reason="no packets were captured" if mon.packets == 0
                             else "no sealed capture to analyse")
            return
        self.post = dict(state="running", stage="dissecting", packets=0)

        def prog(stage, n):
            self.post.update(stage=stage, packets=n)
        try:
            res = A.analyze(pcap, progress=prog, label=mon.session.name)
            ver = None
            if self.zeek:
                self.post.update(stage="zeek")
                conn = A.run_zeek(pcap, mon.session / "zeek")
                ver = A.verification(pcap, conn, "Zeek run on the session capture")
            self.post.update(stage="reporting")
            snap = mon.snapshot()
            info = dict(folder=str(mon.session.relative_to(ROOT)), kind=self.kind,
                        source=snap["source"], started_utc=snap["started_utc"], stopped_utc=A.utc(self.stopped_at, False),
                        segments=snap["segments"])
            notes = []
            if self.kind == "replay":
                notes.append(f"Replay of `{Path(self.args.pcap).relative_to(ROOT)}` at {self.args.speed}× "
                             "packet-time speed (idle gaps capped).")
            bundle = R.write_bundle(res, mon.session / "report", "realtime", dict(
                title=f"Real-time session — {mon.session.name}",
                provenance=("live capture with dumpcap on interface " + str(self.args.interface)) if self.kind == "live"
                else f"paced replay of {Path(self.args.pcap).name} through the real-time monitor",
                session=info, verification=ver, custody=list(mon.custody), custody_path=mon.custody_path,
                notes=notes))
            self.post = dict(state="done", dir=str((mon.session / "report").relative_to(ROOT)), files=bundle["files"],
                             session=mon.session.name)
        except Exception as e:  # noqa: BLE001
            self.post = dict(state="error", error=f"{type(e).__name__}: {e}")

    # ---------------------------------------------------------- attack simulator
    def simulate(self, scenarios: list, pause: float = 3.0) -> dict:
        with self.lock:
            if self.sim and self.sim.poll() is None:
                raise RuntimeError("the attack simulator is already running")
            if not (self.running() and self.kind == "live"):
                raise RuntimeError("start a live capture on 'lo' first — the simulator generates loopback traffic")
            if self.args.interface not in ("lo", "any"):
                raise RuntimeError("the simulator only generates loopback traffic: capture on 'lo' (or 'any')")
            sc = [s for s in scenarios if s in SCENARIOS] or SCENARIOS
            cmd = [sys.executable, "-u", str(SIM), "--pause", str(float(pause)), *sc]
            self.sim_log.clear()
            self.sim_log.append(f"$ attack_sim.py --pause {pause} {' '.join(sc)}")
            self.sim = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                        cwd=str(ROOT), bufsize=1)
            self.sim_state = "running"
            threading.Thread(target=self._sim_reader, args=(self.sim,), daemon=True).start()
            return dict(ok=True, scenarios=sc)

    def _sim_reader(self, proc):
        for line in proc.stdout:
            line = ANSI.sub("", line.rstrip())
            if line:
                self.sim_log.append(line)
        proc.wait()
        self.sim_state = "finished" if proc.returncode == 0 else f"exited ({proc.returncode})"
        self.sim_log.append(f"[simulator {self.sim_state}]")

    def _stop_sim(self):
        if self.sim and self.sim.poll() is None:
            self.sim.terminate()
            try:
                self.sim.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.sim.kill()
            self.sim_state = "stopped"

    # ---------------------------------------------------------- state
    def state(self) -> dict:
        if not self.mon:
            return dict(active=False, kind=None, post=self.post, sim=dict(state=self.sim_state, log=list(self.sim_log)),
                        error=self.error)
        snap = self.mon.snapshot()
        snap["cases"] = A.classify(snap["alerts"])
        return dict(active=self.running(), kind=self.kind, snapshot=snap, post=self.post, error=self.error,
                    sim=dict(state=self.sim_state, log=list(self.sim_log)[-120:]),
                    zeek=self.zeek, interface=getattr(self.args, "interface", None))

    def history(self) -> list:
        out = []
        if not OUT.exists():
            return out
        for d in sorted(OUT.iterdir(), reverse=True):
            if not d.is_dir():
                continue
            summ = d / "summary.json"
            rep = d / "report" / "REPORT.md"
            item = dict(name=d.name, dir=str(d.relative_to(ROOT)), has_report=rep.exists(),
                        incident=(d / "INCIDENT_REPORT.md").exists())
            if summ.exists():
                try:
                    s = json.loads(summ.read_text())
                    item.update(packets=s.get("packets", 0), alerts=s.get("alert_total", 0),
                                mode=s.get("mode"), source=s.get("source"), started=s.get("started_utc"),
                                severity=s.get("severity", {}))
                except ValueError:
                    pass
            out.append(item)
        return out[:40]
