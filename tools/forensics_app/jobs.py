"""PCAP mode: accept an uploaded capture, seal it, analyse it in the background.

Layout per job (output/pcap/<job-id>/)::

  evidence/<file>          the uploaded capture, read-only, + .sha256 sidecar
  custody_log.csv          received / sealed / analysed / report-generated
  zeek/                    Zeek JSON logs (when Zeek is installed and enabled)
  report/                  the "pcap" report bundle (REPORT.md, case_*.md, CSVs ...)
  job.json                 job status (survives restarts)
"""
from __future__ import annotations

import csv
import json
import os
import re
import threading
import time
from pathlib import Path

import analysis as A
import reports as R

ROOT = A.ROOT
OUT = ROOT / "output" / "pcap"
MAGIC = {b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d", b"\x0a\x0d\x0d\x0a"}
CUSTODY_HDR = ["utc", "action", "item", "sha256", "size_bytes", "by", "note"]


def safe_name(name: str) -> str:
    name = Path(name or "upload.pcap").name
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._") or "upload.pcap"
    if not re.search(r"\.(pcap|pcapng|cap)$", name, re.I):
        name += ".pcap"
    return name[:120]


class Jobs:
    def __init__(self):
        self.lock = threading.Lock()
        self.jobs: dict[str, dict] = {}
        OUT.mkdir(parents=True, exist_ok=True)
        for jf in sorted(OUT.glob("*/job.json")):
            try:
                j = json.loads(jf.read_text())
                if j.get("status") not in ("done", "error"):
                    j.update(status="error", error="interrupted (server restarted during analysis)")
                self.jobs[j["id"]] = j
            except (ValueError, KeyError):
                pass

    def _save(self, j):
        (OUT / j["id"] / "job.json").write_text(json.dumps(j, indent=1, default=str))

    def _custody(self, j, action, item, digest="", size=0, note=""):
        p = OUT / j["id"] / "custody_log.csv"
        new = not p.exists()
        with p.open("a", newline="") as f:
            w = csv.writer(f)
            if new:
                w.writerow(CUSTODY_HDR)
            w.writerow([time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), action, item, digest, size, j["by"], note])

    def submit(self, stream, original_name: str, provenance: str = "", zeek: bool = True) -> dict:
        name = safe_name(original_name)
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        jid = f"{stamp}_{Path(name).stem[:40]}"
        n = 1
        while (OUT / jid).exists():
            n += 1
            jid = f"{stamp}_{Path(name).stem[:40]}_{n}"
        d = OUT / jid
        (d / "evidence").mkdir(parents=True)
        dst = d / "evidence" / name
        size = 0
        with dst.open("wb") as f:
            while True:
                chunk = stream.read(1 << 20)
                if not chunk:
                    break
                f.write(chunk)
                size += len(chunk)
        with dst.open("rb") as f:
            head = f.read(4)
        if head not in MAGIC:
            dst.unlink()
            for p in sorted(d.rglob("*"), reverse=True):
                p.rmdir() if p.is_dir() else p.unlink()
            d.rmdir()
            raise ValueError("not a pcap/pcapng file (bad magic number)")
        j = dict(id=jid, name=name, original_name=original_name, size=size, status="queued", stage="queued",
                 packets=0, received_utc=A.utc(time.time(), False), by=os.environ.get("USER", "analyst"),
                 provenance=provenance.strip() or "pcap supplied through the dashboard upload",
                 zeek=bool(zeek) and A.tools_available()["zeek"], dir=str(d.relative_to(ROOT)),
                 evidence=str(dst.relative_to(ROOT)), files=[], error=None)
        self._custody(j, "received", str(dst.relative_to(ROOT)), "", size, f"upload of '{original_name}'")
        digest = A.sha256_file(dst)
        Path(str(dst) + ".sha256").write_text(f"{digest}  {dst.name}\n")
        os.chmod(dst, 0o444)
        j["sha256"] = digest
        self._custody(j, "seal", dst.name, digest, size, "SHA-256 sidecar written; file set read-only (0444)")
        with self.lock:
            self.jobs[jid] = j
        self._save(j)
        threading.Thread(target=self._run, args=(jid,), daemon=True).start()
        return j

    def _run(self, jid):
        j = self.jobs[jid]
        d = OUT / jid
        pcap = ROOT / j["evidence"]
        j.update(status="running", started=time.time())

        def prog(stage, n):
            j.update(stage=stage, packets=n)
        try:
            res = A.analyze(pcap, progress=prog, label=Path(j["name"]).stem)
            self._custody(j, "analysed", pcap.name, j["sha256"], j["size"],
                          f"{res['summary']['packets']} packets, {res['summary']['alerts']} alerts")
            ver = None
            if j["zeek"]:
                j.update(stage="zeek")
                conn = A.run_zeek(pcap, d / "zeek")
                ver = A.verification(pcap, conn, "Zeek run on the uploaded pcap")
            j.update(stage="reporting")
            custody = []
            with (d / "custody_log.csv").open(newline="") as f:
                custody = list(csv.DictReader(f))
            bundle = R.write_bundle(res, d / "report", "pcap", dict(
                title=f"Uploaded PCAP — {j['name']}", provenance=j["provenance"], verification=ver,
                custody=custody, custody_path=d / "custody_log.csv",
                upload=dict(original_name=j["original_name"], received_utc=j["received_utc"],
                            stored=j["evidence"], by=j["by"])))
            j.update(status="done", stage="done", files=bundle["files"], report_dir=str((d / "report").relative_to(ROOT)),
                     packets=res["summary"]["packets"], alerts=res["summary"]["alerts"],
                     severity=res["severity"], verdicts={c["id"]: c["verdict"] for c in res["cases"]},
                     duration=res["summary"]["duration"], seconds=round(time.time() - j["started"], 2))
        except Exception as e:  # noqa: BLE001
            j.update(status="error", stage="error", error=f"{type(e).__name__}: {e}")
        self._save(j)

    def list(self) -> list:
        return sorted(self.jobs.values(), key=lambda j: j["id"], reverse=True)

    def get(self, jid) -> dict | None:
        return self.jobs.get(jid)

    def result(self, jid) -> dict | None:
        j = self.jobs.get(jid)
        if not j or j["status"] != "done":
            return None
        p = ROOT / j["report_dir"] / "summary.json"
        return json.loads(p.read_text()) if p.exists() else None
