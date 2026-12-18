"""Case Library mode: the project's four committed cases and their existing data.

For every case this module
  * verifies the sealed pcap against its committed .sha256 sidecar,
  * analyses the pcap with the shared engine (cached in output/cases/<case>/),
  * loads the committed artifacts (analyst timeline, Zeek flows, Zeek log counts,
    NetFlow export, excerpts, chart, per-case Markdown reports), and
  * writes the Case Library report bundle + output/cases/CASES_REPORT.md.
"""
from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from pathlib import Path

import analysis as A
import reports as R

ROOT = A.ROOT
OUT = ROOT / "output" / "cases"
CASES = [c["folder"] for c in A.CASE_DEFS]
BASE = {c["folder"]: c["id"] for c in A.CASE_DEFS}
PROJECT_DOCS = [
    ("Final report", "report/FINAL_REPORT.md"), ("Methodology", "report/methodology.md"),
    ("Confidence matrix", "report/confidence_matrix.md"), ("Data provenance", "report/data_provenance.md"),
    ("Test results", "report/TEST_RESULTS.md"), ("Real-time test results", "report/REALTIME_TEST_RESULTS.md"),
    ("Hash manifest", "report/hash_manifest.md"), ("Flows reconciliation", "report/flows_reconciliation.md"),
    ("NetFlow reconciliation", "report/netflow_reconciliation.md"), ("Excerpts index", "report/excerpts_index.md"),
    ("Tool versions", "report/tool_versions.md"), ("Appendix A — raw evidence", "report/APPENDIX_A_raw_evidence.md"),
    ("Presentation notes", "report/PRESENTATION.md"), ("How to run", "docs/HOW_TO_RUN.md"),
    ("Presentation runbook", "docs/PRESENTATION_RUNBOOK.md"), ("New case pipeline", "docs/NEW_CASE_PIPELINE.md"),
    ("Two-host capture runbook", "docs/TWO_HOST_CAPTURE_RUNBOOK.md"),
]


def rel(p: Path) -> str:
    try:
        return str(Path(p).resolve().relative_to(ROOT))
    except ValueError:
        return str(p)


def _csv_rows(path: Path, limit=None):
    if not path.exists():
        return []
    with path.open(newline="") as f:
        rows = list(csv.DictReader(f))
    return rows[:limit] if limit else rows


def case_def(folder: str) -> dict:
    for c in A.CASE_DEFS:
        if folder in (c["folder"], c["id"]):
            return c
    raise KeyError(folder)


def pcap_of(folder: str) -> Path:
    return ROOT / "cases" / folder / "raw" / f"{BASE[folder]}.pcap"


def integrity(folder: str) -> dict:
    pcap = pcap_of(folder)
    side = Path(str(pcap) + ".sha256")
    expected = side.read_text().split()[0] if side.exists() else ""
    actual = A.sha256_file(pcap) if pcap.exists() else ""
    return dict(expected=expected, actual=actual, ok=bool(expected) and expected == actual,
                sidecar=rel(side), pcap=rel(pcap), size=pcap.stat().st_size if pcap.exists() else 0)


def provenance(folder: str) -> str:
    p = ROOT / "cases" / folder / "report" / "source.txt"
    return p.read_text().strip() if p.exists() else "committed project case"


def custody_rows(folder: str) -> list:
    rows = _csv_rows(ROOT / "custody" / "custody_log.csv")
    cid = BASE[folder]
    return [dict(utc=r.get("utc_time", ""), action=r.get("action", ""), item=f"{cid}.pcap",
                 sha256=r.get("pcap_sha256", ""), by=r.get("user", ""), note=r.get("notes", ""))
            for r in rows if r.get("case") == cid]


def artifacts(folder: str) -> dict:
    """Load the committed (pre-existing) data of one case."""
    d = ROOT / "cases" / folder
    cid = BASE[folder]
    zeek = {}
    for f in sorted((d / "zeek" / "json").glob("*.log")):
        n = sum(1 for line in f.open() if line.strip())
        zeek[f.stem] = n
    netflow = dict(files=0, records=0, packets=0, bytes=0, rows=[])
    for f in sorted((d / "netflow" / "export").glob("*.csv")):
        netflow["files"] += 1
        for r in _csv_rows(f):
            try:
                netflow["records"] += 1
                netflow["packets"] += int(r.get("packets") or 0)
                netflow["bytes"] += int(r.get("bytes") or 0)
                if len(netflow["rows"]) < 200:
                    netflow["rows"].append(r)
            except ValueError:
                pass
    excerpts = []
    sums = d / "excerpts" / "SHA256SUMS.txt"
    if sums.exists():
        for line in sums.read_text().splitlines():
            parts = line.split()
            if len(parts) == 2:
                f = d / "excerpts" / parts[1]
                excerpts.append(dict(file=parts[1], sha256=parts[0], path=rel(f),
                                     size=f.stat().st_size if f.exists() else 0,
                                     ok=f.exists() and A.sha256_file(f) == parts[0]))
    docs = []
    for name in ("report.md", "verification.md", "verify_counts.md", "pcap_notes.md"):
        p = d / "report" / name
        if p.exists():
            docs.append(dict(label=f"Committed {name}", path=rel(p)))
    for p in sorted((d / "zeek").glob("queries.md")):
        docs.append(dict(label="Zeek queries", path=rel(p)))
    for p in sorted((d / "flows").glob("README.md")):
        docs.append(dict(label="Flows README", path=rel(p)))
    tshark_files = [dict(label=p.name, path=rel(p)) for p in sorted((d / "tshark").glob("*.txt"))]
    viz = sorted((d / "viz").glob("*.png"))
    return dict(
        timeline=_csv_rows(d / "timeline" / "timeline.csv", 400),
        zeek_flows=_csv_rows(next(iter(sorted((d / "flows").glob("*_flows.csv"))), d / "none"), 500),
        zeek_logs=zeek, netflow=netflow, excerpts=excerpts, docs=docs, tshark=tshark_files,
        viz=[rel(v) for v in viz], provenance=provenance(folder), custody=custody_rows(folder),
        integrity=integrity(folder), case_id=cid,
        artifact_paths=[("Case folder", rel(d)), ("Committed report", rel(d / "report" / "report.md")),
                        ("Zeek logs", rel(d / "zeek")), ("NetFlow export", rel(d / "netflow" / "export")),
                        ("Analyst timeline", rel(d / "timeline" / "timeline.csv")),
                        ("Flows (Zeek)", rel(d / "flows")), ("Excerpts", rel(d / "excerpts")),
                        ("Chart", ", ".join(rel(v) for v in viz) or "—")],
    )


def bundle_dir(folder: str) -> Path:
    return OUT / folder


def load_or_analyze(folder: str, force=False, progress=None) -> dict:
    """Cached analysis of the committed pcap; re-run if the pcap, schema or engine changed."""
    case_def(folder)
    pcap = pcap_of(folder)
    cache = bundle_dir(folder) / "summary.json"
    if cache.exists() and not force:
        try:
            res = json.loads(cache.read_text())
            if res.get("schema") == A.SCHEMA and res["source"]["sha256"] == A.sha256_file(pcap):
                return res
        except (ValueError, KeyError):
            pass
    res = A.analyze(pcap, progress=progress, label=folder)
    write_case_bundle(folder, res)
    return res


def write_case_bundle(folder: str, res: dict) -> dict:
    art = artifacts(folder)
    conn = ROOT / "cases" / folder / "zeek" / "json" / "conn.log"
    ver = A.verification(pcap_of(folder), conn, "committed conn.log") if conn.exists() else None
    return R.write_bundle(res, bundle_dir(folder), "cases", dict(
        title=f"Case Library — {folder}", provenance=art["provenance"], case_folder=folder,
        artifacts=art["artifact_paths"], verification=ver, custody=art["custody"],
        notes=[f"Sealed pcap integrity: {'OK' if art['integrity']['ok'] else 'MISMATCH'} "
               f"(sidecar `{art['integrity']['sidecar']}`)."]))


def overview(results: dict | None = None) -> list:
    out = []
    for folder in CASES:
        res = (results or {}).get(folder) or load_or_analyze(folder)
        c = case_def(folder)
        own = next(x for x in res["cases"] if x["key"] == c["key"])
        out.append(dict(folder=folder, id=c["id"], title=c["title"], short=c["short"], key=c["key"],
                        mitre=c["mitre"], provenance=provenance(folder), integrity=integrity(folder)["ok"],
                        packets=res["summary"]["packets"], bytes=res["summary"]["bytes"],
                        flows=res["summary"]["flows"], duration=res["summary"]["duration"],
                        first_utc=res["summary"]["first_utc"], alerts=res["summary"]["alerts"],
                        severity=res["severity"], rules_fired=res["rules_fired"], verdict=own["verdict"],
                        score=own["score"], findings=len(res["findings"]),
                        ratings={r: sum(1 for f in res["findings"] if f["rating"] == r)
                                 for r in ("Certain", "Likely", "Inferred")},
                        protocols=res["protocols"][:5], sha256=res["source"]["sha256"]))
    return out


def write_overview_report(force=False) -> Path:
    results = {f: load_or_analyze(f, force=force) for f in CASES}
    if force:
        for f in CASES:
            write_case_bundle(f, results[f])
    ov = overview(results)
    L = ["# Case Library — overview of the four project cases\n",
         f"**Generated:** {datetime.now(timezone.utc):%Y-%m-%dT%H:%M:%SZ} by `tools/forensics_app`  ",
         "**Mode:** Case Library (committed project evidence)\n",
         "Each sealed case pcap was integrity-checked against its committed SHA-256 sidecar, re-analysed with the "
         "real-time detection engine and profiled against all four case types. Per-case bundles are in "
         "`output/cases/<case>/`.\n",
         "## Summary\n",
         "| Case | Type | Provenance | Integrity | Packets | Flows | Duration (s) | Alerts | Rules fired | Own-case verdict |",
         "|---|---|---|---|---:|---:|---:|---:|---|---|"]
    for o in ov:
        L.append(f"| {o['id']} | {o['title']} | {o['provenance'][:60]} | {'OK' if o['integrity'] else '**MISMATCH**'} | "
                 f"{o['packets']:,} | {o['flows']:,} | {o['duration']:,.1f} | {o['alerts']} | "
                 f"{', '.join(o['rules_fired']) or '—'} | **{o['verdict']}** |")
    L += ["", "## Cross-case detection matrix\n",
          "Rows are evidence files, columns are case types: a cell shows the verdict of that case type on that "
          "file. Only the diagonal should be detected.\n",
          "| Evidence \\ case type | " + " | ".join(c["short"] for c in A.CASE_DEFS) + " |",
          "|---|" + "---|" * len(A.CASE_DEFS)]
    for f in CASES:
        res = results[f]
        L.append(f"| {f} | " + " | ".join(next(x["verdict"] for x in res["cases"] if x["key"] == c["key"])
                                         for c in A.CASE_DEFS) + " |")
    L += ["", "## Findings by confidence\n", "| Case | Certain | Likely | Inferred |", "|---|---:|---:|---:|"]
    L += [f"| {o['id']} | {o['ratings']['Certain']} | {o['ratings']['Likely']} | {o['ratings']['Inferred']} |" for o in ov]
    for f in CASES:
        res = results[f]
        c = case_def(f)
        own = next(x for x in res["cases"] if x["key"] == c["key"])
        L += ["", f"## {c['id'].upper()} — {c['title']}\n",
              f"Evidence `{res['source']['name']}` SHA-256 `{res['source']['sha256']}`; "
              f"{res['summary']['first_utc']} → {res['summary']['last_utc']}. Full bundle: "
              f"`output/cases/{f}/REPORT.md`; committed report: `cases/{f}/report/report.md`.\n"]
        L += R.findings_table([x for x in res["findings"] if x["case"] in (c["id"], "all", "other")])
        if res["alerts"]:
            L += [""] + R.alerts_table(res["alerts"])
        _ = own
    L += ["", "## Project documents\n"] + [f"- {lbl}: `{p}`" for lbl, p in PROJECT_DOCS if (ROOT / p).exists()]
    OUT.mkdir(parents=True, exist_ok=True)
    p = OUT / "CASES_REPORT.md"
    p.write_text("\n".join(L) + "\n")
    return p


def project_docs() -> list:
    return [dict(label=lbl, path=p) for lbl, p in PROJECT_DOCS if (ROOT / p).exists()]


if __name__ == "__main__":
    import sys
    p = write_overview_report(force="--force" in sys.argv)
    print("wrote", rel(p))
    for f in CASES:
        print("  bundle", rel(bundle_dir(f)))
