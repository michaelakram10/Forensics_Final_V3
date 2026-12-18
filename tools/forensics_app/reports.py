"""Write the forensic report bundle for one analysis result.

The same writer is used by all three modes; the ``mode`` decides the title,
provenance statement and the extra sections:

  cases     committed project evidence (Case Library) — cross-references the
            committed Zeek/NetFlow/timeline artifacts of the case
  realtime  a live capture or paced replay from the real-time monitor — adds the
            monitor session, sealed ring-buffer segments and incident data
  pcap      an uploaded pcap — adds upload/acquisition and custody data

Bundle layout (``outdir``)::

  REPORT.md                full forensic report
  confidence_matrix.md     findings with Certain / Likely / Inferred ratings
  case_<id>_<profile>.md   one file per case type that was detected / indicated
  timeline.csv             key events (UTC)
  alerts.csv  flows.csv  http_requests.csv  dns_queries.csv  iocs.csv
  summary.json             full machine-readable analysis
  SHA256SUMS.txt           hashes of every generated file
"""
from __future__ import annotations

import csv
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path

MODE_TITLES = {
    "cases": "Case Library report (committed project evidence)",
    "realtime": "Real-time capture forensic report",
    "pcap": "Uploaded PCAP forensic report",
}
MODE_INTRO = {
    "cases": ("This report was generated from one of the project's four sealed case captures. The pcap was "
              "re-analysed with the same engine used for live traffic and the results are cross-referenced "
              "with the committed case artifacts (Zeek, NetFlow, analyst timeline and case report)."),
    "realtime": ("This report was generated from traffic captured live by the real-time monitor (or a paced "
                 "replay through it). Alerts were raised as packets arrived; afterwards the sealed capture was "
                 "re-analysed in full to produce this report."),
    "pcap": ("This report was generated from a pcap supplied through the dashboard. The file was hashed and "
             "made read-only on arrival, then streamed through the detection engine and profiled against the "
             "project's four case types."),
}
RATING_HELP = ("**Certain** = directly observed in packet fields and countable; **Likely** = strong pattern with "
               "one interpretive step; **Inferred** = consistent with the evidence but not provable from traffic "
               "alone (report/methodology.md §5).")


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _esc(s) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def _fmt_bytes(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if abs(n) < 1024 or unit == "GB":
            return f"{n:,.0f} {unit}" if unit == "B" else f"{n:,.1f} {unit}"
        n /= 1024
    return f"{n} B"


def _write_csv(path: Path, header, rows):
    with path.open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def findings_table(findings, case=None) -> list[str]:
    L = ["| ID | Finding | ATT&CK | Rating | Evidence | Justification |", "|---|---|---|---|---|---|"]
    for f in findings:
        if case and f["case"] not in (case, "all"):
            continue
        L.append(f"| {f['id']} | {_esc(f['claim'])} | {f['mitre']} | **{f['rating']}** | {_esc(f['evidence'])} | "
                 f"{_esc(f['why'])} |")
    return L


def alerts_table(alerts) -> list[str]:
    L = ["| # | Severity | Rule | Title | Source → Target | ATT&CK | Hits | First seen (UTC) |",
         "|---|---|---|---|---|---|---:|---|"]
    for a in alerts:
        L.append(f"| {a['id']} | **{a['severity'].upper()}** | {a['rule']} | {_esc(a['title'])} | "
                 f"{_esc(a['src'])} → {_esc(a['dst'])} | {a['mitre']} | {a['count']} | {a['first_seen_utc']} |")
    return L


def case_section(res, c, level="##") -> list[str]:
    """Narrative + data for one case type."""
    L = [f"{level} {c['id'].upper()} — {c['title']}\n",
         f"**Verdict:** {c['verdict']} (score {c['score']}/100)  ",
         f"**Rules fired:** {', '.join(c['rules_fired']) or 'none'} of {', '.join(c['rules'])}  ",
         f"**ATT&CK:** {c['mitre']}\n"]
    if c["indicators"]:
        L.append("Indicators:\n")
        L += [f"- {_esc(i)}" for i in c["indicators"]]
        L.append("")
    k = c["key"]
    if k == "ssh":
        s = res["ssh"]
        if s["pairs"]:
            L += ["| Client | Server | Sessions | First (UTC) | Last (UTC) | Span (s) | Sessions/min |",
                  "|---|---|---:|---|---|---:|---:|"]
            L += [f"| {p['client']} | {p['server']} | {p['sessions']} | {p['first']} | {p['last']} | {p['span']} | "
                  f"{p['per_min']} |" for p in s["pairs"][:15]]
            L.append("")
        if s["banners"]:
            L += ["| SSH banner | Role | Count |", "|---|---|---:|"]
            L += [f"| `{_esc(b['banner'])}` | {b['role']} | {b['n']} |" for b in s["banners"][:10]]
            L.append("")
        if s["sessions"]:
            L += ["| # | Start (UTC) | Client | Server | Packets | Bytes | Duration (s) |",
                  "|---:|---|---|---|---:|---:|---:|"]
            L += [f"| {i} | {x['utc']} | {x['client']} | {x['server']} | {x['pkts']} | {x['bytes']:,} | {x['duration']} |"
                  for i, x in enumerate(s["sessions"][:40], 1)]
            L.append("")
        L.append("*Limits:* SSH payloads are encrypted; commands, credentials and per-attempt authentication results "
                 "are not recoverable from traffic.\n")
    elif k == "web_sqli":
        h = res["http"]
        L.append(f"{h['total']} HTTP requests — {h['sqli']} SQL injection, {h['outfile']} INTO OUTFILE, "
                 f"{h['exfil']} file download(s) after injection, {h['scanner']} with a scanner User-Agent, "
                 f"{h['creds']} cleartext credential form(s).\n")
        rows = [r for r in h["requests"] if r["sqli"] or r["outfile"] or r["exfil"] or r["creds"] or r["scanner"]]
        if rows:
            L += ["| Time (UTC) | Client | Method | URI | Status | Flags |", "|---|---|---|---|---|---|"]
            for r in rows[:60]:
                flags = ", ".join(n for n in ("sqli", "outfile", "exfil", "creds", "scanner") if r[n])
                L.append(f"| {r['utc']} | {r['src']} | {r['method']} | `{_esc(r['uri'][:140])}` | {r['code'] or '—'} | {flags} |")
            L.append("")
        if h["agents"]:
            L += ["| User-Agent | Requests |", "|---|---:|"] + [f"| `{_esc(a[:100])}` | {n} |" for a, n in h["agents"]]
            L.append("")
        L.append("*Limits:* server-side effects (file actually written, rows returned) are inferred from responses, "
                 "not from host evidence.\n")
    elif k == "dns_tunnel":
        d = res["dns"]
        L.append(f"{d['queries']:,} queries, {d['unique']:,} unique names, {d['dnscat']:,} dnscat-tagged, "
                 f"{d['suspicious']:,} long/high-entropy; mean length {d['mean_len']}, longest {d['max_len']} chars, "
                 f"mean entropy {d['mean_entropy']} bits/char.\n")
        if d["qtypes"]:
            L += ["| Record type | Queries |", "|---|---:|"] + [f"| {t} | {n:,} |" for t, n in d["qtypes"]]
            L.append("")
        if d["domains"]:
            L += ["| Base domain | Queries |", "|---|---:|"] + [f"| `{_esc(t)}` | {n:,} |" for t, n in d["domains"][:8]]
            L.append("")
        sus = [x for x in d["samples"] if x["suspicious"]][:15]
        if sus:
            L += ["| Time (UTC) | Type | Len | Entropy | Query name (truncated) |", "|---|---|---:|---:|---|"]
            L += [f"| {x['utc']} | {x['qtype']} | {x['length']} | {x['entropy']} | `{x['name'][:90]}` |" for x in sus]
            L.append("")
        L.append("*Limits:* dnscat2 payloads are encrypted; only framing and volume are observable.\n")
    elif k == "c2_beacon":
        t = res["tls"]
        if t["groups"]:
            L += ["| Source | Destination | Conns | Median interval (s) | MAD (s) | Jitter CV | Beacon |",
                  "|---|---|---:|---:|---:|---:|---|"]
            L += [f"| {g['src']} | {g['dst']}:{g['dport']} | {g['n']} | {g['median']:.2f} | {g['mad']:.2f} | "
                  f"{g['cv']:.2f} | {'**yes**' if g['beacon'] else 'no'} |" for g in t["groups"][:12]]
            L.append("")
        if t["sni_ips"]:
            L += ["| TLS SNI | Server IPs |", "|---|---|"] + [f"| `{s['sni']}` | {', '.join(s['ips'])} |"
                                                              for s in t["sni_ips"][:10]]
            L.append("")
        if t["uploads"]:
            L += ["| Upload source | Destination | Client→server bytes | Start (UTC) | To beacon endpoint |",
                  "|---|---|---:|---|---|"]
            L += [f"| {u['src']} | {u['dst']} | {u['bytes']:,} | {u['start']} | {'**yes**' if u['beacon_endpoint'] else 'no'} |"
                  for u in t["uploads"][:10]]
            L.append("")
        L.append("*Limits:* TLS payloads are encrypted; tasking and uploaded content are not observable.\n")
    return L


def write_bundle(res: dict, outdir: Path, mode: str, ctx: dict | None = None) -> dict:
    """Write all report files. ``ctx`` keys (all optional):

    title, provenance, analyst, case_folder, artifacts (list of (label, path)),
    verification (dict from analysis.verification), session (dict), custody (list of dicts),
    custody_path (Path to append report hashes to), notes (list of str)
    """
    ctx = ctx or {}
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    S = res["summary"]
    src = res["source"]
    analyst = ctx.get("analyst") or os.environ.get("USER", "analyst")
    title = ctx.get("title") or f"{MODE_TITLES[mode]} — {res['label']}"
    detected = [c for c in res["cases"] if c["verdict"] != "Not observed"]
    written = []

    # ------------------------------------------------------------------ REPORT.md
    L = [f"# {title}\n",
         f"**Mode:** {MODE_TITLES[mode]}  ",
         f"**Generated:** {_now()} by `tools/forensics_app` (analysis schema {res['schema']})  ",
         f"**Analyst:** {analyst}  ",
         f"**Evidence:** `{src['name']}` — SHA-256 `{src['sha256']}` ({src['size']:,} B)  ",
         f"**Provenance:** {ctx.get('provenance') or 'not stated'}  ",
         f"**Traffic window (UTC):** {S['first_utc']} → {S['last_utc']} ({S['duration']:,.1f} s)\n",
         MODE_INTRO[mode] + "\n",
         "## 1. Executive summary\n"]
    if detected:
        L.append("Activity matching the following project case types was found:\n")
        L += [f"- **{c['id'].upper()} {c['title']}** — {c['verdict']}"
              f"{' (' + c['severity'] + ')' if c['severity'] else ''}; rules {', '.join(c['rules_fired']) or '—'}; "
              f"ATT&CK {c['mitre']}" for c in detected]
    else:
        L.append("No activity matching the four project case types was detected.")
    sev = res["severity"]
    L += ["",
          f"- Packets: **{S['packets']:,}** ({_fmt_bytes(S['bytes'])}), flows: **{S['flows']:,}**, hosts: **{S['hosts']}**",
          f"- Alerts: **{S['alerts']}** — critical {sev['critical']}, high {sev['high']}, medium {sev['medium']}, "
          f"low {sev['low']}",
          f"- Rules fired: {', '.join(res['rules_fired']) or 'none'}", ""]
    if ctx.get("notes"):
        L += [f"> {n}" for n in ctx["notes"]] + [""]

    L += ["## 2. Case classification\n",
          "| Case | Type | Verdict | Score | Rules fired | ATT&CK |", "|---|---|---|---:|---|---|"]
    L += [f"| {c['id']} | {c['title']} | **{c['verdict']}** | {c['score']} | {', '.join(c['rules_fired']) or '—'} | "
          f"{c['mitre']} |" for c in res["cases"]]
    L.append("")

    L += ["## 3. Findings and confidence\n", RATING_HELP + "\n"] + findings_table(res["findings"]) + [""]

    L += ["## 4. Alerts (highest severity first)\n"]
    if res["alerts"]:
        L += alerts_table(res["alerts"]) + ["", "### Alert evidence\n"]
        for a in sorted(res["alerts"], key=lambda a: a["id"]):
            L.append(f"**#{a['id']} {a['rule']} — {_esc(a['title'])}** ({a['severity']}): {_esc(a['description'])}  ")
            L += [f"- `{_esc(e)}`" for e in a["evidence"]] + [""]
    else:
        L.append("No alerts were raised.\n")

    L.append("## 5. Case detail\n")
    if detected:
        for c in detected:
            L += case_section(res, c, "###")
    else:
        L.append("No case-specific activity.\n")

    L += ["## 6. Traffic profile\n", "| Protocol | Packets | Bytes |", "|---|---:|---:|"]
    L += [f"| {p} | {n:,} | {b:,} |" for p, n, b in res["protocols"]]
    L += ["", "| Top talker (src → dst) | Bytes | Packets |", "|---|---:|---:|"]
    L += [f"| {t['src']} → {t['dst']} | {t['bytes']:,} | {t['packets']:,} |" for t in res["talkers"][:10]]
    L += ["", "| Service | Packets |", "|---|---:|"] + [f"| {k} | {v:,} |" for k, v in res["services"][:10]]
    L += ["", "| Connection state | Flows |", "|---|---:|"] + [f"| {k} | {v:,} |" for k, v in S["conn_states"]]
    L.append("\n*Connection states are approximated from TCP flags (SF, S0, S1, REJ, RSTO, OTH); see `flows.csv`.*\n")

    L += ["## 7. Timeline of key events (UTC)\n", "| Time (UTC) | Source | Destination | Event | Reference |",
          "|---|---|---|---|---|"]
    L += [f"| {e['utc']} | {_esc(e['src'])} | {_esc(e['dst'])} | {_esc(e['event'])} | {_esc(e['ref'])} |"
          for e in res["events"][:150]]
    L.append("")

    L.append("## 8. Cross-tool verification\n")
    v = ctx.get("verification")
    if v:
        L += [f"Zeek ({v['origin']}) vs tshark on the same pcap — Zeek flows: {v['zeek_flows']}. "
              f"Status: **{v['status']}**.\n", "| Metric | Zeek | tshark | Delta |", "|---|---:|---:|---:|"]
        L += [f"| {r['metric']} | {r['zeek']:,} | {r['tshark']:,} | {r['delta']} |" for r in v["rows"]]
        L.append("")
    else:
        L.append("Zeek was not run for this report (not installed or disabled); counts come from tshark only.\n")

    if mode == "cases" and ctx.get("artifacts"):
        L += ["## 9. Committed case artifacts\n",
              "The committed analysis of this case (Zeek, tshark, NetFlow, analyst timeline, chart) is in:\n"]
        L += [f"- {lbl}: `{p}`" for lbl, p in ctx["artifacts"]]
        L.append("")
    if mode == "realtime" and ctx.get("session"):
        s = ctx["session"]
        L += ["## 9. Real-time session\n",
              f"- Session folder: `{s.get('folder', '')}`",
              f"- Source: {s.get('source', '')} ({s.get('kind', '')})",
              f"- Monitor run: {s.get('started_utc', '')} → {s.get('stopped_utc', '')}",
              f"- Live incident report: `INCIDENT_REPORT.md` (alerts as raised in real time)", ""]
        if s.get("segments"):
            L += ["| Sealed evidence | SHA-256 | Bytes | Sealed (UTC) |", "|---|---|---:|---|"]
            L += [f"| `{g['file']}` | `{g['sha256']}` | {g['size_bytes']:,} | {g['sealed_utc']} |" for g in s["segments"]]
            L.append("")
    if mode == "pcap" and ctx.get("upload"):
        u = ctx["upload"]
        L += ["## 9. Acquisition\n",
              f"- Original file name: `{u.get('original_name', '')}`",
              f"- Received (UTC): {u.get('received_utc', '')}",
              f"- Stored as: `{u.get('stored', '')}` (read-only, SHA-256 sidecar)",
              f"- Submitted by: {u.get('by', analyst)}", ""]

    if ctx.get("custody"):
        L += ["## 10. Chain of custody\n", "| UTC | Action | Item | SHA-256 | By | Note |", "|---|---|---|---|---|---|"]
        L += [f"| {c['utc']} | {c['action']} | `{_esc(Path(c['item']).name)}` | `{(c.get('sha256') or '')[:16]}`"
              f"{'…' if c.get('sha256') else ''} | {c.get('by', '')} | {_esc(c.get('note', ''))} |" for c in ctx["custody"]]
        L.append("")

    if src.get("capinfos"):
        L += ["## Appendix A — capinfos\n", "```", src["capinfos"], "```", ""]
    L += ["## Limits\n",
          "All times are UTC. Findings are derived from packet metadata and cleartext fields only. Encrypted "
          "payloads (SSH, TLS, dnscat2), host-side outcomes and operator intent are not claimed. Real-time "
          "alerts are triage leads; the rating column states how strongly each finding is supported.\n",
          "## Files in this bundle\n",
          "`REPORT.md`, `confidence_matrix.md`, `case_*.md`, `timeline.csv`, `alerts.csv`, `flows.csv`, "
          "`http_requests.csv`, `dns_queries.csv`, `iocs.csv`, `summary.json`, `SHA256SUMS.txt`.\n"]
    (outdir / "REPORT.md").write_text("\n".join(L) + "\n")
    written.append("REPORT.md")

    # ------------------------------------------------------------------ confidence matrix
    M = [f"# Confidence matrix — {res['label']}\n", f"Mode: {MODE_TITLES[mode]}. Evidence SHA-256 `{src['sha256']}`.\n",
         RATING_HELP + "\n"] + findings_table(res["findings"])
    (outdir / "confidence_matrix.md").write_text("\n".join(M) + "\n")
    written.append("confidence_matrix.md")

    # ------------------------------------------------------------------ per-case files
    for old in outdir.glob("case_*.md"):
        old.unlink()
    for c in detected:
        name = f"case_{c['id']}_{c['key']}.md"
        C = [f"# {c['id'].upper()} — {c['title']} ({res['label']})\n",
             f"**Mode:** {MODE_TITLES[mode]}  ", f"**Evidence:** `{src['name']}` SHA-256 `{src['sha256']}`  ",
             f"**Generated:** {_now()}\n"]
        C += case_section(res, dict(c), "##")
        rules = set(c["rules"])
        al = [a for a in res["alerts"] if a["rule"] in rules]
        if al:
            C += ["## Alerts\n"] + alerts_table(al) + [""]
        C += ["## Findings\n"] + findings_table(res["findings"], c["id"]) + [""]
        ev = [e for e in res["events"] if any(r in e["event"] for r in rules)]
        if ev:
            C += ["## Alert timeline (UTC)\n", "| Time | Event |", "|---|---|"] + [f"| {e['utc']} | {_esc(e['event'])} |" for e in ev]
        (outdir / name).write_text("\n".join(C) + "\n")
        written.append(name)

    # ------------------------------------------------------------------ CSV / JSON
    _write_csv(outdir / "timeline.csv", ["timestamp_utc", "source", "destination", "event", "evidence_ref"],
               [[e["utc"], e["src"], e["dst"], e["event"], e["ref"]] for e in res["events"]])
    _write_csv(outdir / "alerts.csv", ["id", "severity", "rule", "title", "src", "dst", "mitre", "count",
                                       "first_seen_utc", "last_seen_utc", "description", "evidence"],
               [[a["id"], a["severity"], a["rule"], a["title"], a["src"], a["dst"], a["mitre"], a["count"],
                 a["first_seen_utc"], a["last_seen_utc"], a["description"], " | ".join(a["evidence"])]
                for a in sorted(res["alerts"], key=lambda a: a["id"])])
    _write_csv(outdir / "flows.csv", ["flow_id", "start_time_utc", "end_time_utc", "src_ip", "src_port", "dst_ip",
                                      "dst_port", "proto", "service", "state", "orig_pkts", "resp_pkts",
                                      "orig_payload_bytes", "resp_payload_bytes", "frame_bytes", "duration_s"],
               [[f["id"], f["start_utc"], f["end_utc"], f["src"], f["sport"], f["dst"], f["dport"], f["proto"],
                 f["app"], f["state"], f["c2s_pkts"], f["s2c_pkts"], f["c2s"], f["s2c"], f["bytes"], f["duration"]]
                for f in res["flows"]])
    _write_csv(outdir / "http_requests.csv", ["time_utc", "frame", "client", "server", "method", "uri", "host",
                                              "user_agent", "status", "content_type", "content_length", "sqli",
                                              "outfile", "exfil", "creds", "scanner"],
               [[r["utc"], r["frame"], r["src"], r["dst"], r["method"], r["uri"], r["host"], r["ua"], r["code"],
                 r["ctype"], r["clen"], int(r["sqli"]), int(r["outfile"]), int(r["exfil"]), int(r["creds"]),
                 int(r["scanner"])] for r in res["http"]["requests"]])
    _write_csv(outdir / "dns_queries.csv", ["time_utc", "frame", "src", "dst", "qtype", "length", "entropy",
                                            "suspicious", "name"],
               [[d["utc"], d["frame"], d["src"], d["dst"], d["qtype"], d["length"], d["entropy"],
                 int(d["suspicious"]), d["name"]] for d in sorted(res["dns"]["samples"], key=lambda d: d["ts"])])
    iocs = set()
    for a in res["alerts"]:
        iocs.add(("ip", a["src"].split(":")[0], a["rule"]))
        if a["dst"] and a["dst"][0].isdigit():
            iocs.add(("ip:port", a["dst"], a["rule"]))
        elif a["dst"]:
            iocs.add(("domain", a["dst"], a["rule"]))
    for s in res["tls"]["sni_ips"]:
        if len(s["ips"]) > 1:
            iocs.add(("sni", s["sni"], "C2-002"))
    for dmn, _ in res["dns"]["domains"][:3]:
        if res["dns"]["dnscat"] or res["dns"]["suspicious"]:
            iocs.add(("domain", dmn, "DNS"))
    for r in res["http"]["requests"]:
        if r["outfile"] or r["exfil"]:
            iocs.add(("uri", r["uri"][:200], "WEB"))
    for b in res["ssh"]["banners"]:
        if b["role"] == "client":
            iocs.add(("ssh-client-banner", b["banner"], "SSH"))
    _write_csv(outdir / "iocs.csv", ["type", "value", "source_rule"], sorted(iocs))
    (outdir / "summary.json").write_text(json.dumps(res, indent=1, default=str) + "\n")
    written += ["timeline.csv", "alerts.csv", "flows.csv", "http_requests.csv", "dns_queries.csv", "iocs.csv",
                "summary.json"]

    sums = [(n, _sha(outdir / n)) for n in written]
    (outdir / "SHA256SUMS.txt").write_text("".join(f"{h}  {n}\n" for n, h in sums))
    cp = ctx.get("custody_path")
    if cp:
        with Path(cp).open("a", newline="") as f:
            w = csv.writer(f)
            for n, h in sums:
                if n.endswith(".md"):
                    item = outdir / n
                    try:
                        item = item.resolve().relative_to(Path(__file__).resolve().parents[2])
                    except ValueError:
                        pass
                    w.writerow([_now(), "report-generated", str(item), h, (outdir / n).stat().st_size,
                                analyst, f"{mode} report bundle"])
    return dict(dir=str(outdir), files=written + ["SHA256SUMS.txt"], generated_utc=_now())
