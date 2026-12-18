#!/usr/bin/env python3
"""Project 09 forensic dashboard — one web app, three modes.

  Case Library   the four committed cases with all their existing data + generated reports
  Real-Time      live capture (or paced replay) with detection as packets arrive,
                 optional loopback attack simulator, full report when the session stops
  PCAP Analysis  upload a pcap; it is sealed, analysed against the four case types and
                 a complete report bundle is generated

  python3 tools/forensics_app/server.py                 # http://127.0.0.1:5000
  python3 tools/forensics_app/server.py --port 5050 --open

Generated reports go to output/cases/, output/realtime/<session>/report/ and
output/pcap/<job>/report/.
"""
from __future__ import annotations

import argparse
import csv
import html
import json
import logging
import os
import sys
import threading
import time
import webbrowser
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
os.environ.setdefault("TZ", "UTC")

import analysis as A  # noqa: E402
import casedata as CD  # noqa: E402
import jobs as J  # noqa: E402
import live as L  # noqa: E402

from flask import Flask, Response, abort, jsonify, request, send_file  # noqa: E402

ROOT = A.ROOT
DOC_CSS = """
body{background:#191919;color:#e6e6e6;font:14px/1.55 Inter,"Segoe UI",system-ui,sans-serif;margin:0;padding:22px 28px 60px}
h1{font-size:22px;margin:0 0 14px}h2{font-size:17px;margin:28px 0 10px;border-bottom:1px solid #303030;padding-bottom:6px}
h3{font-size:15px;margin:22px 0 8px}a{color:#6aabf1}strong{color:#fff}
table{border-collapse:collapse;margin:10px 0 16px;font-size:12.5px;display:block;overflow-x:auto}
th,td{border:1px solid #303030;padding:5px 8px;text-align:left;vertical-align:top}
th{background:#222;color:#bdbdbd;font-weight:600}tr:nth-child(even) td{background:#1d1d1d}
code{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px;background:#262626;padding:1px 4px;border-radius:4px;word-break:break-all}
pre{background:#111;border:1px solid #303030;padding:10px 12px;border-radius:8px;overflow-x:auto}pre code{background:none;padding:0}
blockquote{border-left:3px solid #338ced;margin:10px 0;padding:4px 12px;color:#bdbdbd}img{max-width:100%}
"""


def create_app(port: int) -> Flask:
    app = Flask(__name__, static_folder=None)
    app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 ** 3
    jobs = J.Jobs()
    live = L.LiveManager(web_port=port, zeek_default=A.tools_available()["zeek"])
    cache = dict(cases={}, building=False, error=None)
    meta_cache = {}

    def warm_cases(force=False):
        cache["building"] = True
        try:
            for f in CD.CASES:
                cache["cases"][f] = CD.load_or_analyze(f, force=force)
            CD.write_overview_report(force=False)
            cache["error"] = None
        except Exception as e:  # noqa: BLE001
            cache["error"] = f"{type(e).__name__}: {e}"
        finally:
            cache["building"] = False

    threading.Thread(target=warm_cases, daemon=True).start()

    def safe_path(p: str) -> Path:
        path = (ROOT / p).resolve()
        if ROOT not in path.parents and path != ROOT:
            abort(403)
        if ".git" in path.relative_to(ROOT).parts or not path.is_file():
            abort(404)
        return path

    @app.before_request
    def guard():
        # State-changing calls must carry a custom header, so other web pages cannot forge them.
        if request.method == "POST" and request.headers.get("X-Forensics") != "1":
            abort(403)

    @app.after_request
    def headers(resp):
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        return resp

    # ------------------------------------------------------------------ page + meta
    @app.route("/")
    def index():
        return send_file(HERE / "static" / "index.html", mimetype="text/html", max_age=0)

    @app.route("/api/meta")
    def meta():
        if "perm" not in meta_cache or time.time() - meta_cache["t"] > 60:
            meta_cache.update(perm=L.capture_permitted("lo"), ifaces=L.interfaces(), t=time.time())
        return jsonify(tools=A.tools_available(), capture=meta_cache["perm"], interfaces=meta_cache["ifaces"],
                       scenarios=L.SCENARIOS, port=port, cases=[dict(folder=c["folder"], id=c["id"], title=c["title"])
                                                                 for c in A.CASE_DEFS],
                       replay_sources=replay_sources(), user=os.environ.get("USER", "analyst"))

    def replay_sources():
        src = [dict(label=f"{c['id']} — {c['title']}", path=str(CD.pcap_of(c["folder"]).relative_to(ROOT)))
               for c in A.CASE_DEFS]
        for j in jobs.list():
            if j["status"] == "done":
                src.append(dict(label=f"upload — {j['name']}", path=j["evidence"]))
        return src

    # ------------------------------------------------------------------ files & docs
    @app.route("/api/file")
    def file():
        p = safe_path(request.args.get("path", ""))
        return send_file(p, as_attachment=request.args.get("dl") == "1", download_name=p.name, max_age=0)

    @app.route("/api/doc")
    def doc():
        """Render a Markdown/CSV/text file as a standalone, script-free HTML page (shown in a sandboxed iframe)."""
        p = safe_path(request.args.get("path", ""))
        text = p.read_text(errors="replace")
        if p.suffix == ".md":
            import markdown
            # Reports quote attacker-controlled strings (URIs, DNS names): escape raw HTML before rendering.
            # ('<' is enough to stop tags; '>' is kept so Markdown blockquotes still work.)
            body = markdown.markdown(text.replace("&", "&amp;").replace("<", "&lt;"),
                                     extensions=["tables", "fenced_code", "sane_lists"])
            body = body.replace("&amp;amp;", "&amp;").replace("&amp;lt;", "&lt;")
        elif p.suffix == ".csv":
            rows = list(csv.reader(text.splitlines()))[:1000]
            body = "<table>" + "".join(
                "<tr>" + "".join((f"<th>{html.escape(c)}</th>" if i == 0 else f"<td>{html.escape(c)}</td>") for c in r)
                + "</tr>" for i, r in enumerate(rows)) + "</table>"
        else:
            body = f"<pre>{html.escape(text[:2_000_000])}</pre>"
        page = (f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>{html.escape(p.name)}</title>"
                f"<style>{DOC_CSS}</style></head><body>{body}</body></html>")
        r = Response(page, mimetype="text/html")
        r.headers["Content-Security-Policy"] = "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:"
        return r

    # ------------------------------------------------------------------ Case Library
    @app.route("/api/cases")
    def cases():
        ready = all(f in cache["cases"] for f in CD.CASES)
        ov = CD.overview(cache["cases"]) if ready else []
        matrix = []
        if ready:
            for f in CD.CASES:
                matrix.append(dict(folder=f, verdicts=[next(x["verdict"] for x in cache["cases"][f]["cases"]
                                                            if x["key"] == c["key"]) for c in A.CASE_DEFS]))
        return jsonify(ready=ready, building=cache["building"], error=cache["error"], overview=ov, matrix=matrix,
                       docs=CD.project_docs(), report="output/cases/CASES_REPORT.md"
                       if (CD.OUT / "CASES_REPORT.md").exists() else None)

    @app.route("/api/cases/<folder>")
    def case(folder):
        if folder not in CD.CASES:
            abort(404)
        res = cache["cases"].get(folder) or CD.load_or_analyze(folder)
        cache["cases"][folder] = res
        bdir = CD.bundle_dir(folder)
        files = sorted(p.name for p in bdir.iterdir() if p.is_file()) if bdir.exists() else []
        return jsonify(result=res, artifacts=CD.artifacts(folder),
                       reports=dict(dir=str(bdir.relative_to(ROOT)), files=files))

    @app.route("/api/cases/regenerate", methods=["POST"])
    def regenerate():
        if cache["building"]:
            return jsonify(ok=False, error="already rebuilding"), 409
        threading.Thread(target=warm_cases, kwargs=dict(force=True), daemon=True).start()
        return jsonify(ok=True)

    # ------------------------------------------------------------------ Real-Time
    @app.route("/api/live/state")
    def live_state():
        return jsonify(live.state())

    @app.route("/api/live/stream")
    def live_stream():
        def gen():
            while True:
                yield f"data: {json.dumps(live.state(), default=str)}\n\n"
                time.sleep(1)
        return Response(gen(), mimetype="text/event-stream", headers={"Cache-Control": "no-cache"})

    @app.route("/api/live/start", methods=["POST"])
    def live_start():
        body = request.get_json(force=True, silent=True) or {}
        try:
            return jsonify(ok=True, **live.start(body.get("kind", "live"), body))
        except RuntimeError as e:
            return jsonify(ok=False, error=str(e)), 400

    @app.route("/api/live/stop", methods=["POST"])
    def live_stop():
        return jsonify(live.stop())

    @app.route("/api/live/simulate", methods=["POST"])
    def live_sim():
        body = request.get_json(force=True, silent=True) or {}
        try:
            return jsonify(live.simulate(body.get("scenarios") or [], float(body.get("pause", 3))))
        except RuntimeError as e:
            return jsonify(ok=False, error=str(e)), 400

    @app.route("/api/live/history")
    def live_history():
        return jsonify(live.history())

    @app.route("/api/live/result")
    def live_result():
        d = request.args.get("dir", "")
        p = safe_path(f"{d}/report/summary.json") if d else None
        if not p:
            abort(404)
        files = sorted(x.name for x in p.parent.iterdir() if x.is_file())
        return jsonify(result=json.loads(p.read_text()), reports=dict(dir=str(p.parent.relative_to(ROOT)), files=files))

    # ------------------------------------------------------------------ PCAP Analysis
    @app.route("/api/pcap/upload", methods=["POST"])
    def upload():
        f = request.files.get("pcap")
        if not f:
            return jsonify(ok=False, error="no file"), 400
        try:
            j = jobs.submit(f.stream, f.filename or "upload.pcap", request.form.get("provenance", ""),
                            request.form.get("zeek", "1") == "1")
        except ValueError as e:
            return jsonify(ok=False, error=str(e)), 400
        return jsonify(ok=True, job=j)

    @app.route("/api/pcap/jobs")
    def job_list():
        return jsonify(jobs.list())

    @app.route("/api/pcap/jobs/<jid>")
    def job(jid):
        j = jobs.get(jid)
        if not j:
            abort(404)
        res = jobs.result(jid)
        return jsonify(job=j, result=res, reports=dict(dir=j.get("report_dir"), files=j.get("files", [])))

    return app


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=int(os.environ.get("WEB_PORT", 5000)))
    ap.add_argument("--open", action="store_true", help="open the dashboard in a browser")
    args = ap.parse_args()
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    app = create_app(args.port)
    url = f"http://{args.host}:{args.port}"
    print(f"\033[92mProject 09 forensic dashboard\033[0m  {url}")
    print("Modes: Case Library · Real-Time · PCAP Analysis.  Reports: output/{cases,realtime,pcap}/  Ctrl-C to quit.")
    if args.open:
        threading.Timer(1.5, lambda: webbrowser.open(url)).start()
    app.run(host=args.host, port=args.port, threaded=True, use_reloader=False)


if __name__ == "__main__":
    main()
