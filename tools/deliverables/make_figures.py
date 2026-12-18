#!/usr/bin/env python3
"""Figures for the professional report and slide deck (report/figures/pro/*.png).

  python3 tools/deliverables/make_figures.py

Inputs: report/confidence_matrix.md counts (embedded below, verified against the
matrix), report/realtime_demo/alerts.jsonl and attack_sim_console.log.
"""
import json
import re
from datetime import datetime, timezone
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyBboxPatch  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "report" / "figures" / "pro"
OUT.mkdir(parents=True, exist_ok=True)

INK, INK2, GRID, SURF = "#191919", "#666666", "#e7e7e7", "#ffffff"
RAMP = {"Certain": "#0f4a96", "Likely": "#257de0", "Inferred": "#84b9f3"}   # ordinal blue, dark = strongest
STATUS = {"critical": "#dc3c3d", "high": "#f18a59", "medium": "#fbb315", "low": "#338ced"}
MARK = {"critical": "h", "high": "^", "medium": "D", "low": "o"}
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "axes.edgecolor": GRID,
                     "axes.labelcolor": INK2, "xtick.color": INK2, "ytick.color": INK2,
                     "text.color": INK, "axes.titleweight": "bold", "axes.titlesize": 12})


def confidence():
    txt = (ROOT / "report" / "confidence_matrix.md").read_text()
    rows = re.findall(r"\| (0\d) \((real|synthetic)\) \| (\d+) \| (\d+) \| (\d+) \| (\d+) \|", txt)
    names = {"01": "Case 01 · SSH sessions (real)", "02": "Case 02 · SQLi + exfiltration (synthetic)",
             "03": "Case 03 · dnscat2 DNS tunnel (real)", "04": "Case 04 · TLS C2 beaconing (synthetic)"}
    fig, ax = plt.subplots(figsize=(9, 3.6), dpi=220)
    labels = []
    for i, (cid, _prov, c, l, inf, tot) in enumerate(reversed(rows)):
        left = 0
        for lvl, v in (("Certain", int(c)), ("Likely", int(l)), ("Inferred", int(inf))):
            if v:
                ax.barh(i, v, left=left, color=RAMP[lvl], height=0.56, edgecolor=SURF, linewidth=2)
                ax.text(left + v / 2, i, str(v), ha="center", va="center", fontsize=9.5, fontweight="bold",
                        color="#ffffff" if lvl != "Inferred" else INK)
            left += v
        ax.text(left + 0.25, i, f"{tot} findings", va="center", fontsize=9, color=INK2)
        labels.append(names[cid])
    ax.set_yticks(range(len(labels)), labels)
    ax.set_xlim(0, 13.5)
    ax.set_xlabel("Number of findings")
    ax.grid(axis="x", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    for s in ("top", "right", "left"):
        ax.spines[s].set_visible(False)
    ax.tick_params(axis="y", length=0)
    handles = [plt.Rectangle((0, 0), 1, 1, color=RAMP[k]) for k in RAMP]
    ax.legend(handles, [f"{k}" for k in RAMP], ncol=3, frameon=False, loc="upper center",
              bbox_to_anchor=(0.42, 1.17))
    fig.suptitle("41 findings, one confidence rating each (21 Certain · 15 Likely · 5 Inferred)",
                 x=0.01, ha="left", fontweight="bold", fontsize=12)
    fig.tight_layout()
    fig.savefig(OUT / "fig_confidence.png", facecolor=SURF)
    plt.close(fig)


def live_timeline():
    demo = ROOT / "report" / "realtime_demo"
    alerts = [json.loads(l) for l in (demo / "alerts.jsonl").open()]
    sim = (demo / "attack_sim_console.log").read_text().splitlines()
    day = datetime.fromtimestamp(alerts[0]["first_seen"], timezone.utc).date()
    # The simulator logs UTC (HH:MM:SSZ).
    phases = []
    for line in sim:
        m = re.match(r"\[sim (\d\d):(\d\d):(\d\d)Z\] (\w+)", line)
        if m:
            h, mi, s = int(m[1]), int(m[2]), int(m[3])
            t = datetime(day.year, day.month, day.day, h, mi, s, tzinfo=timezone.utc).timestamp()
            phases.append((m[4], t))
    t0 = phases[0][1]
    starts = [(n, t) for n, t in phases if n != "ssh" or True]
    # collapse duplicate 'ssh' lines (start + success)
    seen, scen = set(), []
    for n, t in starts:
        if n not in seen:
            seen.add(n)
            scen.append((n, t))
    order = ["NET-001", "SSH-003", "SSH-001", "SSH-002", "WEB-005", "WEB-002", "WEB-001", "WEB-003", "WEB-004",
             "DNS-001", "DNS-002", "C2-001", "C2-002", "C2-003"]
    fig, ax = plt.subplots(figsize=(10, 5.2), dpi=220)
    names = {"benign": "Benign", "scan": "Port scan", "ssh": "SSH brute force", "sqli": "SQL injection",
             "dns": "DNS tunnel", "beacon": "C2 beacon"}
    for i, (n, t) in enumerate(scen):
        if n == "done":
            continue
        end = scen[i + 1][1] if i + 1 < len(scen) else t + 5
        ax.axvspan(t - t0, end - t0, color="#f3f3f3" if i % 2 else "#fafafa", zorder=0)
        ax.text((t - t0 + end - t0) / 2, len(order) - 0.2, names.get(n, n), ha="center", va="bottom",
                fontsize=8.5, color=INK2)
    for a in alerts:
        y = len(order) - 1 - order.index(a["rule"])
        x = a["first_seen"] - t0
        ax.scatter(x, y, s=70, marker=MARK[a["severity"]], color=STATUS[a["severity"]], edgecolor=SURF,
                   linewidth=1.5, zorder=3)
    ax.set_yticks(range(len(order)), list(reversed(order)), fontfamily="DejaVu Sans Mono", fontsize=8.5)
    ax.set_ylim(-0.7, len(order) + 0.5)
    ax.set_xlim(0, (scen[-1][1] - t0) + 1)
    ax.set_xlabel("Seconds since the live demo started (packet time)")
    ax.grid(axis="x", color=GRID, linewidth=0.8)
    for s in ("top", "right", "left"):
        ax.spines[s].set_visible(False)
    ax.tick_params(axis="y", length=0)
    hs = [plt.Line2D([], [], marker=MARK[k], color=STATUS[k], linestyle="", markersize=8,
                     markeredgecolor=SURF) for k in STATUS]
    ax.legend(hs, [k.capitalize() for k in STATUS], ncol=4, frameon=False, loc="upper left",
              bbox_to_anchor=(0, 1.13), title=None)
    ax.set_title("Live loopback demo: each attack is detected while it is still running", loc="left", pad=34)
    fig.tight_layout()
    fig.savefig(OUT / "fig_live_timeline.png", facecolor=SURF)
    plt.close(fig)
    # latency table for the report
    rows = []
    for n, t in scen:
        if n in ("done", "benign"):
            continue
        prefix = {"scan": "NET", "ssh": "SSH", "sqli": "WEB", "dns": "DNS", "beacon": "C2"}[n]
        mine = [a for a in alerts if a["rule"].startswith(prefix)]
        first = min(mine, key=lambda a: a["first_seen"])
        proc = max(a["detected_wall"] - a["first_seen"] for a in mine)
        rows.append(dict(scenario=names[n], first_rule=first["rule"], to_first=round(first["first_seen"] - t, 1),
                         alerts=len(mine), max_proc_ms=round(proc * 1000)))
    (OUT / "live_latency.json").write_text(json.dumps(rows, indent=2))
    return rows


def architecture():
    fig, ax = plt.subplots(figsize=(11, 4.6), dpi=220)
    ax.set_xlim(0, 110)
    ax.set_ylim(0, 46)
    ax.axis("off")

    def box(x, y, w, h, title, sub, fc="#ffffff", ec="#257de0"):
        ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.4,rounding_size=1.6", fc=fc, ec=ec,
                                    lw=1.6))
        ax.text(x + w / 2, y + h - 2.6, title, ha="center", va="top", fontsize=9.5, fontweight="bold")
        ax.text(x + w / 2, y + h - 6.3, sub, ha="center", va="top", fontsize=7.6, color=INK2, linespacing=1.35)

    def arrow(x1, y1, x2, y2, label=""):
        ax.annotate("", (x2, y2), (x1, y1), arrowprops=dict(arrowstyle="-|>", color=INK2, lw=1.3))
        if label:
            ax.text((x1 + x2) / 2, (y1 + y2) / 2 + 1.2, label, ha="center", fontsize=7, color=INK2)

    ax.text(2, 44, "REAL-TIME PATH (seconds)", fontsize=8, fontweight="bold", color="#1757ac")
    ax.text(109, 16.2, "OFFLINE FORENSIC PATH (minutes, court-grade)", fontsize=8, fontweight="bold", color="#1757ac",
            ha="right")
    box(1, 25, 17, 16, "Network interface", "lo / eth0\nlive packets\nor pcap replay", fc="#f4f8fe")
    box(25, 31, 18, 11, "tshark -l", "streaming dissector\n31 fields per packet")
    box(25, 20.5, 18, 9, "dumpcap ring buffer", "60 s segments\nSHA-256 + chmod 444", ec="#0f4a96")
    box(50, 31, 20, 11, "Detection engine", "14 rules · packet-time\nalert folding · ATT&CK")
    box(77, 31, 15, 11, "Web dashboard", "Flask + SSE\n1 s refresh")
    box(95, 31, 14, 11, "Incident report", "Markdown · CSV\nJSON · custody")
    box(50, 20.5, 20, 9, "Session evidence", "merged pcap · custody log", ec="#0f4a96")
    arrow(18, 36, 25, 36.5)
    arrow(18, 29, 25, 25)
    arrow(43, 36.5, 50, 36.5, "packets")
    arrow(70, 36.5, 77, 36.5, "alerts")
    arrow(92, 36.5, 95, 36.5)
    arrow(43, 25, 50, 25, "seal")
    box(1, 2, 19, 12, "Sealed pcap", "SHA-256 sidecar\nread-only", ec="#0f4a96")
    box(25, 2, 18, 12, "Zeek 9.0.1", "conn / ssh / http /\ndns / ssl / files logs")
    box(48, 2, 18, 12, "tshark + tcpdump", "independent second\nmeasurement")
    box(71, 2, 16, 12, "Reconcile", "flows · packets\nIP bytes · Δ = 0")
    box(92, 2, 17, 12, "Rated findings", "Certain / Likely /\nInferred + report")
    arrow(20, 8, 25, 8)
    arrow(43, 8, 48, 8)
    arrow(66, 8, 71, 8)
    arrow(87, 8, 92, 8)
    arrow(60, 20.5, 12, 14.5, "analyze_pcap.py")
    fig.tight_layout()
    fig.savefig(OUT / "fig_architecture.png", facecolor=SURF)
    plt.close(fig)


if __name__ == "__main__":
    confidence()
    rows = live_timeline()
    architecture()
    for r in rows:
        print(r)
    print("figures written to", OUT.relative_to(ROOT))
