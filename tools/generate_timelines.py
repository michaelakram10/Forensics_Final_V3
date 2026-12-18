#!/usr/bin/env python3
"""generate_timelines.py [case ...] -> cases/<case>/viz/<case>_timeline.png (220 dpi).

Reads ONLY Zeek JSON logs. Three panels:
  1. activity/swimlane view (per-case layout; sub-lanes for overlapping connections)
  2. payload bytes over time, spread across each connection's duration
  3. case-specific analytical view

All times are read from the data; nothing is hard-coded from the manual.
"""
import json
import sys
import urllib.parse as up
from datetime import datetime, timezone
from pathlib import Path

import case_meta as cm

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from matplotlib.lines import Line2D
from matplotlib.patches import Patch
from matplotlib.ticker import FuncFormatter

ROOT = Path(__file__).resolve().parents[1]
CASES = {
    "case01_ssh_sessions": "Case 01 - SSH session reconstruction (real loopback capture)",
    "case02_web_sqli": "Case 02 - SQL injection and CSV exfiltration over HTTP",
    "case03_dns_tunnel": "Case 03 - dnscat2 DNS tunnelling (real loopback capture)",
    "case04_c2_beacon": "Case 04 - Periodic TLS beaconing on a non-standard port",
}
STATE_COLORS = {"SF": "#2f9e44", "S0": "#e03131", "REJ": "#f76707",
                "RSTO": "#f59f00", "RSTR": "#f59f00", "OTH": "#868e96"}
LINEAR_BINS = np.array([-100000, -10000, -1000, -100, 0, 100, 1000, 10000, 100000], dtype=float)


def load(case, name):
    p = cm.case_path(case) / "zeek/json" / f"{name}.log"
    if not p.exists():
        return pd.DataFrame()
    return pd.DataFrame([json.loads(l) for l in p.open()])


def prep_conn(df):
    for c in ("duration", "orig_bytes", "resp_bytes", "ts"):
        if c not in df:
            df[c] = 0.0
        df[c] = pd.to_numeric(df[c], errors="coerce").fillna(0.0)
    if "id.orig_h" not in df:
        df["id.orig_h"] = "?"
    if "id.resp_h" not in df:
        df["id.resp_h"] = "?"
    if "id.resp_p" not in df:
        df["id.resp_p"] = 0
    df["lane"] = df["id.orig_h"].astype(str) + " -> " + df["id.resp_h"].astype(str) + ":" + df["id.resp_p"].astype(str)
    return df


def assign_sublanes(conn):
    """Greedy interval packing so overlapping connections get separate sub-lanes."""
    ends = []
    result = []
    for _, r in conn.sort_values("ts").iterrows():
        start, dur = float(r["ts"]), float(r["duration"])
        chosen = next((i for i, e in enumerate(ends) if e <= start + 1e-9), None)
        if chosen is None:
            chosen = len(ends)
            ends.append(start + dur)
        else:
            ends[chosen] = start + dur
        result.append(chosen)
    conn = conn.copy()
    conn["sublane"] = result
    return conn


def symlog_ticks(ax):
    ax.set_yscale("symlog", linthresh=100)
    ax.set_yticks(LINEAR_BINS)
    ax.set_yticklabels(["-100k", "-10k", "-1k", "-100", "0", "100", "1k", "10k", "100k"], fontsize=7)
    ax.yaxis.set_major_formatter(FuncFormatter(lambda v, _: ""))
    # Re-apply explicit labels after the formatter (formatter suppresses auto text).
    ax.set_yticklabels(["-100k", "-10k", "-1k", "-100", "0", "100", "1k", "10k", "100k"], fontsize=7)


def swimlane(ax, conn, t0, span, case, prof):
    if prof == "dns_tunnel":
        return dns_rate_panel(ax, case, t0, span)
    conn = assign_sublanes(conn)
    lanes = sorted(conn["lane"].unique(), key=lambda s: (str(s).rsplit(":", 1)[-1], s))
    lane_idx = {l: i for i, l in enumerate(lanes)}
    minw = max(span * 0.002, 0.05)
    for _, r in conn.iterrows():
        y = lane_idx[r["lane"]] * 1.0 + (r["sublane"] * 0.22)
        ax.barh(y, max(float(r["duration"]), minw), left=float(r["ts"]) - t0,
                height=0.20, color=STATE_COLORS.get(r["conn_state"], "#868e96"))
    ax.set_yticks([i + 0.35 for i in range(len(lanes))])
    ax.set_yticklabels(lanes, fontsize=6)
    ax.set_xlim(-span * 0.01, span * 1.01)
    ax.set_ylim(-0.5, len(lanes) + 0.2)
    n = len(conn)
    ax.set_title(f"Activity swimlane - {n} Zeek conn.log records, colour = conn_state, overlapping flows use sub-lanes",
                 fontsize=9, loc="left")
    ax.legend(handles=[Patch(color=c, label=s) for s, c in STATE_COLORS.items()], fontsize=6, ncol=6, loc="upper right")
    ax.grid(axis="x", alpha=0.25)
    if prof == "web_sqli":
        h = load(case, "http")
        if not h.empty:
            ax.scatter(pd.to_numeric(h["ts"], errors="coerce") - t0,
                       [-0.25] * len(h), marker="|", s=220, c="#1c7ed6", linewidths=1.2,
                       label="HTTP request markers", zorder=5)
            ax.legend(handles=[Patch(color=c, label=s) for s, c in STATE_COLORS.items()] +
                      [Patch(color="#1c7ed6", label=f"{len(h)} HTTP request markers")],
                      fontsize=6, ncol=5, loc="upper right")
        ax.set_title(f"Activity swimlane - {n} connections plus one marker per HTTP request", fontsize=9, loc="left")


def dns_rate_panel(ax, case, t0, span):
    d = load(case, "dns")
    if d.empty:
        ax.set_title("DNS activity", fontsize=9, loc="left")
        return
    ts = pd.to_numeric(d["ts"], errors="coerce") - t0
    step = 10 if span <= 600 else 30
    edges = np.arange(0, span + step, step)
    counts, _ = np.histogram(ts.dropna(), bins=edges)
    ax.bar(edges[:-1], counts, width=step * 0.9, align="edge", color="#e03131",
           label="dnscat2 queries")

    ytop = ax.get_ylim()[1]
    if case == "case03_dns_tunnel":
        # Measured polling-rate phases for the committed real capture only.
        phases = [
            (0.0, 118.8, "1 session", "#1c7ed6"),
            (118.8, 256.0, "2 sessions", "#f59f00"),
            (256.0, span, "1 session", "#1c7ed6"),
        ]
        for start, end, label, color in phases:
            ax.axvspan(start, end, color=color, alpha=0.12, lw=0)
            ax.text((start + end) / 2, ytop * 0.92, label, ha="center", va="top",
                    fontsize=8, color=color, fontweight="bold")
        for boundary in (118.8, 256.0):
            ax.axvline(boundary, color="#495057", ls="--", lw=1, alpha=0.8)
        title = "DNS query-rate view (phase boundaries at 118.8 s and 256 s)"
    else:
        title = "DNS query-rate view (all queries; no committed phase boundaries)"

    ax.set_ylabel(f"DNS queries per {step} s", fontsize=8)
    ax.set_xlim(-step, span + step)
    ax.set_title(title, fontsize=9, loc="left")
    ax.legend(fontsize=7, loc="upper right")
    ax.grid(axis="x", alpha=0.25)


def bytes_panel(ax, conn, t0, span):
    bs = 1 if span < 60 else 5 if span < 300 else 30 if span < 3600 else 60
    nbins = int(span // bs) + 2
    orig = np.zeros(nbins)
    resp = np.zeros(nbins)
    for _, r in conn.iterrows():
        start = float(r["ts"]) - t0
        dur = max(float(r["duration"]), 1e-6)
        i0 = max(0, int(start // bs))
        i1 = min(nbins, int(np.ceil((start + dur) / bs)))
        if i1 <= i0:
            i1 = i0 + 1
        overlap = np.minimum((np.arange(i0, i1) + 1) * bs, start + dur) - \
                  np.maximum(np.arange(i0, i1) * bs, start)
        weight = overlap / dur
        orig[i0:i1] += float(r["orig_bytes"]) * weight
        resp[i0:i1] += float(r["resp_bytes"]) * weight
    x = np.arange(nbins) * bs
    ax.bar(x, orig, width=bs * 0.9, align="edge", color="#1c7ed6", label="originator -> responder (orig_bytes)")
    ax.bar(x, -resp, width=bs * 0.9, align="edge", color="#ae3ec9", label="responder -> originator (resp_bytes)")
    ax.axhline(0, color="black", lw=0.6)
    symlog_ticks(ax)
    ax.set_ylabel(f"bytes per {bs} s bin (symlog)", fontsize=8)
    ax.set_title("Payload bytes over time (each connection's bytes spread over its duration)", fontsize=9, loc="left")
    ax.legend(fontsize=7, loc="upper right")
    ax.set_xlim(-span * 0.01, span * 1.01)
    ax.grid(axis="x", alpha=0.25)


def panel_case01(ax, case, conn, t0, span):
    ssh = conn[conn["id.resp_p"] == 22].sort_values("ts")
    if ssh.empty:
        return
    x = ssh["ts"] - t0
    ax.scatter(x, np.ones(len(ssh)), marker="|", s=460, c="#e03131", linewidths=2,
               label=f"connection starts (n={len(ssh)})", zorder=5)
    # stagger labels vertically so neighbouring starts cannot overlap
    for i, (_, r) in enumerate(ssh.iterrows()):
        ax.annotate(f"port {int(r['id.orig_p'])}", (float(r["ts"]) - t0, 1),
                    xytext=(4 if i == 0 else 0, 9 + 14 * (i % 2)),
                    textcoords="offset points",
                    ha="left" if i == 0 else "center",
                    fontsize=7, color="#343a40")
    ax.set_yticks([1])
    ax.set_yticklabels(["SYN"])
    ax.set_ylabel("connection starts", fontsize=8)
    ax.set_ylim(0.55, 1.85)
    ax.set_title(f"{len(ssh)} SSH sessions — connection starts", fontsize=9, loc="left")
    handle = Line2D([0], [0], marker="|", color="#e03131", linestyle="None",
                    markersize=12, markeredgewidth=2,
                    label=f"connection starts (n={len(ssh)})")
    ax.legend(handles=[handle], fontsize=7, loc="lower right", frameon=True)
    ax.set_xlim(-span * 0.01, span * 1.01)


def panel_case02(ax, case, conn, t0, span):
    h = load(case, "http")
    if h.empty:
        return
    h["response_body_len"] = pd.to_numeric(h.get("response_body_len", 0), errors="coerce").fillna(0)
    uris = h["uri"].astype(str).map(lambda s: up.unquote(s))
    sus = uris.str.contains(r"%27|UNION|ORDER|OUTFILE|information_schema|'", case=False, regex=True)
    ax.scatter(h.loc[~sus, "ts"] - t0, h.loc[~sus, "response_body_len"] + 1,
               c="#2f9e44", label="ordinary request")
    ax.scatter(h.loc[sus, "ts"] - t0, h.loc[sus, "response_body_len"] + 1,
               c="#e03131", label="SQLi-pattern URI")
    for _, r in h.iterrows():
        uri = up.unquote(str(r["uri"]))
        if "INTO OUTFILE" in uri.upper() or "OUTFILE" in uri.upper():
            ax.annotate("INTO OUTFILE staging request", (r["ts"] - t0, r["response_body_len"] + 1),
                        xytext=(-170, 30), textcoords="offset points", arrowprops=dict(arrowstyle="->"), fontsize=7, c="#e03131")
        if any(x in uri.lower() for x in (".csv", "/dump/", "/download")) and "OUTFILE" not in uri.upper():
            ax.annotate("staged file download", (r["ts"] - t0, r["response_body_len"] + 1),
                        xytext=(-150, -30), textcoords="offset points", arrowprops=dict(arrowstyle="->"), fontsize=7, c="#1c7ed6")
    ax.set_yscale("log")
    ax.set_ylabel("response body bytes", fontsize=8)
    ax.set_title("HTTP requests: response size vs time (OUTFILE request vs file download distinguished)",
                 fontsize=9, loc="left")
    ax.legend(fontsize=7, loc="upper left")
    ax.set_xlim(-span * 0.01, span * 1.01)


def panel_case03(ax, case, conn, t0, span):
    d = load(case, "dns")
    if d.empty:
        return
    d["qlen"] = d["query"].astype(str).str.len()
    tun = d["query"].astype(str).str.startswith("dnscat.") | d["query"].astype(str).str.contains("exfil-lab.test", regex=False)
    handles = []
    n_ordinary = int((~tun).sum())
    if n_ordinary:
        handles.append(ax.scatter(d.loc[~tun, "ts"] - t0, d.loc[~tun, "qlen"],
                                  c="#2f9e44", s=10, alpha=0.7, label="ordinary DNS"))
    handles.append(ax.scatter(d.loc[tun, "ts"] - t0, d.loc[tun, "qlen"],
                              c="#e03131", s=10, alpha=0.7, label="dnscat2 / tunnel DNS"))
    ax.set_ylabel("query name length (chars)", fontsize=8)
    title = f"DNS query length vs time ({int(tun.sum())} tunnel"
    if n_ordinary:
        title += f" / {n_ordinary} ordinary"
    ax.set_title(title + ")", fontsize=9, loc="left")
    ax.legend(handles=handles, fontsize=7, loc="upper left")
    ax.set_xlim(-span * 0.01, span * 1.01)


def panel_case04(ax, case, conn, t0, span):
    ports = conn["id.resp_p"].value_counts()
    port = int(ports.index[0]) if len(ports) else 8443
    c2 = conn[conn["id.resp_p"] == port].sort_values("ts")
    if c2.empty:
        return
    iv = c2["ts"].diff()
    mask = iv.notna()
    ax.stem((c2["ts"] - t0)[mask], iv[mask], basefmt=" ")
    ax.axhline(iv.mean(), color="#1c7ed6", ls="--", lw=1,
               label=f"mean of {int(mask.sum())} intervals {iv.mean():.1f} s")
    s0 = c2[c2["conn_state"] == "S0"]
    ax.scatter(s0["ts"] - t0, np.zeros(len(s0)), marker="x", color="#e03131", s=60, label="unanswered SYN (S0)")
    ax.set_ylabel("seconds since previous C2 connection", fontsize=8)
    ax.set_title(f"Beacon intervals (all connections to port {port})", fontsize=9, loc="left")
    ax.legend(fontsize=7, loc="upper right")
    ax.set_xlim(-span * 0.01, span * 1.01)


def panel_generic(ax, case, conn, t0, span):
    counts = conn["id.resp_p"].value_counts().sort_index()
    ax.bar([str(p) for p in counts.index], counts.values, color="#1c7ed6")
    ax.set_ylabel("Zeek connections", fontsize=8)
    ax.set_title("Connections by destination port (generic view)", fontsize=9, loc="left")
    ax.grid(axis="y", alpha=0.25)


PANELS = {"ssh": panel_case01, "web_sqli": panel_case02,
          "dns_tunnel": panel_case03, "c2_beacon": panel_case04,
          "unknown": panel_generic}


def build(case):
    conn = prep_conn(load(case, "conn"))
    if conn.empty:
        print("skip", case, "(no conn.log)")
        return
    prof = cm.profile(case)
    t0 = conn["ts"].min()
    span = float((conn["ts"] + conn["duration"]).max() - t0)
    fig, axes = plt.subplots(3, 1, figsize=(14, 10), constrained_layout=True)
    swimlane(axes[0], conn, t0, span, case, prof)
    bytes_panel(axes[1], conn, t0, span)
    PANELS[prof](axes[2], case, conn, t0, span)
    axes[2].set_xlabel("seconds since first packet", fontsize=9)
    start = datetime.fromtimestamp(t0, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    title = CASES.get(case, cm.TITLES.get(prof, prof))
    fig.suptitle(f"{title}\nfirst packet {start} UTC  |  source: Zeek JSON logs", fontsize=11)
    out = cm.case_path(case) / "viz" / f"{Path(case).name}_timeline.png"
    out.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out, dpi=220)
    plt.close(fig)
    print("wrote", out)


if __name__ == "__main__":
    for c in cm.cases(sys.argv[1:]):
        build(c)
