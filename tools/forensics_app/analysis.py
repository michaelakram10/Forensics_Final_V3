"""PCAP analysis core shared by all three dashboard modes.

``analyze(pcap)`` streams a capture through tshark exactly like the real-time
monitor does (same field list, same parser, same detection engine), and builds a
complete, JSON-serialisable forensic profile:

  * traffic summary, protocol mix, top talkers, hosts, services, time series
  * reconstructed flows (TCP by stream, UDP/other by 5-tuple)
  * case-specific views: SSH sessions, HTTP requests, DNS queries, TLS/beaconing
  * the real-time engine's alerts (MITRE ATT&CK mapped)
  * a classification of the traffic against the project's four case types
  * confidence-rated findings (Certain / Likely / Inferred, see report/methodology.md)
  * a key-event timeline

Nothing here writes files; see ``reports.py`` for the Markdown/CSV bundle.
"""
from __future__ import annotations

import hashlib
import math
import re
import shutil
import statistics as st
import subprocess
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote_plus

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "tools" / "realtime"))
from detectors import (  # noqa: E402
    EXFIL_CTYPE_RE, EXFIL_URI_RE, OUTFILE_RE, SCANNER_UA_RE, SCRIPTED_SSH_RE, SEVERITY_ORDER,
    SQLI_RE, SSH_PORTS, Engine, shannon,
)
from monitor import parse_line, tshark_cmd  # noqa: E402

SCHEMA = 3
QTYPES = {"1": "A", "2": "NS", "5": "CNAME", "6": "SOA", "10": "NULL", "12": "PTR", "15": "MX",
          "16": "TXT", "28": "AAAA", "33": "SRV", "65": "HTTPS", "255": "ANY"}
SEV_WEIGHT = {"critical": 45, "high": 30, "medium": 15, "low": 6, "info": 1}

# The four project cases. ``rules`` are the real-time engine rules that belong to each.
CASE_DEFS = [
    dict(id="case01", key="ssh", folder="case01_ssh_sessions",
         title="SSH sessions / brute force", short="SSH brute force",
         mitre="T1110.001", rules=["SSH-001", "SSH-002", "SSH-003"]),
    dict(id="case02", key="web_sqli", folder="case02_web_sqli",
         title="Web SQL injection & CSV exfiltration", short="SQLi + exfil",
         mitre="T1190, T1074.001, T1048.003", rules=["WEB-001", "WEB-002", "WEB-003", "WEB-004", "WEB-005"]),
    dict(id="case03", key="dns_tunnel", folder="case03_dns_tunnel",
         title="DNS tunnelling (dnscat2)", short="DNS tunnel",
         mitre="T1071.004, T1572, T1048", rules=["DNS-001", "DNS-002"]),
    dict(id="case04", key="c2_beacon", folder="case04_c2_beacon",
         title="C2 beaconing & large upload", short="C2 beacon",
         mitre="T1071.001, T1571, T1041", rules=["C2-001", "C2-002", "C2-003"]),
]
EXTRA_RULES = {"NET-001": "TCP port scan"}


# =================================================================== helpers

def utc(ts: float | None, ms=True) -> str:
    if ts is None:
        return ""
    s = datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")
    return (s[:-3] if ms else s[:-7]) + "Z"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def tools_available() -> dict:
    zeek = shutil.which("zeek") or ("/opt/zeek/bin/zeek" if Path("/opt/zeek/bin/zeek").exists() else None)
    return {t: bool(shutil.which(t)) for t in ("tshark", "dumpcap", "mergecap", "capinfos", "nfdump")} | {
        "zeek": bool(zeek), "zeek_path": zeek or ""}


def _nice_bucket(span: float, target=140) -> float:
    for b in (0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 21600, 86400):
        if span / b <= target:
            return b
    return 86400.0


def _cv_stats(times: list[float]):
    """Interval statistics for one connection group (beacon analysis)."""
    iv = [b - a for a, b in zip(times, times[1:])]
    if not iv:
        return None
    med = st.median(iv)
    mad = st.median([abs(x - med) for x in iv])
    core = [x for x in iv if 0.5 * med <= x <= 1.5 * med] or iv
    mean = st.mean(core)
    cv = st.pstdev(core) / mean if mean else 1.0
    return dict(median=med, mad=mad, mean=mean, cv=cv, intervals=iv, core=len(core))


# =================================================================== analysis

class _Flow:
    __slots__ = ("key", "proto", "app", "client", "cport", "server", "sport", "start", "end", "pkts", "bytes",
                 "c2s", "s2c", "c2s_pkts", "s2c_pkts", "syn", "synack", "fin", "rst", "first_frame")

    def __init__(self, key, p, client, cport, server, sport):
        self.key, self.proto, self.app = key, p.proto, p.app
        self.client, self.cport, self.server, self.sport = client, cport, server, sport
        self.start = self.end = p.ts
        self.pkts = self.bytes = self.c2s = self.s2c = self.c2s_pkts = self.s2c_pkts = 0
        self.syn = self.synack = self.fin = self.rst = False
        self.first_frame = p.frame

    def state(self):
        if self.proto != "tcp":
            return "SF" if self.c2s_pkts and self.s2c_pkts else "S0"
        if self.syn and not self.synack:
            return "REJ" if self.rst else "S0"
        if self.syn and self.synack:
            return "RSTO" if self.rst and not self.fin else ("SF" if self.fin else "S1")
        return "OTH"


def analyze(pcap, progress=None, engine_kwargs=None, label="") -> dict:
    """Analyse one pcap/pcapng. ``progress(stage, packets)`` is called while it runs."""
    pcap = Path(pcap).resolve()
    if not pcap.is_file():
        raise FileNotFoundError(pcap)
    t_start = time.perf_counter()
    prog = progress or (lambda *_: None)
    prog("hashing", 0)
    digest = sha256_file(pcap)
    capinfos = ""
    if shutil.which("capinfos"):
        r = subprocess.run(["capinfos", "-M", str(pcap)], capture_output=True, text=True)
        capinfos = r.stdout.strip()

    alerts_live = []
    eng = Engine(on_alert=lambda a: alerts_live.append(a), **(engine_kwargs or {}))

    packets = 0
    total_bytes = 0
    first_ts = last_ts = None
    proto_pk, proto_by = Counter(), Counter()
    talk_by, talk_pk = Counter(), Counter()
    host_tx, host_rx, host_pk = Counter(), Counter(), Counter()
    services = Counter()
    raw_ts_app = []                     # (ts, app, length) for the time series (downsampled later)
    flows: dict = {}
    tcp_syn_by_group = defaultdict(list)    # (src,dst,dport) -> SYN times
    ssh_sessions = []
    ssh_banners = Counter()
    ssh_banner_roles = {}
    http_reqs = []
    http_pending = defaultdict(list)    # stream -> [request index]
    http_status, http_agents, http_methods, http_hosts = Counter(), Counter(), Counter(), Counter()
    dns_q = 0
    dns_r = 0
    dns_names = Counter()
    dns_qtypes = Counter()
    dns_len = []
    dns_domains = Counter()
    dns_dnscat = 0
    dns_susp = 0
    dns_entropy_sum = 0.0
    dns_samples = []
    dns_pairs = Counter()
    sni_counts = Counter()
    sni_ips = defaultdict(set)
    events = []                          # key events for the analyst timeline

    def ev(ts, src, dst, text, ref):
        events.append(dict(ts=ts, utc=utc(ts), src=src, dst=dst, event=text, ref=ref))

    proc = subprocess.Popen(tshark_cmd(["-r", str(pcap)]), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, bufsize=1 << 16, errors="replace")
    prog("dissecting", 0)
    first_ssh_pair = set()
    first_dnscat = False
    for line in proc.stdout:
        p = parse_line(line)
        if not p:
            continue
        packets += 1
        if packets % 2000 == 0:
            prog("dissecting", packets)
        total_bytes += p.length
        first_ts = p.ts if first_ts is None else min(first_ts, p.ts)
        last_ts = p.ts if last_ts is None else max(last_ts, p.ts)
        app = p.app
        proto_pk[app] += 1
        proto_by[app] += p.length
        raw_ts_app.append((p.ts, app, p.length))
        if p.src:
            talk_by[(p.src, p.dst)] += p.length
            talk_pk[(p.src, p.dst)] += 1
            host_tx[p.src] += p.length
            host_rx[p.dst] += p.length
            host_pk[p.src] += 1
            host_pk[p.dst] += 1
        if p.sport and p.dport:
            services[f"{p.proto}/{min(p.sport, p.dport)}"] += 1

        # ---- flows
        if p.proto == "tcp" and p.stream != "":
            key = ("tcp", p.stream)
        elif p.proto in ("tcp", "udp"):
            a, b = (p.src, p.sport), (p.dst, p.dport)
            key = (p.proto,) + tuple(sorted([a, b]))
        else:
            key = (p.proto,) + tuple(sorted([p.src, p.dst]))
        f = flows.get(key)
        if f is None:
            if p.proto == "tcp" and p.syn and p.ack:          # first seen is SYN-ACK: server sent it
                f = _Flow(key, p, p.dst, p.dport, p.src, p.sport)
            else:
                f = _Flow(key, p, p.src, p.sport, p.dst, p.dport)
            flows[key] = f
        f.end = max(f.end, p.ts)
        f.pkts += 1
        f.bytes += p.length
        if p.src == f.client and (p.sport == f.cport or p.proto not in ("tcp", "udp")):
            f.c2s += p.payload
            f.c2s_pkts += 1
        else:
            f.s2c += p.payload
            f.s2c_pkts += 1
        if f.app in ("TCP", "UDP", "OTHER") and app not in ("TCP", "UDP", "OTHER"):
            f.app = app
        if p.proto == "tcp":
            if p.syn and not p.ack:
                f.syn = True
            if p.syn and p.ack:
                f.synack = True
            f.fin |= p.fin
            f.rst |= p.rst

        # ---- SYN groups (beaconing) and SSH sessions
        if p.proto == "tcp" and p.syn and not p.ack:
            g = tcp_syn_by_group[(p.src, p.dst, p.dport)]
            if not g or p.ts - g[-1] >= 0.5:
                g.append(p.ts)
            if p.dport in SSH_PORTS:
                ssh_sessions.append(dict(ts=p.ts, client=p.src, server=p.dst, port=p.dport, stream=p.stream))
                if (p.src, p.dst) not in first_ssh_pair:
                    first_ssh_pair.add((p.src, p.dst))
                    ev(p.ts, f"{p.src}:{p.sport}", f"{p.dst}:{p.dport}", "First SSH connection (SYN) for this pair",
                       f"frame {p.frame}")
        if p.ssh_banner:
            b = p.ssh_banner.strip()
            ssh_banners[b] += 1
            role = "client" if p.dport in SSH_PORTS else ("server" if p.sport in SSH_PORTS else "unknown")
            ssh_banner_roles[b] = role
            if ssh_banners[b] == 1:
                ev(p.ts, p.src, p.dst, f"SSH {role} banner '{b}'"
                   + (" (scripted / library client)" if role == "client" and SCRIPTED_SSH_RE.search(b) else ""),
                   f"frame {p.frame}")

        # ---- HTTP
        if p.http_method:
            uri = unquote_plus(p.http_uri or "")
            r = dict(ts=p.ts, utc=utc(p.ts), frame=p.frame, src=p.src, dst=f"{p.dst}:{p.dport}",
                     method=p.http_method, uri=uri[:400], host=p.http_host, ua=p.http_ua[:200],
                     form=p.form_keys, code="", ctype="", clen=0,
                     sqli=bool(SQLI_RE.search(uri)), outfile=bool(OUTFILE_RE.search(uri)),
                     scanner=bool(p.http_ua and SCANNER_UA_RE.search(p.http_ua)),
                     creds=bool(p.form_keys and re.search(r"pass|pwd|secret", p.form_keys, re.I)), exfil=False)
            http_reqs.append(r)
            http_pending[p.stream].append(len(http_reqs) - 1)
            http_methods[p.http_method] += 1
            http_agents[p.http_ua or "(none)"] += 1
            if p.http_host:
                http_hosts[p.http_host] += 1
            if r["sqli"] and not any(x["sqli"] for x in http_reqs[:-1]):
                ev(p.ts, p.src, r["dst"], f"First SQL-injection request: {p.http_method} {uri[:90]}",
                   f"frame {p.frame}")
            if r["outfile"]:
                ev(p.ts, p.src, r["dst"], f"SQL INTO OUTFILE staging request: {uri[:90]}", f"frame {p.frame}")
        elif p.http_code:
            http_status[p.http_code] += 1
            q = http_pending.get(p.stream)
            if q:
                r = http_reqs[q.pop(0)]
                r.update(code=p.http_code, ctype=p.http_ctype, clen=p.http_clen)
                if p.http_code.startswith("2") and (EXFIL_URI_RE.search(r["uri"]) or
                                                    EXFIL_CTYPE_RE.search(p.http_ctype or "")):
                    r["exfil"] = True
                    ev(p.ts, p.src, r["src"], f"File download {r['uri'][:70]} -> HTTP {p.http_code} "
                       f"{p.http_ctype} ({p.http_clen:,} B)", f"frame {p.frame}")

        # ---- DNS
        if p.dns_name:
            if p.dns_response:
                dns_r += 1
            else:
                dns_q += 1
                name = p.dns_name.rstrip(".").lower()
                labels = name.split(".")
                dns_names[name] += 1
                dns_qtypes[QTYPES.get(p.dns_type, p.dns_type or "?")] += 1
                dns_len.append(len(name))
                dns_domains[".".join(labels[-2:]) if len(labels) >= 2 else name] += 1
                dns_pairs[(p.src, p.dst)] += 1
                sub = ".".join(labels[:-2]) if len(labels) > 2 else labels[0]
                ent = shannon(sub.replace(".", ""))
                dns_entropy_sum += ent
                longest = max((len(x) for x in labels), default=0)
                susp = len(name) >= 52 or longest >= 30 or (len(sub) >= 20 and ent >= 3.5)
                dns_susp += susp
                if labels[0] == "dnscat":
                    dns_dnscat += 1
                    if not first_dnscat:
                        first_dnscat = True
                        ev(p.ts, p.src, p.dst, f"First dnscat2-tagged query ({len(name)} chars)", f"frame {p.frame}")
                if len(dns_samples) < 400 or susp:
                    dns_samples.append(dict(ts=p.ts, utc=utc(p.ts), frame=p.frame, src=p.src, dst=p.dst,
                                            qtype=QTYPES.get(p.dns_type, p.dns_type), name=name[:255],
                                            length=len(name), entropy=round(ent, 2), suspicious=bool(susp)))
                    if len(dns_samples) > 1500:
                        dns_samples = dns_samples[:400] + dns_samples[-600:]

        # ---- TLS
        if p.sni:
            sni_counts[p.sni] += 1
            if p.dst not in sni_ips[p.sni]:
                sni_ips[p.sni].add(p.dst)
                if len(sni_ips[p.sni]) == 1:
                    ev(p.ts, p.src, f"{p.dst}:{p.dport}", f"TLS ClientHello SNI '{p.sni}'", f"frame {p.frame}")
                else:
                    ev(p.ts, p.src, f"{p.dst}:{p.dport}",
                       f"SNI '{p.sni}' now served from {len(sni_ips[p.sni])} IPs", f"frame {p.frame}")

        eng.process(p)

    proc.wait()
    err = proc.stderr.read()
    if packets == 0:
        raise RuntimeError(f"tshark read no packets from {pcap.name}: {err.strip()[:400]}")
    prog("profiling", packets)

    span = (last_ts - first_ts) if first_ts is not None else 0.0

    # ---------------------------------------------------------- time series
    bucket = _nice_bucket(max(span, 0.001))
    nb = int(span // bucket) + 1
    top_apps = [a for a, _ in proto_pk.most_common(4)]
    series = {a: [0] * nb for a in top_apps}
    other = [0] * nb
    bytes_series = [0] * nb
    for ts, app, ln in raw_ts_app:
        i = min(int((ts - first_ts) // bucket), nb - 1)
        bytes_series[i] += ln
        if app in series:
            series[app][i] += 1
        else:
            other[i] += 1
    if any(other):
        series["Other"] = other
    del raw_ts_app

    # ---------------------------------------------------------- flows
    flow_rows = []
    for i, f in enumerate(sorted(flows.values(), key=lambda f: f.start), 1):
        flow_rows.append(dict(id=i, proto=f.proto, app=f.app, src=f.client, sport=f.cport, dst=f.server,
                              dport=f.sport, start=f.start, start_utc=utc(f.start), end_utc=utc(f.end),
                              duration=round(f.end - f.start, 6), pkts=f.pkts, bytes=f.bytes,
                              c2s=f.c2s, s2c=f.s2c, c2s_pkts=f.c2s_pkts, s2c_pkts=f.s2c_pkts, state=f.state()))
    conn_states = Counter(r["state"] for r in flow_rows)

    # ---------------------------------------------------------- SSH
    ssh_pairs = defaultdict(list)
    for s in ssh_sessions:
        ssh_pairs[(s["client"], s["server"], s["port"])].append(s["ts"])
    stream_flow = {f.key[1]: f for f in flows.values() if f.proto == "tcp"}
    ssh_rows = []
    for s in ssh_sessions:
        f = stream_flow.get(s["stream"])
        ssh_rows.append(dict(ts=s["ts"], utc=utc(s["ts"]), client=s["client"], server=f"{s['server']}:{s['port']}",
                             rel=round(s["ts"] - first_ts, 3), pkts=f.pkts if f else 0,
                             bytes=f.bytes if f else 0, duration=round(f.end - f.start, 3) if f else 0,
                             c2s=f.c2s if f else 0, s2c=f.s2c if f else 0))
    ssh_pair_rows = []
    for (c, s, port), ts in ssh_pairs.items():
        dur = ts[-1] - ts[0]
        ssh_pair_rows.append(dict(client=c, server=f"{s}:{port}", sessions=len(ts), first=utc(ts[0]), last=utc(ts[-1]),
                                  span=round(dur, 1), per_min=round(len(ts) / (dur / 60), 1) if dur > 0 else len(ts)))

    # ---------------------------------------------------------- DNS
    hist_edges = [0, 20, 40, 60, 80, 100, 120, 140, 160, 180, 200, 256]
    len_hist = []
    for lo_, hi_ in zip(hist_edges, hist_edges[1:]):
        len_hist.append(dict(bin=f"{lo_}–{hi_ - 1}", n=sum(1 for x in dns_len if lo_ <= x < hi_)))
    dns_view = dict(queries=dns_q, responses=dns_r, unique=len(dns_names), dnscat=dns_dnscat,
                    suspicious=dns_susp, max_len=max(dns_len, default=0),
                    mean_len=round(st.mean(dns_len), 1) if dns_len else 0,
                    mean_entropy=round(dns_entropy_sum / dns_q, 2) if dns_q else 0,
                    qtypes=dns_qtypes.most_common(10), domains=dns_domains.most_common(12),
                    pairs=[dict(src=a, dst=b, n=n) for (a, b), n in dns_pairs.most_common(8)],
                    len_hist=len_hist,
                    samples=sorted(dns_samples, key=lambda d: (-d["suspicious"], d["ts"]))[:300])

    # ---------------------------------------------------------- TLS / beaconing
    flagged_beacons = set(eng.beacon_dst)
    groups = []
    for (src, dst, dport), ts in tcp_syn_by_group.items():
        if len(ts) < 4:
            continue
        s = _cv_stats(ts)
        if not s:
            continue
        beacon = (src, dst, dport) in flagged_beacons
        groups.append(dict(src=src, dst=dst, dport=dport, n=len(ts), median=round(s["median"], 3),
                           mad=round(s["mad"], 3), cv=round(s["cv"], 3), beacon=beacon,
                           first=utc(ts[0]), last=utc(ts[-1]),
                           points=[[round(t - first_ts, 3), round(iv, 3)] for t, iv in zip(ts[1:], s["intervals"])][:600]))
        if beacon:
            ev(ts[0], src, f"{dst}:{dport}", f"Periodic connections begin (n={len(ts)}, median "
               f"{s['median']:.1f} s, CV {s['cv']:.2f})", "SYN timing")
    groups.sort(key=lambda g: (-g["beacon"], -g["n"]))
    uploads = []
    for f in flows.values():
        if f.proto == "tcp" and f.c2s >= 50_000:
            uploads.append(dict(src=f.client, dst=f"{f.server}:{f.sport}", bytes=f.c2s, s2c=f.s2c,
                                start=utc(f.start), duration=round(f.end - f.start, 2), app=f.app,
                                beacon_endpoint=(f.client, f.server, f.sport) in flagged_beacons))
            if (f.client, f.server, f.sport) in flagged_beacons:
                ev(f.start, f.client, f"{f.server}:{f.sport}",
                   f"Large upload {f.c2s:,} B to beacon endpoint", f"tcp.stream {f.key[1]}")
    uploads.sort(key=lambda u: -u["bytes"])
    tls_view = dict(sni=sni_counts.most_common(15),
                    sni_ips=[dict(sni=k, ips=sorted(v)) for k, v in sorted(sni_ips.items(), key=lambda kv: -len(kv[1]))],
                    groups=groups[:20], uploads=uploads[:20])

    # ---------------------------------------------------------- HTTP
    for r in http_reqs:
        r["rel"] = round(r["ts"] - first_ts, 3)
    http_view = dict(requests=http_reqs[:3000], total=len(http_reqs),
                     sqli=sum(r["sqli"] for r in http_reqs), outfile=sum(r["outfile"] for r in http_reqs),
                     scanner=sum(r["scanner"] for r in http_reqs), creds=sum(r["creds"] for r in http_reqs),
                     exfil=sum(r["exfil"] for r in http_reqs),
                     status=sorted(http_status.items()), methods=http_methods.most_common(),
                     agents=http_agents.most_common(8), hosts=http_hosts.most_common(8))

    # ---------------------------------------------------------- alerts & cases
    alerts = eng.alert_dicts()
    for a in alerts:
        ev(a["first_seen"], a["src"], a["dst"], f"ALERT {a['rule']} {a['title']} ({a['severity']})",
           f"alert #{a['id']}")
    alerts_sorted = sorted(alerts, key=lambda a: (-SEVERITY_ORDER[a["severity"]], a["first_seen"]))
    severity = Counter(a["severity"] for a in alerts)
    ctx = dict(ssh_pairs=ssh_pair_rows, ssh_banners=ssh_banners, ssh_roles=ssh_banner_roles, http=http_view,
               dns=dns_view, tls=tls_view, span=span)
    cases = classify(alerts, ctx)
    findings = build_findings(cases, alerts, ctx, dict(packets=packets, flows=len(flow_rows), span=span))

    if first_ts is not None:
        ev(first_ts, "", "", "First packet in capture", "frame 1")
        ev(last_ts, "", "", "Last packet in capture", f"frame {packets}")
    events.sort(key=lambda e: e["ts"])
    if len(events) > 400:
        events = events[:200] + events[-200:]

    hosts = sorted(set(host_tx) | set(host_rx), key=lambda h: -(host_tx[h] + host_rx[h]))
    return dict(
        schema=SCHEMA, label=label or pcap.stem, generated_utc=utc(time.time(), ms=False),
        engine_seconds=round(time.perf_counter() - t_start, 2),
        source=dict(path=str(pcap), name=pcap.name, sha256=digest, size=pcap.stat().st_size, capinfos=capinfos),
        summary=dict(packets=packets, bytes=total_bytes, first_ts=first_ts, last_ts=last_ts,
                     first_utc=utc(first_ts), last_utc=utc(last_ts), duration=round(span, 3),
                     flows=len(flow_rows), hosts=len(hosts), avg_pps=round(packets / span, 2) if span else packets,
                     avg_bps=round(total_bytes * 8 / span, 1) if span else 0,
                     alerts=len(alerts), conn_states=conn_states.most_common()),
        protocols=[[k, v, proto_by[k]] for k, v in proto_pk.most_common()],
        talkers=[dict(src=s, dst=d, bytes=b, packets=talk_pk[(s, d)]) for (s, d), b in talk_by.most_common(12)],
        hosts=[dict(ip=h, sent=host_tx[h], recv=host_rx[h], packets=host_pk[h]) for h in hosts[:20]],
        services=services.most_common(12),
        timeline=dict(t0=first_ts, bucket=bucket, series=series, bytes=bytes_series),
        flows=flow_rows[:5000], flows_total=len(flow_rows),
        ssh=dict(sessions=ssh_rows[:2000], total=len(ssh_rows), pairs=ssh_pair_rows,
                 banners=[dict(banner=b, n=n, role=ssh_banner_roles.get(b, "")) for b, n in ssh_banners.most_common()]),
        http=http_view, dns=dns_view, tls=tls_view,
        alerts=alerts_sorted, severity={k: severity.get(k, 0) for k in ("critical", "high", "medium", "low", "info")},
        rules_fired=sorted({a["rule"] for a in alerts}),
        cases=cases, findings=findings, events=events,
    )


# =================================================================== classification

def classify(alerts: list, ctx: dict | None = None) -> list:
    """Score the traffic against the four project cases.

    Works with alerts only (real-time view) or with the full analysis context.
    Verdict: Detected (a case rule of medium+ severity fired, or score >= 40),
    Indicators (weaker evidence only) or Not observed.
    """
    ctx = ctx or {}
    by_rule = defaultdict(list)
    for a in alerts:
        by_rule[a["rule"]].append(a)
    out = []
    for c in CASE_DEFS:
        fired = [r for r in c["rules"] if r in by_rule]
        score = sum(max(SEV_WEIGHT[a["severity"]] for a in by_rule[r]) for r in fired)
        ind = []
        if c["key"] == "ssh":
            for p in ctx.get("ssh_pairs", [])[:3]:
                ind.append(f"{p['sessions']} SSH session{'s' if p['sessions'] != 1 else ''} {p['client']} → {p['server']} in {p['span']} s")
            for b, n in (ctx.get("ssh_banners") or Counter()).most_common(3):
                ind.append(f"banner '{b}' ×{n}")
            if not fired and any(p["sessions"] >= 2 for p in ctx.get("ssh_pairs", [])):
                score += 5
        elif c["key"] == "web_sqli":
            h = ctx.get("http") or {}
            if h.get("total"):
                ind.append(f"{h['total']} HTTP requests, {h['sqli']} with SQL-injection syntax, "
                           f"{h['outfile']} INTO OUTFILE, {h['exfil']} file downloads, {h['scanner']} scanner UA")
        elif c["key"] == "dns_tunnel":
            d = ctx.get("dns") or {}
            if d.get("queries"):
                ind.append(f"{d['queries']} DNS queries, {d['unique']} unique, {d['dnscat']} dnscat-tagged, "
                           f"{d['suspicious']} long/high-entropy, longest {d['max_len']} chars")
        elif c["key"] == "c2_beacon":
            t = ctx.get("tls") or {}
            for g in [g for g in t.get("groups", []) if g["beacon"]][:3]:
                ind.append(f"{g['src']} → {g['dst']}:{g['dport']} n={g['n']} median {g['median']:.1f} s "
                           f"CV {g['cv']:.2f}")
            for u in [u for u in t.get("uploads", []) if u["beacon_endpoint"]][:2]:
                ind.append(f"upload {u['bytes']:,} B to {u['dst']}")
            for s in [s for s in t.get("sni_ips", []) if len(s["ips"]) > 1][:2]:
                ind.append(f"SNI {s['sni']} on {len(s['ips'])} IPs")
        score = min(score, 100)
        sev = max((a["severity"] for r in fired for a in by_rule[r]), key=lambda s: SEVERITY_ORDER[s], default="")
        strong = sev and SEVERITY_ORDER[sev] >= SEVERITY_ORDER["medium"]
        verdict = "Detected" if (score >= 40 or strong) else ("Indicators" if score > 0 else "Not observed")
        out.append(dict(id=c["id"], key=c["key"], folder=c["folder"], title=c["title"], short=c["short"],
                        mitre=c["mitre"], rules=c["rules"], rules_fired=fired, score=score, verdict=verdict,
                        severity=sev, indicators=ind,
                        first_seen=min((a["first_seen"] for r in fired for a in by_rule[r]), default=None)))
    return out


# =================================================================== findings

def build_findings(cases, alerts, ctx, summ) -> list:
    """Confidence-rated findings following report/methodology.md §5.

    Certain  = directly observed in packet fields and countable.
    Likely   = strong pattern; one interpretive step (e.g. intent of a periodic pattern).
    Inferred = consistent with the evidence but not provable from traffic alone.
    """
    F = []
    n = [0]

    def add(case, kind, claim, mitre, rating, evidence, why):
        n[0] += 1
        F.append(dict(id=f"{kind}-{n[0]:02d}", case=case, claim=claim, mitre=mitre, rating=rating,
                      evidence=evidence, why=why))

    add("all", "OBS", f"{summ['packets']:,} packets in {summ['flows']:,} reconstructed flows over "
        f"{summ['span']:.1f} s", "n/a", "Certain", "tshark field export of the sealed pcap; flows.csv",
        "Counted directly from the capture; the pcap hash is recorded in the custody log.")
    byk = {c["key"]: c for c in cases}
    by_rule = defaultdict(list)
    for a in alerts:
        by_rule[a["rule"]].append(a)

    c = byk["ssh"]
    if c["verdict"] != "Not observed":
        pairs = ctx.get("ssh_pairs", [])
        tot = sum(p["sessions"] for p in pairs)
        add("case01", "OBS", f"{tot} SSH connection attempts from {len(pairs)} client→server pair(s); "
            f"busiest {pairs[0]['client']} → {pairs[0]['server']} ({pairs[0]['sessions']} in {pairs[0]['span']} s)"
            if pairs else "SSH traffic observed", "n/a", "Certain", "SYN packets to SSH ports; ssh_sessions in summary.json",
            "Each TCP SYN to the SSH port is a separate, countable session.")
        b = ctx.get("ssh_banners") or Counter()
        if b:
            add("case01", "OBS", "SSH banners: " + ", ".join(f"'{k}' ×{v}" for k, v in b.most_common(4)),
                "n/a", "Certain", "SSH protocol identification strings (cleartext)",
                "Banners are sent unencrypted before key exchange.")
        rating = "Likely" if "SSH-002" in c["rules_fired"] else "Inferred"
        add("case01", "INT", "Pattern is consistent with automated password guessing (brute force)",
            "T1110.001", rating, "alert SSH-001/002/003; session rate per pair",
            "Session count/rate and a library client banner are measured; authentication results are "
            "encrypted, so success or failure of each attempt is not observable.")
    c = byk["web_sqli"]
    h = ctx.get("http") or {}
    if c["verdict"] != "Not observed" and h.get("total"):
        add("case02", "OBS", f"{h['sqli']} of {h['total']} HTTP requests contain SQL-injection syntax",
            "T1190", "Certain", "HTTP request URIs (http_requests.csv); alert WEB-001",
            "Injection strings are visible in cleartext request lines.")
        if h.get("scanner"):
            add("case02", "OBS", f"{h['scanner']} requests carry an offensive-tool User-Agent "
                f"({', '.join(k for k, _ in h['agents'][:2])})", "T1595.002", "Certain",
                "HTTP User-Agent header; alert WEB-002", "Header value is directly observed.")
        if h.get("outfile"):
            add("case02", "OBS", f"{h['outfile']} request(s) use SQL INTO OUTFILE", "T1074.001", "Certain",
                "Request URI; alert WEB-003", "The staging statement is directly visible.")
        if h.get("exfil"):
            add("case02", "OBS", f"{h['exfil']} file download(s) answered 2xx after injection", "T1048.003",
                "Certain", "HTTP response code/content-type; alert WEB-004",
                "Request and successful response are both in the capture.")
            add("case02", "INT", "Database contents were staged to a file and exfiltrated over HTTP",
                "T1074.001, T1048.003", "Likely", "Sequence OUTFILE → download in timeline.csv",
                "Strong sequence, but server-side file contents/origin are not proven by traffic alone.")
        if h.get("creds"):
            add("case02", "OBS", f"{h['creds']} form submission(s) send password fields in cleartext",
                "T1078, T1040", "Certain", "urlencoded form keys; alert WEB-005", "Form keys are visible.")
    c = byk["dns_tunnel"]
    d = ctx.get("dns") or {}
    if c["verdict"] != "Not observed" and d.get("queries"):
        add("case03", "OBS", f"{d['queries']:,} DNS queries ({d['unique']:,} unique); {d['dnscat']:,} carry the "
            f"'dnscat.' label; longest name {d['max_len']} chars", "T1071.004", "Certain",
            "DNS query names (dns_queries.csv); alert DNS-001", "Names and record types are cleartext.")
        add("case03", "OBS", f"{d['suspicious']:,} queries are long or high-entropy (mean entropy "
            f"{d['mean_entropy']} bits/char); record types {', '.join(f'{k} {v}' for k, v in d['qtypes'][:4])}",
            "T1048", "Certain", "Length/entropy measured per name; alert DNS-002", "Measured from the wire.")
        add("case03", "INT", "DNS is used as a covert command/data channel (tunnel)", "T1572",
            "Likely" if d.get("dnscat") else "Inferred", "dnscat2 signature + volume/entropy pattern",
            "Signature and structure match dnscat2; payload is encrypted so content is not recoverable.")
    c = byk["c2_beacon"]
    t = ctx.get("tls") or {}
    if c["verdict"] != "Not observed":
        for g in [g for g in t.get("groups", []) if g["beacon"]][:3]:
            add("case04", "OBS", f"{g['n']} connections {g['src']} → {g['dst']}:{g['dport']} at a median "
                f"interval of {g['median']:.1f} s (MAD {g['mad']:.1f} s, CV {g['cv']:.2f})", "T1071.001",
                "Certain", "SYN timestamps (beacon chart); alert C2-001", "Intervals are measured, not estimated.")
        for s in [s for s in t.get("sni_ips", []) if len(s["ips"]) > 1][:2]:
            add("case04", "OBS", f"TLS SNI '{s['sni']}' contacted on {len(s['ips'])} IPs ({', '.join(s['ips'])})",
                "T1008, T1568", "Certain", "ClientHello SNI; alert C2-002", "SNI is cleartext in the handshake.")
        for u in [u for u in t.get("uploads", []) if u["beacon_endpoint"]][:2]:
            add("case04", "OBS", f"{u['bytes']:,} B uploaded in one session to beacon endpoint {u['dst']}",
                "T1041", "Certain", "TCP payload byte count; alert C2-003", "Byte counts are measured.")
            add("case04", "INT", "The upload is data exfiltration over the C2 channel", "T1041", "Likely",
                "Upload to an endpoint already showing periodic beaconing",
                "TLS payload is encrypted; the nature of the uploaded data cannot be shown.")
        add("case04", "INT", "Regular, low-jitter timing indicates automated C2 beaconing", "T1071.001",
            "Likely", "Interval statistics", "Periodicity is measured; operator tasking is not observable.")
    if "NET-001" in by_rule:
        a = by_rule["NET-001"][0]
        add("other", "OBS", f"TCP port scan from {a['src']} against {a['dst']}", "T1046", "Certain",
            "SYNs to many distinct ports; alert NET-001", a["description"])
    if not any(c["verdict"] != "Not observed" for c in cases):
        add("all", "INT", "No activity matching the four case types was found", "n/a", "Inferred",
            "All detector rules evaluated", "Absence of detections does not prove absence of malicious activity.")
    return F


# =================================================================== cross-tool verification

def tshark_ip_counts(pcap) -> dict:
    """Packets / IP-layer bytes of TCP+UDP, for comparison with Zeek conn.log (methodology §4)."""
    r = subprocess.run(["tshark", "-r", str(pcap), "-Y", "tcp || udp", "-T", "fields", "-e", "ip.len",
                        "-e", "ipv6.plen"], capture_output=True, text=True)
    pk = ipb = 0
    for line in r.stdout.splitlines():
        f = line.split("\t") + [""]
        pk += 1
        if f[0]:
            ipb += int(f[0].split(",")[0])
        elif f[1]:
            ipb += 40 + int(f[1].split(",")[0])
    return dict(packets=pk, ip_bytes=ipb)


def zeek_conn_counts(conn_log: Path) -> dict | None:
    import json
    if not conn_log.exists():
        return None
    rows = [json.loads(x) for x in conn_log.read_text().splitlines() if x.strip()]
    rows = [r for r in rows if r.get("proto") in ("tcp", "udp")]
    return dict(flows=len(rows),
                packets=sum(int(r.get("orig_pkts", 0)) + int(r.get("resp_pkts", 0)) for r in rows),
                ip_bytes=sum(int(r.get("orig_ip_bytes", 0)) + int(r.get("resp_ip_bytes", 0)) for r in rows))


def run_zeek(pcap: Path, outdir: Path) -> Path | None:
    """Run Zeek (JSON logs) on the pcap into outdir. Returns conn.log path or None."""
    tools = tools_available()
    if not tools["zeek"]:
        return None
    outdir.mkdir(parents=True, exist_ok=True)
    r = subprocess.run([tools["zeek_path"], "-C", "-r", str(Path(pcap).resolve()), "LogAscii::use_json=T", "local"],
                       cwd=outdir, capture_output=True, text=True, env={"TZ": "UTC", "PATH": "/usr/bin:/bin"})
    if r.returncode != 0:
        (outdir / "zeek_error.txt").write_text(r.stderr)
        return None
    return outdir / "conn.log"


def verification(pcap: Path, conn_log: Path | None, origin: str) -> dict | None:
    if not conn_log:
        return None
    z = zeek_conn_counts(conn_log)
    if not z:
        return None
    t = tshark_ip_counts(pcap)
    rows = [dict(metric="TCP/UDP packets", zeek=z["packets"], tshark=t["packets"], delta=z["packets"] - t["packets"]),
            dict(metric="IP-layer bytes", zeek=z["ip_bytes"], tshark=t["ip_bytes"], delta=z["ip_bytes"] - t["ip_bytes"])]
    return dict(origin=origin, conn_log=str(conn_log), zeek_flows=z["flows"], rows=rows,
                status="CONFIRMED" if all(r["delta"] == 0 for r in rows) else "DISCREPANCY")


if __name__ == "__main__":
    import json
    res = analyze(sys.argv[1], progress=lambda s, n: print(f"\r{s} {n}", end="", file=sys.stderr))
    print(file=sys.stderr)
    print(json.dumps({k: res[k] for k in ("summary", "cases", "findings", "rules_fired")}, indent=1, default=str))
