"""Streaming detection engine for the Project-09 real-time network forensics monitor.

Every detector consumes one parsed packet at a time (a ``Packet``) and uses the
packet's own capture timestamp, never the wall clock, so the same rules give the
same answers on a live interface, on a paced replay and on an instant replay of a
sealed pcap. Repeated hits of one rule against the same source/destination are
folded into a single alert whose ``count`` and ``last_seen`` keep rising, which is
what an analyst wants to see on a live dashboard.

Rules map to the four reconstructed cases of the project plus a port-scan rule:

  SSH-001/002/003  repeated SSH sessions, brute force, scripted client banner
  WEB-001..005     SQL injection, scanner user agent, INTO OUTFILE staging,
                   data exfiltration after injection, cleartext credentials
  DNS-001/002      dnscat2 signature, DNS tunnelling heuristics
  C2-001/002/003   periodic beaconing, SNI rotation across IPs, large upload
  NET-001          TCP port scan
"""
from __future__ import annotations

import math
import re
import statistics as st
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import unquote_plus

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# Ports that the live lab uses in place of privileged ones (decode-as in monitor.py).
SSH_PORTS = {22, 2222}
HTTP_PORTS = {80, 8080}
STANDARD_PORTS = {22, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 8000, 8080}

SQLI_RE = re.compile(
    r"('|\")\s*(or|and)\s+['\"]?\w+['\"]?\s*=|union(\s|\+|/\*.*?\*/)+(all\s+)?select|order\s+by\s+\d+"
    r"|information_schema|into\s+(out|dump)file|sleep\s*\(|benchmark\s*\(|load_file\s*\("
    r"|--\s|#\s*$|/\*!|;\s*(drop|select|insert|update|delete)\b|'\s*--",
    re.I,
)
OUTFILE_RE = re.compile(r"into\s+(out|dump)file", re.I)
SCANNER_UA_RE = re.compile(r"sqlmap|nikto|nmap|masscan|acunetix|wpscan|dirbuster|gobuster|hydra|zgrab", re.I)
SCRIPTED_SSH_RE = re.compile(r"libssh|paramiko|hydra|medusa|ncrack|go\b|asyncssh|jsch", re.I)
EXFIL_URI_RE = re.compile(r"\.(csv|sql|zip|tar|gz|7z|bak|dump|db|xlsx?)(\?|$)", re.I)
EXFIL_CTYPE_RE = re.compile(r"text/csv|octet-stream|zip|sql|x-tar|gzip|spreadsheet", re.I)


@dataclass
class Packet:
    ts: float
    src: str = ""
    dst: str = ""
    proto: str = ""            # tcp / udp / icmp / other
    sport: int = 0
    dport: int = 0
    length: int = 0            # frame length
    payload: int = 0           # tcp.len or udp payload
    syn: bool = False
    ack: bool = False
    rst: bool = False
    fin: bool = False
    stream: str = ""
    dns_name: str = ""
    dns_type: str = ""
    dns_response: bool = False
    http_method: str = ""
    http_uri: str = ""
    http_ua: str = ""
    http_host: str = ""
    http_code: str = ""
    http_ctype: str = ""
    http_clen: int = 0
    form_keys: str = ""
    ssh_banner: str = ""
    sni: str = ""
    frame: int = 0

    @property
    def app(self) -> str:
        if self.dns_name:
            return "DNS"
        if self.http_method or self.http_code:
            return "HTTP"
        if self.ssh_banner or (self.proto == "tcp" and (self.sport in SSH_PORTS or self.dport in SSH_PORTS)):
            return "SSH"
        if self.sni or (self.proto == "tcp" and (self.sport in {443, 8443} or self.dport in {443, 8443})):
            return "TLS"
        if self.proto == "tcp" and (self.sport in HTTP_PORTS or self.dport in HTTP_PORTS):
            return "HTTP"
        if self.proto == "udp" and (self.sport == 53 or self.dport == 53):
            return "DNS"
        return self.proto.upper() or "OTHER"


@dataclass
class Alert:
    rule: str
    title: str
    severity: str
    src: str
    dst: str
    mitre: str
    first_seen: float
    last_seen: float
    description: str
    evidence: list = field(default_factory=list)
    count: int = 1
    detected_wall: float = 0.0
    id: int = 0

    def to_dict(self) -> dict:
        iso = lambda t: datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + "Z"
        return dict(id=self.id, rule=self.rule, title=self.title, severity=self.severity,
                    src=self.src, dst=self.dst, mitre=self.mitre, count=self.count,
                    first_seen=self.first_seen, last_seen=self.last_seen,
                    first_seen_utc=iso(self.first_seen), last_seen_utc=iso(self.last_seen),
                    description=self.description, evidence=self.evidence[-6:],
                    detected_wall=self.detected_wall)


def shannon(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


class Engine:
    """Holds per-rule state and the folded alert list."""

    def __init__(self, ssh_repeat=3, ssh_brute=10, ssh_window=120.0, scan_ports=15,
                 scan_window=30.0, dns_window=60.0, dns_threshold=10, beacon_min=5,
                 beacon_min_std=8, beacon_cv=0.35, upload_bytes=50_000, on_alert=None,
                 wall_clock=None):
        self.cfg = dict(ssh_repeat=ssh_repeat, ssh_brute=ssh_brute, ssh_window=ssh_window,
                        scan_ports=scan_ports, scan_window=scan_window, dns_window=dns_window,
                        dns_threshold=dns_threshold, beacon_min=beacon_min,
                        beacon_min_std=beacon_min_std, beacon_cv=beacon_cv,
                        upload_bytes=upload_bytes)
        self.alerts: dict[tuple, Alert] = {}
        self.order: list[Alert] = []
        self.on_alert = on_alert
        self.wall_clock = wall_clock or (lambda: 0.0)
        self._next_id = 1
        # state
        self.ssh_syn = defaultdict(deque)            # (src,dst) -> deque[ts]
        self.scan = defaultdict(deque)               # src -> deque[(ts, (dst,port))]
        self.syn_times = defaultdict(list)           # (src,dst,dport) -> [ts]
        self.stream_client = {}                      # stream -> (client, server, dport)
        self.stream_out = Counter()                  # stream -> client->server payload bytes
        self.stream_last_uri = {}                    # stream -> (uri, client)
        self.sqli_clients = set()                    # (client, server)
        self.dns_hits = defaultdict(deque)           # (src,dst) -> deque[ts]
        self.dns_types = defaultdict(Counter)        # (src,dst) -> Counter(qtype)
        self.sni_ips = defaultdict(set)              # (src, sni) -> {dst}
        self.beacon_dst = set()                      # (src,dst,dport)
        self.uploads_flagged = set()

    # ---------------------------------------------------------------- alerts
    def raise_alert(self, rule, title, severity, src, dst, mitre, ts, description, evidence):
        key = (rule, src, dst)
        a = self.alerts.get(key)
        if a:
            a.count += 1
            a.last_seen = max(a.last_seen, ts)
            if SEVERITY_ORDER[severity] > SEVERITY_ORDER[a.severity]:
                a.severity, a.title, a.description = severity, title, description
            if evidence and (not a.evidence or a.evidence[-1] != evidence):
                a.evidence.append(evidence)
                del a.evidence[:-20]
            return a, False
        a = Alert(rule, title, severity, src, dst, mitre, ts, ts, description,
                  [evidence] if evidence else [], detected_wall=self.wall_clock(), id=self._next_id)
        self._next_id += 1
        self.alerts[key] = a
        self.order.append(a)
        if self.on_alert:
            self.on_alert(a)
        return a, True

    # ---------------------------------------------------------------- dispatch
    def process(self, p: Packet):
        if p.proto == "tcp":
            self._tcp(p)
        if p.dns_name and not p.dns_response:
            self._dns(p)
        if p.http_method:
            self._http_request(p)
        elif p.http_code:
            self._http_response(p)
        if p.ssh_banner:
            self._ssh_banner(p)
        if p.sni:
            self._sni(p)

    # ---------------------------------------------------------------- TCP
    def _tcp(self, p: Packet):
        c = self.cfg
        if p.syn and not p.ack:
            self.stream_client[p.stream] = (p.src, p.dst, p.dport)
            # SSH session counting
            if p.dport in SSH_PORTS:
                dq = self.ssh_syn[(p.src, p.dst)]
                dq.append(p.ts)
                while dq and p.ts - dq[0] > c["ssh_window"]:
                    dq.popleft()
                n = len(dq)
                if n >= c["ssh_brute"]:
                    self.raise_alert("SSH-002", "SSH brute-force attack", "high", p.src, f"{p.dst}:{p.dport}",
                                     "T1110.001", p.ts,
                                     f"{n} SSH sessions from {p.src} within {c['ssh_window']:.0f} s "
                                     f"(threshold {c['ssh_brute']}).", f"frame {p.frame}: SYN #{n}")
                elif n >= c["ssh_repeat"]:
                    self.raise_alert("SSH-001", "Repeated SSH authentication sessions", "medium", p.src,
                                     f"{p.dst}:{p.dport}", "T1110.001 (consistent with)", p.ts,
                                     f"{n} SSH sessions from {p.src} within {c['ssh_window']:.0f} s.",
                                     f"frame {p.frame}: SYN #{n}")
            # port scan
            dq = self.scan[p.src]
            dq.append((p.ts, (p.dst, p.dport)))
            while dq and p.ts - dq[0][0] > c["scan_window"]:
                dq.popleft()
            ports = {t for _, t in dq}
            if len(ports) >= c["scan_ports"]:
                self.raise_alert("NET-001", "TCP port scan", "high", p.src, p.dst, "T1046", p.ts,
                                 f"{p.src} sent SYNs to {len(ports)} distinct ports in "
                                 f"{c['scan_window']:.0f} s.", f"frame {p.frame}: port {p.dport}")
            # beaconing (skip DNS/SSH, handled elsewhere)
            if p.dport not in SSH_PORTS:
                self._beacon(p)
        elif p.payload and p.stream in self.stream_client:
            client, server, dport = self.stream_client[p.stream]
            if p.src == client:
                self.stream_out[p.stream] += p.payload
                if (self.stream_out[p.stream] >= c["upload_bytes"]
                        and (client, server, dport) in self.beacon_dst
                        and p.stream not in self.uploads_flagged):
                    self.uploads_flagged.add(p.stream)
                    self.raise_alert("C2-003", "Large upload to beacon endpoint (possible exfiltration)",
                                     "critical", client, f"{server}:{dport}", "T1041", p.ts,
                                     f"{self.stream_out[p.stream]:,} B sent client->server in one session "
                                     f"to an endpoint already flagged for beaconing.",
                                     f"tcp.stream {p.stream} up to frame {p.frame}")

    def _beacon(self, p: Packet):
        c = self.cfg
        key = (p.src, p.dst, p.dport)
        times = self.syn_times[key]
        if times and p.ts - times[-1] < 0.5:      # SYN retransmission, not a new beacon
            return
        times.append(p.ts)
        need = c["beacon_min_std"] if p.dport in STANDARD_PORTS else c["beacon_min"]
        if len(times) < need:
            return
        iv = [b - a for a, b in zip(times, times[1:])]
        med = st.median(iv)
        if med < 1.5:                              # too fast: a burst or browsing, not a beacon
            return
        core = [x for x in iv if 0.5 * med <= x <= 1.5 * med]   # drop follow-up sessions / gaps
        if len(core) < need - 1:
            return
        mean = st.mean(core)
        cv = (st.pstdev(core) / mean) if mean else 1
        if cv <= c["beacon_cv"]:
            self.beacon_dst.add(key)
            sev = "high" if p.dport not in STANDARD_PORTS else "medium"
            self.raise_alert("C2-001", "Periodic C2 beaconing", sev, p.src, f"{p.dst}:{p.dport}",
                             "T1071.001, T1571" if p.dport not in STANDARD_PORTS else "T1071.001", p.ts,
                             f"{len(times)} connections, median interval {med:.2f} s, "
                             f"jitter CV {cv:.2f} (threshold {c['beacon_cv']}).",
                             f"frame {p.frame}: connection #{len(times)}")

    # ---------------------------------------------------------------- DNS
    def _dns(self, p: Packet):
        c = self.cfg
        name = p.dns_name.rstrip(".").lower()
        labels = name.split(".")
        if labels and labels[0] == "dnscat":
            self.raise_alert("DNS-001", "dnscat2 DNS tunnel signature", "critical", p.src, p.dst,
                             "T1071.004, T1572", p.ts,
                             "Query name starts with the dnscat2 direct-mode label 'dnscat.'.",
                             f"frame {p.frame}: {name[:70]}{'...' if len(name) > 70 else ''}")
        sub = ".".join(labels[:-2]) if len(labels) > 2 else labels[0]
        longest = max((len(l) for l in labels), default=0)
        ent = shannon(sub.replace(".", ""))
        suspicious = len(name) >= 52 or longest >= 30 or (len(sub) >= 20 and ent >= 3.5)
        key = (p.src, p.dst)
        self.dns_types[key][p.dns_type] += 1
        if not suspicious:
            return
        dq = self.dns_hits[key]
        dq.append(p.ts)
        while dq and p.ts - dq[0] > c["dns_window"]:
            dq.popleft()
        if len(dq) >= c["dns_threshold"]:
            types = self.dns_types[key]
            qt = {"16": "TXT", "5": "CNAME", "15": "MX", "10": "NULL", "1": "A", "28": "AAAA"}
            mix = ", ".join(f"{qt.get(k, k)} {v}" for k, v in types.most_common(4))
            self.raise_alert("DNS-002", "DNS tunnelling (long / high-entropy queries)", "high", p.src, p.dst,
                             "T1071.004, T1048", p.ts,
                             f"{len(dq)} long or high-entropy queries in {c['dns_window']:.0f} s "
                             f"(name {len(name)} chars, entropy {ent:.2f}); record types: {mix}.",
                             f"frame {p.frame}: {name[:70]}")

    # ---------------------------------------------------------------- HTTP
    def _http_request(self, p: Packet):
        uri = unquote_plus(p.http_uri or "")
        server = f"{p.dst}:{p.dport}"
        self.stream_last_uri[p.stream] = (uri, p.src)
        if p.form_keys and re.search(r"pass|pwd|secret", p.form_keys, re.I):
            self.raise_alert("WEB-005", "Cleartext credentials over HTTP", "medium", p.src, server,
                             "T1078, T1040", p.ts,
                             f"{p.http_method} with form fields '{p.form_keys}' sent unencrypted.",
                             f"frame {p.frame}: {p.http_method} {uri[:80]}")
        if p.http_ua and SCANNER_UA_RE.search(p.http_ua):
            self.raise_alert("WEB-002", "Attack tool user agent", "medium", p.src, server, "T1595.002", p.ts,
                             f"User-Agent '{p.http_ua[:60]}' belongs to an offensive tool.",
                             f"frame {p.frame}: {p.http_method} {uri[:80]}")
        if SQLI_RE.search(uri):
            self.sqli_clients.add((p.src, p.dst))
            self.raise_alert("WEB-001", "SQL injection attempt", "high", p.src, server, "T1190", p.ts,
                             "Request URI contains SQL injection syntax.",
                             f"frame {p.frame}: {uri[:110]}")
        if OUTFILE_RE.search(uri):
            self.raise_alert("WEB-003", "Data staging via SQL INTO OUTFILE", "critical", p.src, server,
                             "T1074.001", p.ts,
                             "Injected query writes database rows to a file on the server.",
                             f"frame {p.frame}: {uri[:110]}")

    def _http_response(self, p: Packet):
        uri, client = self.stream_last_uri.get(p.stream, ("", p.dst))
        if (client, p.src) not in self.sqli_clients:
            return
        if p.http_code.startswith("2") and (EXFIL_URI_RE.search(uri) or EXFIL_CTYPE_RE.search(p.http_ctype)):
            self.raise_alert("WEB-004", "Data exfiltration after SQL injection", "critical", client,
                             f"{p.src}:{p.sport}", "T1048.003", p.ts,
                             f"Server returned {p.http_ctype or 'a file'} ({p.http_clen:,} B) for "
                             f"'{uri[:60]}' to a client that performed SQL injection.",
                             f"frame {p.frame}: HTTP {p.http_code} {p.http_ctype}")

    # ---------------------------------------------------------------- SSH / TLS
    def _ssh_banner(self, p: Packet):
        b = p.ssh_banner.strip()
        if p.dport in SSH_PORTS and SCRIPTED_SSH_RE.search(b):
            self.raise_alert("SSH-003", "Scripted SSH client banner", "low", p.src, f"{p.dst}:{p.dport}",
                             "T1059 (consistent with)", p.ts,
                             f"Client banner '{b}' is a library, typical of automated tools.",
                             f"frame {p.frame}: {b}")

    def _sni(self, p: Packet):
        ips = self.sni_ips[(p.src, p.sni)]
        ips.add(p.dst)
        if len(ips) >= 2:
            self.raise_alert("C2-002", "Same TLS SNI served from multiple IPs (infrastructure rotation)",
                             "medium", p.src, p.sni, "T1008, T1568", p.ts,
                             f"SNI '{p.sni}' contacted on {len(ips)} IPs: {', '.join(sorted(ips))}.",
                             f"frame {p.frame}: SNI {p.sni} -> {p.dst}")

    # ---------------------------------------------------------------- export
    def alert_dicts(self):
        return [a.to_dict() for a in self.order]
