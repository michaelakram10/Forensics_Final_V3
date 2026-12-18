#!/usr/bin/env python3
"""regen_capture_outputs.py [case ...] -> rebuild tshark/ and tcpdump/ text artifacts.

Every committed case has pre-generated cross-tool outputs. This script recreates the
machine-derived ones from the sealed pcap and the Zeek JSON logs so a live demo can
show them being built, rather than only read. Authored prose is untouched.

Profiles: ssh, web_sqli, dns_tunnel, c2_beacon, unknown (from report/profile.txt).
"""
import hashlib
import json
import subprocess
import sys
from collections import defaultdict
from datetime import datetime, timezone

import case_meta as cm

DECODE = [
    "-d", "tcp.port==2222,ssh",
    "-d", "tcp.port==8080,http",
    "-d", "tcp.port==8443,tls",
    "-d", "udp.port==5353,dns",
    "-d", "udp.port==53531,dns",
]


def run(cmd, check=True):
    p = subprocess.run(cmd, capture_output=True, text=True, check=check)
    return p.stdout


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text if text.endswith("\n") else text + "\n")
    print("wrote", path.relative_to(cm.ROOT))


def iso(ts):
    return datetime.fromtimestamp(float(ts), timezone.utc).isoformat(timespec="milliseconds")


def basic(case, pcap, tdir):
    write(tdir / "capinfos.txt", run(["capinfos", "-a", "-e", "-c", "-s", "-d", "-u", str(pcap)]))
    write(cdir_dump(case), run(["tcpdump", "-nn", "-tttt", "-r", str(pcap)]))
    write(tdir / "conv_tcp.txt", run(["tshark", "-r", str(pcap), *DECODE,"-q", "-z", "conv,tcp"]))


def cdir_dump(case):
    return cm.case_path(case) / "tcpdump" / "full_text_dump.txt"


def zeek(case, name):
    p = cm.case_path(case) / "zeek/json" / f"{name}.log"
    return [json.loads(l) for l in p.open()] if p.exists() else []


def ssh_outputs(case, pcap, tdir):
    banners = ["# SSH protocol banners (src -> banner), observed counts",
               "# Command: tshark -r <pcap> -Y ssh.protocol -T fields -e frame.time_epoch "
               "-e ip.src -e tcp.srcport -e ip.dst -e tcp.dstport -e ssh.protocol", ""]
    banners.append(run(["tshark", "-r", str(pcap), *DECODE,"-Y", "ssh.protocol", "-T", "fields",
                        "-e", "frame.time_epoch", "-e", "ip.src", "-e", "tcp.srcport",
                        "-e", "ip.dst", "-e", "tcp.dstport", "-e", "ssh.protocol"]).rstrip())
    write(tdir / "ssh_banners.txt", "\n".join(banners))

    flags = ["# TCP flag checks (tshark 4.6 booleans are True/False; filters use ==True / ==False)", ""]
    for label, flt in [("SYN set", "tcp.flags.syn==True"), ("SYN/ACK set", "tcp.flags.syn==True && tcp.flags.ack==True"),
                       ("FIN set", "tcp.flags.fin==True"), ("RST set", "tcp.flags.reset==True")]:
        out = run(["tshark", "-r", str(pcap), *DECODE,"-Y", flt, "-T", "fields", "-e", "frame.number",
                   "-e", "ip.src", "-e", "tcp.srcport", "-e", "ip.dst", "-e", "tcp.dstport"])
        flags += [f"{label} ({flt}):", out.rstrip() or "(none)", ""]
    write(tdir / "tcp_flags.txt", "\n".join(flags))

    # Per-stream payload/IP bytes from tshark, compared with Zeek conn.log.
    raw = run(["tshark", "-r", str(pcap), *DECODE,"-Y", "tcp", "-T", "fields", "-e", "tcp.stream",
               "-e", "ip.src", "-e", "tcp.srcport", "-e", "frame.time_epoch", "-e", "tcp.len", "-e", "frame.len"])
    streams = defaultdict(lambda: defaultdict(int))
    first = {}
    for line in raw.splitlines():
        f = line.split("\t")
        if len(f) < 6 or not f[0]:
            continue
        sid, src, sport, ts, tlen, flen = f[0], f[1], f[2], f[3], f[4] or "0", f[5] or "0"
        direction = "orig" if sport not in ("22", "") else "resp"
        streams[sid][f"{direction}_pkts"] += 1
        streams[sid][f"{direction}_bytes"] += int(tlen)
        streams[sid][f"{direction}_ip_bytes"] += max(0, int(flen) - 14)
        first.setdefault(sid, (ts, sport))

    conn = sorted(zeek(case, "conn"), key=lambda r: r["ts"])
    zrows = ["# Zeek: conn.log; orig_bytes/resp_bytes = TCP payload bytes; *_ip_bytes = IP-layer bytes.",
             "| stream/uid | client_port | orig_pkts | orig_bytes | resp_pkts | resp_bytes | orig_ip_bytes | resp_ip_bytes |",
             "|---|---|---|---|---|---|---|---|"]
    for i, c in enumerate(conn):
        zrows.append("| {i} / {uid} | {p} | {op} | {ob} | {rp} | {rb} | {oip} | {rip} |".format(
            i=i, uid=c.get("uid", "-"), p=c.get("id.orig_p", "-"), op=c.get("orig_pkts", 0),
            ob=c.get("orig_bytes", 0), rp=c.get("resp_pkts", 0), rb=c.get("resp_bytes", 0),
            oip=c.get("orig_ip_bytes", 0), rip=c.get("resp_ip_bytes", 0)))
    write(tdir / "stream_bytes_zeek.txt", "\n".join(zrows))

    trows = ["# tshark: tcp.stream; client = source port != 22; *_bytes = sum(tcp.len); *_ip_bytes = sum(frame.len - 14).",
             "| stream | client_port | orig_pkts | orig_bytes | resp_pkts | resp_bytes | orig_ip_bytes | resp_ip_bytes |",
             "|---|---|---|---|---|---|---|---|"]
    for sid in sorted(streams, key=lambda s: int(s)):
        v = streams[sid]
        trows.append(f"| {sid} | {first[sid][1]} | {v['orig_pkts']} | {v['orig_bytes']} | "
                     f"{v['resp_pkts']} | {v['resp_bytes']} | {v['orig_ip_bytes']} | {v['resp_ip_bytes']} |")
    write(tdir / "stream_bytes_tshark.txt", "\n".join(trows))

    diffs = ["# Cross-tool comparison (tshark tcp.stream vs Zeek conn.log uid), numeric columns only.",
             "| stream/uid | orig_pkts | orig_bytes | resp_pkts | resp_bytes | orig_ip_bytes | resp_ip_bytes | status |",
             "|---|---:|---:|---:|---:|---:|---:|---|"]
    for i, c in enumerate(conn):
        v = streams.get(str(i), defaultdict(int))
        pairs = [("orig_pkts", "orig_pkts"), ("orig_bytes", "orig_bytes"), ("resp_pkts", "resp_pkts"),
                 ("resp_bytes", "resp_bytes"), ("orig_ip_bytes", "orig_ip_bytes"), ("resp_ip_bytes", "resp_ip_bytes")]
        cells = []
        ok = True
        for zk, tk in pairs:
            z, t = int(c.get(zk, 0)), int(v[tk])
            ok &= z == t
            cells.append(f"{z}/{t}")
        diffs.append(f"| {i} / {c.get('uid', '-')} | " + " | ".join(cells) +
                     f" | {'MATCH' if ok else 'DIFFER'} |")
    write(tdir / "stream_bytes_diff.txt", "\n".join(diffs))
    write(tdir / "packet_histogram_long.txt",
          "# tshark protocol hierarchy (regenerated live)\n\n" +
          run(["tshark", "-r", str(pcap), *DECODE,"-q", "-z", "io,phs"]))


def web_outputs(case, pcap, tdir):
    req = run(["tshark", "-r", str(pcap), *DECODE,"-Y", "http.request", "-T", "fields",
               "-e", "frame.time_epoch", "-e", "http.request.method", "-e", "http.request.uri",
               "-e", "http.user_agent"])
    write(tdir / "http_requests.tsv", "# epoch\tmethod\turi\tuser_agent\n" + req)
    obj_dir = tdir / "http_objects"
    obj_dir.mkdir(parents=True, exist_ok=True)
    run(["tshark", "-r", str(pcap), *DECODE,"--export-objects", f"http,{obj_dir}"], check=False)
    files = sorted(f for f in obj_dir.iterdir() if f.is_file())
    if files:
        digests = "\n".join(f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}" for f in files)
        write(tdir / "extracted_sha256.txt", digests)
        csv = next((f for f in files if f.name.lower().endswith(".csv")), files[0])
        write(tdir / "customers_tshark.sha256",
              f"{hashlib.sha256(csv.read_bytes()).hexdigest()}  {csv.name}")
    zext = cm.case_path(case) / "zeek/tsv/extract_files"
    zfiles = sorted(zext.glob("*")) if zext.exists() else []
    if zfiles:
        zc = next((f for f in zfiles if f.name.lower().endswith(".csv")), zfiles[0])
        write(tdir / "customers_zeek.sha256",
              f"{hashlib.sha256(zc.read_bytes()).hexdigest()}  {zc.name}")


def dns_outputs(case, pcap, tdir):
    write(tdir / "dns_queries.tsv",
          "# epoch\tframe\tdns.qry.name\n" +
          run(["tshark", "-r", str(pcap), *DECODE,"-Y", "dns.flags.response==0", "-T", "fields",
               "-e", "frame.time_epoch", "-e", "frame.number", "-e", "dns.qry.name"]))
    write(tdir / "dns_answers.tsv",
          "# epoch\tframe\tdns.qry.name\tqtype\tanswer\n" +
          run(["tshark", "-r", str(pcap), *DECODE,"-Y", "dns.flags.response==1", "-T", "fields",
               "-e", "frame.time_epoch", "-e", "frame.number", "-e", "dns.qry.name",
               "-e", "dns.qry.type", "-e", "dns.cname", "-e", "dns.txt"]))
    dnslog = cm.case_path(case) / "zeek/tsv/dns.log"
    if dnslog.exists():
        stats = subprocess.run(f"zeek-cut query < {dnslog} | python3 {cm.ROOT}/tools/dns_stats.py",
                               shell=True, capture_output=True, text=True, check=False)
        write(tdir / "dns_stats.txt", stats.stdout or "(dns_stats.py produced no output)")
    decoder = cm.case_path(case) / "report/decode_dnscat2.py"
    if not decoder.exists():
        decoder = cm.ROOT / "cases/case03_dns_tunnel/report/decode_dnscat2.py"
    if decoder.exists():
        out = run(["python3", str(decoder), str(pcap)], check=False)
        write(tdir / "dnscat2_extract.txt", out or "(no dnscat2 structural output)")


def c2_outputs(case, pcap, tdir):
    write(tdir / "beacon_stats.txt", run(["python3", str(cm.ROOT / "tools/beacon_stats.py"), case]))
    syn = run(["tshark", "-r", str(pcap), *DECODE,"-Y", "tcp.flags.syn==True && tcp.flags.ack==False", "-T", "fields",
               "-e", "frame.time_epoch", "-e", "ip.src", "-e", "tcp.srcport", "-e", "ip.dst", "-e", "tcp.dstport"])
    write(tdir / "c2_syn_times.txt", "# epoch\tsrc\tsport\tdst\tdport\n" + syn)
    tsh = run(["tshark", "-r", str(pcap), *DECODE,"-Y", "tcp", "-T", "fields",
               "-e", "tcp.stream", "-e", "tcp.srcport", "-e", "tcp.len"])
    client = defaultdict(int)
    for line in tsh.splitlines():
        f = line.split("\t")
        if len(f) == 3 and f[0] and f[2]:
            client[f[0]] += int(f[2] or 0)
    write(tdir / "client_bytes_tshark.txt",
          "# tcp.stream\tclient tcp.len bytes\n" +
          "\n".join(f"{s}\t{b}" for s, b in sorted(client.items(), key=lambda kv: int(kv[0]))))
    zrows = sorted(zeek(case, "conn"), key=lambda r: r["ts"])
    write(tdir / "client_bytes_zeek.txt",
          "# ordered conn.log index\torig_bytes\n" +
          "\n".join(f"{i}\t{c.get('orig_bytes', 0)}" for i, c in enumerate(zrows)))


def rebuild(case):
    cdir = cm.case_path(case)
    base = cm.base(case)
    prof = cm.profile(case)
    pcap = cdir / "raw" / f"{base}.pcap"
    if not pcap.exists():
        raise SystemExit(f"missing pcap: {pcap}")
    tdir = cdir / "tshark"
    tdir.mkdir(parents=True, exist_ok=True)
    print(f"== {case} ({prof}) ==")
    basic(case, pcap, tdir)
    if prof == "ssh":
        ssh_outputs(case, pcap, tdir)
    elif prof == "web_sqli":
        web_outputs(case, pcap, tdir)
    elif prof == "dns_tunnel":
        dns_outputs(case, pcap, tdir)
    elif prof == "c2_beacon":
        c2_outputs(case, pcap, tdir)


if __name__ == "__main__":
    for c in cm.cases(sys.argv[1:]):
        rebuild(c)
