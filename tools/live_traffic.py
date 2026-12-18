#!/usr/bin/env python3
"""Create fresh pcaps live, either with Scapy or with a real dumpcap capture on lo.

Usage:
  tools/live_traffic.py scapy   [--out DIR] [--lab DIR]
  tools/live_traffic.py capture [--out DIR] [--port-offset 0]

`scapy` runs the private lab generators in a temporary staging tree and copies only
the resulting pcaps into --out; no private ground truth is copied into the repo.
`capture` starts dumpcap on loopback and triggers SSH, HTTP, DNS and TLS traffic
with local services/clients, writing one pcap per profile. All commands, UTC
windows and SHA-256 hashes are recorded in <out>/capture_log.md and capture.json.
"""
import argparse
import hashlib
import http.server
import json
import os
import random
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUT = Path("/tmp/opencode/live-traffic")
LAB = Path(os.environ.get("FORENSICS_LAB", "/home/kali/forensics-p09/lab"))  # private, not in the repo

SCAPY_NAMES = {
    "01": "case01_ssh_bruteforce",
    "02": "case02_web_sqli",
    "03": "case03_dns_tunnel",
    "04": "case04_c2_beacon",
}
PROFILES = {
    "01": "ssh", "02": "web_sqli", "03": "dns_tunnel", "04": "c2_beacon"
}


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def record(out, name, path, profile, source, started, commands):
    entry = dict(name=name, file=str(path), profile=profile, source=source,
                 started_utc=started, finished_utc=now(), sha256=sha256(path),
                 size_bytes=Path(path).stat().st_size, commands=commands)
    manifest_path = out / "capture.json"
    data = json.loads(manifest_path.read_text()) if manifest_path.exists() else []
    data.append(entry)
    manifest_path.write_text(json.dumps(data, indent=2) + "\n")
    with (out / "capture_log.md").open("a") as f:
        f.write(f"## {name} — {profile}\n\n")
        f.write(f"- Source: {source}\n- UTC window: {started} – {entry['finished_utc']}\n")
        f.write(f"- SHA-256: `{entry['sha256']}`\n- Size: {entry['size_bytes']} B\n")
        f.write("- Commands:\n")
        for cmd in commands:
            f.write(f"  - `{cmd}`\n")
        f.write("\n")
    print(f"{name}: {profile} {entry['size_bytes']} B sha256={entry['sha256'][:16]}...")
    return entry


# ---------------------------------------------------------------- Scapy source

def scapy_mode(out, lab):
    if not lab.is_dir():
        raise SystemExit(f"lab directory not found: {lab}")
    out.mkdir(parents=True, exist_ok=True)
    (out / "capture_log.md").write_text(
        "# Live traffic generation — Scapy\n\nGenerated with the private lab generators in "
        f"`{lab}`. Only the resulting pcaps are copied here; ground truth is never copied "
        "into the repository.\n\n")
    (out / "capture.json").write_text("[]\n")
    work = out / "scapy_lab"
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    scripts = work / "lab"
    scripts.mkdir(parents=True)
    for src in sorted(lab.glob("gen_case*.py")) + [lab / "pcaplib.py"]:
        shutil.copy2(src, scripts / src.name)
    for n, dirname in SCAPY_NAMES.items():
        started = now()
        script = scripts / f"gen_case{n}.py"
        subprocess.run([sys.executable, str(script)], cwd=work, check=True)
        src = work / "cases" / dirname / "raw" / f"case{n}.pcap"
        dst = out / f"scapy_case{n}.pcap"
        shutil.copy2(src, dst)
        record(out, f"scapy_case{n}", dst, PROFILES[n],
               f"Scapy generator {lab.name}/{script.name}", started,
               [f"python3 {script.name}", f"cp {src.name} -> {dst.name}"])


# ------------------------------------------------------------- dumpcap helpers

@contextmanager
def dumpcap(pcap, bpf, seconds):
    # dumpcap writes pcapng; nfpcapd 1.7.10 needs classic microsecond pcap.
    # editcap -F pcap performs both the container and timestamp conversion.
    raw = pcap.with_name(pcap.stem + ".raw.pcap")
    cmd = ["dumpcap", "-i", "lo", "-f", bpf, "-w", str(raw),
           "-a", f"duration:{seconds}", "-q"]
    log_path = pcap.with_suffix(".dumpcap.log")
    with log_path.open("w") as log:
        proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT)
        time.sleep(0.6)
        try:
            yield cmd + ["&&", "editcap", "-F", "pcap", str(raw), str(pcap)]
        finally:
            try:
                proc.wait(timeout=seconds + 15)
            except subprocess.TimeoutExpired:
                proc.terminate()
                proc.wait(timeout=5)
    subprocess.run(["editcap", "-F", "pcap", str(raw), str(pcap)], check=True)
    raw.unlink(missing_ok=True)


@contextmanager
def sshd_service(work, port=2222):
    work.mkdir(parents=True, exist_ok=True)
    for name in ("host_key", "client_key"):
        if not (work / name).exists():
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "",
                            "-f", str(work / name)], check=True)
    (work / "authorized_keys").write_text((work / "client_key.pub").read_text())
    cfg = work / "sshd_config"
    cfg.write_text("\n".join([
        f"HostKey {work}/host_key", f"PidFile {work}/sshd.pid",
        f"Port {port}", "ListenAddress 127.0.0.1",
        "PasswordAuthentication no", "PubkeyAuthentication yes",
        "UsePAM no", "AuthorizedKeysFile " + str(work / "authorized_keys"),
        "StrictModes no", "LogLevel ERROR", ""
    ]))
    proc = subprocess.Popen(["/usr/sbin/sshd", "-D", "-f", str(cfg)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1.0)
    try:
        yield work / "client_key", port
    finally:
        proc.terminate()
        proc.wait(timeout=5)


@contextmanager
def http_service(port=8080):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = (b"id,first_name,last_name,email,phone,card_last4\n"
                    b"1,Ada,Lovelace,ada@example.test,5550100,4242424242424242\n")
            self.send_response(200)
            self.send_header("Content-Type", "text/csv")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        yield port
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=5)


@contextmanager
def tls_service(work, port=8443, expected=6):
    cert, key = work / "cert.pem", work / "key.pem"
    if not cert.exists():
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", str(key), "-out", str(cert), "-days", "1",
                        "-subj", "/CN=updates.cdn-lab.test"],
                       check=True, capture_output=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=cert, keyfile=key)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(expected + 2)
    done = threading.Event()

    def loop():
        for _ in range(expected):
            try:
                raw, _addr = srv.accept()
                with ctx.wrap_socket(raw, server_side=True) as conn:
                    conn.settimeout(3)
                    try:
                        conn.recv(8192)
                    except (OSError, ssl.SSLError):
                        pass
                    conn.sendall(b"OK")
            except (OSError, ssl.SSLError):
                continue
        done.set()

    th = threading.Thread(target=loop, daemon=True)
    th.start()
    try:
        yield port, done
    finally:
        srv.close()
        th.join(timeout=5)


# ------------------------------------------------------------------- triggers

def trigger_ssh(work, port):
    import paramiko
    for i in range(3):
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect("127.0.0.1", port, username="kali",
                       key_filename=str(work / "client_key"),
                       look_for_keys=False, timeout=6)
        for cmd in ("id -un", "uname -s"):
            _in, out, _err = client.exec_command(cmd)
            out.read()
        client.close()
        time.sleep(0.4)


def trigger_http(port, base):
    uris = [
        "/vulnerabilities/sqli/?id=1",
        "/vulnerabilities/sqli/?id=1%27%20OR%20%271%27%3D%271",
        "/vulnerabilities/sqli/?id=1%27%20UNION%20SELECT%201%2C2--%20-",
        "/vulnerabilities/sqli/?id=1%27%20UNION%20SELECT%20user%28%29%2Cdatabase%28%29--%20-",
        "/vulnerabilities/sqli/?id=1%27%20UNION%20SELECT%20id%2CCONCAT_WS%28%27%2C%27%2Cfirst_name%2Clast_name%29%20FROM%20customers%20INTO%20OUTFILE%20%27/tmp/customers.csv%27--%20-",
        "/vulnerabilities/sqli/dump/customers.csv",
    ]
    for uri in uris:
        subprocess.run(["curl", "-sS", "--max-time", "5", "--user-agent",
                        "sqlmap/1.8#stable", f"http://127.0.0.1:{port}{uri}"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(0.3)


def encode_name(tag, qtype):
    labels = ["dnscat", hashlib.sha256(f"{tag}-{qtype}".encode()).hexdigest()[:48],
              "exfil-lab", "test"]
    out = struct.pack("!HHHHHH", random.randrange(65536), 0x0100, 1, 0, 0, 0)
    for label in labels:
        out += bytes([len(label)]) + label.encode()
    return out + b"\x00" + struct.pack("!HH", qtype, 1)


def trigger_dns():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    types = [16, 5, 15] * 7
    for i, qtype in enumerate(types[:20]):
        sock.sendto(encode_name(i, qtype), ("127.0.0.1", 53))
        time.sleep(0.08)
    sock.close()


def trigger_c2(port, done, count=6):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    for i in range(count):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=4) as raw:
                with ctx.wrap_socket(raw, server_hostname="updates.cdn-lab.test") as conn:
                    conn.sendall(f"TASK-{i:02d}-".encode() + b"A" * 1200)
                    conn.recv(2)
        except (OSError, ssl.SSLError) as exc:
            print("c2 client:", exc, file=sys.stderr)
        time.sleep(1.2)
    done.wait(timeout=8)


# ---------------------------------------------------------------------- main

def capture_mode(out, port_offset):
    out.mkdir(parents=True, exist_ok=True)
    (out / "capture_log.md").write_text(
        "# Live traffic generation — real capture\n\n"
        "Captured on `lo` with `dumpcap` (no sudo; the wireshark group grants "
        "cap_net_admin/cap_net_raw). Privileged ports are avoided: SSH 2222, HTTP 8080, "
        "TLS 8443. DNS queries are sent to UDP/53 with a UDP socket (no bind needed). "
        "Timing is compressed for the stage demo.\n\n")
    (out / "capture.json").write_text("[]\n")
    work = out / "services"

    # 01 SSH
    pcap = out / "capture_case01.pcap"
    started = now()
    with sshd_service(work, 2222 + port_offset) as (key, port):
        with dumpcap(pcap, f"tcp port {port}", 9) as cmd:
            trigger_ssh(work, port)
    record(out, "capture_case01", pcap, "ssh", "Real loopback capture of sshd + paramiko clients",
           started, [" ".join(cmd), f"/usr/sbin/sshd -D -p {port}",
                     "paramiko SSHClient x3 (id -un, uname -s)"])

    # 02 HTTP / SQLi
    pcap = out / "capture_case02.pcap"
    started = now()
    port = 8080 + port_offset
    with http_service(port):
        with dumpcap(pcap, f"tcp port {port}", 9) as cmd:
            trigger_http(port, out)
    record(out, "capture_case02", pcap, "web_sqli", "Real loopback capture of HTTP requests",
           started, [" ".join(cmd), f"python3 http.server on {port}",
                     "curl x6 with SQLi URIs and sqlmap user-agent"])

    # 03 DNS tunnel (protocol-shaped queries, real UDP capture)
    pcap = out / "capture_case03.pcap"
    started = now()
    with dumpcap(pcap, "udp port 53", 7) as cmd:
        trigger_dns()
    record(out, "capture_case03", pcap, "dns_tunnel", "Real loopback capture of dnscat-shaped DNS queries",
           started, [" ".join(cmd), "20 UDP DNS queries to 127.0.0.1:53 (qtypes TXT/CNAME/MX)"])

    # 04 TLS beacon
    pcap = out / "capture_case04.pcap"
    started = now()
    port = 8443 + port_offset
    with tls_service(work, port) as (_, done):
        with dumpcap(pcap, f"tcp port {port}", 12) as cmd:
            trigger_c2(port, done)
    record(out, "capture_case04", pcap, "c2_beacon", "Real loopback capture of periodic TLS sessions",
           started, [" ".join(cmd), f"Python TLS server on {port}",
                     "6 TLS clients at ~1.2 s intervals, SNI updates.cdn-lab.test"])


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="mode", required=True)
    p1 = sub.add_parser("scapy", help="run the private Scapy generators")
    p1.add_argument("--out", type=Path, default=DEFAULT_OUT)
    p1.add_argument("--lab", type=Path, default=LAB)
    p2 = sub.add_parser("capture", help="capture real traffic on loopback")
    p2.add_argument("--out", type=Path, default=DEFAULT_OUT)
    p2.add_argument("--port-offset", type=int, default=0,
                    help="add this to 2222/8080/8443 if a port is busy")
    args = ap.parse_args()
    if args.mode == "scapy":
        scapy_mode(args.out.resolve(), args.lab.resolve())
    else:
        capture_mode(args.out.resolve(), args.port_offset)


if __name__ == "__main__":
    main()
