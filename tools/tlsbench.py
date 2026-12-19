#!/usr/bin/env python3
"""Compares what TLS costs ratgnix and nginx: full handshakes, and a large
download through each as a proxy.

    tools/tlsbench.py --ratgnix build/ratgnix-fast --nginx REF/nginx/sbin/nginx \\
        --work /tmp/bench [--rounds 7] [--megabytes 256] [--tlscheck build/tlscheck]

With --tlscheck it first times the cipher by itself in that program, which
should be built as the proxy is: `make tlscheck TLSFLAGS="-O3 --whole-program"`.

It needs `openssl` and `curl`. Each proxy runs one worker in front of an
nginx origin that serves one file, with the same certificate. nginx is run
four ways: passing bodies on as they arrive, which is how ratgnix always
works, and with its default buffering, each with the one cipher suite
ratgnix has and with whatever suite it and the client prefer.

The steadier figure is the proxy's own processor time, from /proc, for
each handshake and for each GiB carried. The rates depend on what else the
machine is doing, the client and the origin included. The proxies take
turns, and the order reverses each round.
"""

import argparse
import os
import pathlib
import re
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tests"))
from test_tls_server import make_identity  # noqa: E402

SUITE = "TLS_CHACHA20_POLY1305_SHA256"

ORIGIN = """worker_processes 1;
events { worker_connections 1024; }
http {
    access_log off;
    keepalive_requests 1000000;
    sendfile on;
    server { listen 127.0.0.1:%(origin)d; root "%(root)s"; }
}
"""

NGINX = """worker_processes 1;
events { worker_connections 1024; }
http {
    access_log off;
    upstream origin { server 127.0.0.1:%(origin)d; keepalive 16; }
    server {
        listen 127.0.0.1:%(port)d ssl;
        ssl_certificate %(certificate)s;
        ssl_certificate_key %(key)s;
        ssl_protocols TLSv1.3;
        ssl_session_cache off;
        ssl_session_tickets off;
        ssl_ecdh_curve X25519;
        %(suite)s
        location / {
            proxy_pass http://origin;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            %(buffering)s
        }
    }
}
"""

RATGNIX = """worker_processes 1;
events { worker_connections 1024; }
http {
    upstream origin { server 127.0.0.1:%(origin)d; keepalive 16; }
    server {
        listen 127.0.0.1:%(port)d ssl;
        ssl_certificate %(certificate)s;
        ssl_certificate_key %(key)s;
        location / { proxy_pass http://origin; }
    }
    server {
        listen 127.0.0.1:%(plain)d;
        location / { proxy_pass http://origin; }
    }
}
"""


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def ticks(pid):
    """The processor time of a process and its children, in clock ticks."""
    total = 0
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            with open("/proc/%s/stat" % entry) as stat:
                fields = stat.read().rsplit(")", 1)[1].split()
        except OSError:
            continue
        if int(entry) == pid or int(fields[1]) == pid:
            total += int(fields[11]) + int(fields[12])
    return total


def listening(port):
    deadline = time.time() + 10
    while True:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
            return
        except OSError:
            if time.time() > deadline:
                raise SystemExit("nothing listens on port %d" % port)
            time.sleep(0.05)


def alone(tlscheck):
    """The speed of each primitive by itself over 16 KiB, in MiB/s: the best
    of three runs, less what the program takes to start and fill its data."""
    def run(what, count):
        best = None
        for _ in range(3):
            started = time.perf_counter()
            done = subprocess.run([tlscheck, "time", what, "16384", str(count)], capture_output=True)
            if done.returncode != 0:
                raise SystemExit("%s time %s failed" % (tlscheck, what))
            took = time.perf_counter() - started
            best = took if best is None else min(best, took)
        return best

    print("| | MiB/s |")
    print("| --- | ---: |")
    for what, count in (("chacha20", 12000), ("poly1305", 30000), ("seal", 8000), ("open", 4000), ("sha256", 8000)):
        took = run(what, count) - run(what, 0)
        # Opening seals first, so that there is something to open.
        print("| %s | %.0f |" % (what, count * (2 if what == "open" else 1) * 16384 / took / (1 << 20)), flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--ratgnix", required=True)
    parser.add_argument("--nginx", required=True)
    parser.add_argument("--work", required=True)
    parser.add_argument("--rounds", type=int, default=7)
    parser.add_argument("--megabytes", type=int, default=256)
    parser.add_argument("--tlscheck")
    args = parser.parse_args()
    if args.rounds < 1 or args.megabytes < 1:
        parser.error("use at least one round and one megabyte")
    parent = os.path.abspath(args.work)
    if any(ch in parent for ch in '"\\$\r\n; '):
        parser.error("--work cannot be quoted in the configurations")
    os.makedirs(parent, exist_ok=True)
    # Only this run's own folder is ever removed.
    work = tempfile.mkdtemp(prefix="ratgnix-tls-", dir=parent)
    tick = os.sysconf("SC_CLK_TCK")
    running = []
    if args.tlscheck:
        alone(args.tlscheck)
        print()

    def nginx(name, text):
        prefix = os.path.join(work, name)
        os.makedirs(os.path.join(prefix, "logs"))
        path = os.path.join(prefix, "nginx.conf")
        with open(path, "w") as out:
            out.write(text)
        process = subprocess.Popen(
            [args.nginx, "-p", prefix, "-c", path, "-g", "daemon off; pid nginx.pid; error_log stderr crit;"],
            stdout=subprocess.DEVNULL, stderr=open(os.path.join(prefix, "stderr"), "w"))
        running.append(process)
        return process

    try:
        root = os.path.join(work, "root")
        os.makedirs(root)
        with open(os.path.join(root, "big"), "wb") as out:
            block = os.urandom(1 << 20)
            for _ in range(args.megabytes):
                out.write(block)
        certificate, key, _ = make_identity(work)
        origin = free_port()
        nginx("origin", ORIGIN % {"origin": origin, "root": root})
        listening(origin)

        rows = []
        off = "proxy_buffering off; proxy_request_buffering off;"
        for name, suite, buffering in (("nginx unbuffered, same suite", SUITE, off), ("nginx unbuffered, its suite", None, off),
                                       ("nginx, same suite", SUITE, ""), ("nginx, its suite", None, "")):
            port = free_port()
            process = nginx(name.replace(" ", "-").replace(",", ""), NGINX % {
                "origin": origin, "port": port, "certificate": certificate, "key": key, "buffering": buffering,
                "suite": "ssl_conf_command Ciphersuites %s;" % suite if suite else ""})
            rows.append((name, process, port, suite, "https"))
        port, plain = free_port(), free_port()
        path = os.path.join(work, "ratgnix.conf")
        with open(path, "w") as out:
            out.write(RATGNIX % {"origin": origin, "port": port, "plain": plain, "certificate": certificate, "key": key})
        ratgnix = subprocess.Popen([args.ratgnix, "-c", path])
        running.append(ratgnix)
        rows.insert(0, ("ratgnix", ratgnix, port, SUITE, "https"))
        rows.append(("ratgnix, no TLS", ratgnix, plain, None, "http"))
        for row in rows:
            listening(row[2])

        def handshakes(process, port, suite):
            before = ticks(process.pid)
            done = subprocess.run(["openssl", "s_time", "-connect", "127.0.0.1:%d" % port, "-new", "-time", "5", "-tls1_3",
                                   *(["-ciphersuites", suite] if suite else [])], capture_output=True, text=True)
            used = ticks(process.pid) - before
            found = re.search(r"(\d+) connections in (\d+) real seconds", done.stdout)
            if not found or int(found.group(1)) == 0:
                raise SystemExit("openssl s_time failed: %s%s" % (done.stdout, done.stderr))
            count = int(found.group(1))
            return count / int(found.group(2)), used / tick * 1e6 / count

        def download(name, process, port, suite, scheme):
            before = ticks(process.pid)
            done = subprocess.run(["curl", "-sS", "--cacert", certificate, "--resolve", "example.test:%d:127.0.0.1" % port,
                                   *(["--tls13-ciphers", suite] if suite else []), "-o", "/dev/null",
                                   "-w", "%{size_download} %{time_total}", "%s://example.test:%d/big" % (scheme, port)],
                                  capture_output=True, text=True)
            if done.returncode != 0:
                raise SystemExit("curl failed for %s (rc=%s): %s" % (name, process.poll(), done.stderr))
            size, seconds = done.stdout.split()
            if int(size) != args.megabytes << 20:
                raise SystemExit("a download from %s was cut short at %s bytes" % (name, size))
            return args.megabytes / float(seconds), (ticks(process.pid) - before) / tick * 1024 / args.megabytes

        secure = [row for row in rows if row[4] == "https" and "unbuffered" not in row[0]]
        shakes = {row[0]: [] for row in secure}
        for round in range(min(args.rounds, 3)):
            for name, process, port, suite, _ in secure if round % 2 == 0 else secure[::-1]:
                shakes[name].append(handshakes(process, port, suite))
        loads = {row[0]: [] for row in rows}
        for round in range(args.rounds):
            for name, process, port, suite, scheme in rows if round % 2 == 0 else rows[::-1]:
                loads[name].append(download(name, process, port, suite, scheme))
        print("| | handshakes/s | proxy time each | download MiB/s | proxy time per GiB |")
        print("| --- | ---: | ---: | ---: | ---: |")
        for name, _, _, _, _ in rows:
            if name in shakes:
                shaken = "%.0f | %.0f µs" % (statistics.median(r for r, _ in shakes[name]), statistics.median(c for _, c in shakes[name]))
            else:
                shaken = "| "
            print("| %s | %s | %.0f | %.2f s |" % (name, shaken, statistics.median(r for r, _ in loads[name]),
                                                 statistics.median(c for _, c in loads[name])))
    finally:
        for process in running:
            process.terminate()
        for process in running:
            process.wait()
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
