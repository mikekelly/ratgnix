#!/usr/bin/env python3
"""Compares ratgnix and nginx as HTTP/3 proxies, with curl as the client.

    tools/h3bench.py --ratgnix build/ratgnix-fast --nginx REF/nginx/sbin/nginx \\
        --work /tmp/bench [--rounds 5] [--megabytes 256] [--requests 5000] \\
        [--connections 1000] [--limit 30] [--only WORD]

This is not the build log's W4, which wants h2load, many connections and a
latency percentile: it is what curl can measure on a machine without them.

It needs `openssl` and a curl that speaks HTTP/3. Each proxy runs one worker
behind a UDP listener, in front of an nginx origin that serves three files
and reads uploads to their end, with the same certificate. nginx is run four
ways: with the one cipher suite ratgnix has, passing bodies on as they arrive
(which is how ratgnix always works) and with its default buffering; then with
the suite it and the client prefer, as it comes and with `quic_gso on`, which
hands the kernel many datagrams in one call.

curl does about as much work as the proxy and shares the machine with it, so
a rate here is what this one client got and not what a proxy can carry. The
figure that compares two proxies is the proxy's own processor time, from
/proc, for each GiB, request or connection, with the share of it spent
inside the kernel, which is mostly the cost of sending and receiving
datagrams one system call at a time. The client's processor time is
printed beside it, because a proxy can make the same client work harder: by
the windows it offers, and by how much it leaves the client to keep.

A run counts only if every transfer in it was HTTP/3, was answered 200,
carried exactly the bytes expected, and used as many connections as the
workload says. A transfer that takes longer than --limit seconds has
stalled: a run with one is counted as failed and gives no figure. The
proxies take turns, and the order reverses each round.

Beside the rate, each row has the median time a transfer waited for the
first byte of its answer, by curl's own clock, and how many transfers waited
more than half a second. One request at a time, this curl now and then holds
a request back for a second, its own poll timeout, after it has sent an
acknowledgment by itself: a rate there says more about the client than the
median does.

The machine's socket buffers are left as they are. Datagrams the kernel
threw away for want of room are counted for each row, at the proxy's own
socket and at the client's: a row in which many were lost measured how the
two ends recover, not how they carry.
"""

import argparse
import os
import pathlib
import resource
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
# A suite ratgnix does not have, to show that a row runs on the suite it is
# named for: a client that offers only this one must be refused or served.
OTHER = "TLS_AES_256_GCM_SHA384"

ORIGIN = """worker_processes 1;
events { worker_connections 4096; }
http {
    access_log off;
    keepalive_requests 1000000000;
    client_max_body_size 0;
    sendfile on;
    server {
        listen 127.0.0.1:%(origin)d;
        root "%(root)s";
        # An upload is read to its end before it is answered, as an
        # application would: nginx reads the body in order to pass it on.
        location /upload { proxy_pass http://127.0.0.1:%(origin)d/sink; }
        location /sink { return 200 "ok\\n"; }
    }
}
"""

NGINX = """worker_processes 1;
events { worker_connections 4096; }
http {
    access_log off;
    upstream origin { server 127.0.0.1:%(origin)d; keepalive 64; }
    server {
        listen 127.0.0.1:%(port)d quic reuseport;
        ssl_certificate %(certificate)s;
        ssl_certificate_key %(key)s;
        ssl_protocols TLSv1.3;
        ssl_ecdh_curve X25519;
        client_max_body_size 0;
        keepalive_requests 1000000000;
        %(extra)s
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
events { worker_connections 4096; }
http {
    upstream origin { server 127.0.0.1:%(origin)d; keepalive 64; }
    server {
        listen 127.0.0.1:%(port)d quic;
        ssl_certificate %(certificate)s;
        ssl_certificate_key %(key)s;
        client_max_body_size %(megabytes)dm;
        keepalive_requests 1000000000;
        location / { proxy_pass http://origin; }
    }
}
"""


def free_port():
    """A port number free for both TCP and UDP when asked."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        with socket.socket(type=socket.SOCK_DGRAM) as other:
            other.bind(("127.0.0.1", port))
        return port


def family(pid):
    """A process and its children: nginx's master and its workers."""
    found = [pid]
    for entry in os.listdir("/proc"):
        if entry.isdigit():
            try:
                with open("/proc/%s/stat" % entry) as stat:
                    if int(stat.read().rsplit(")", 1)[1].split()[1]) == pid:
                        found.append(int(entry))
            except OSError:
                pass
    return found


def seconds(pids):
    """The processor time these processes have used, and how much of it
    was spent inside the kernel on their behalf."""
    total = inside = 0
    for pid in pids:
        with open("/proc/%d/stat" % pid) as stat:
            fields = stat.read().rsplit(")", 1)[1].split()
        total += int(fields[11]) + int(fields[12])
        inside += int(fields[12])
    return total / os.sysconf("SC_CLK_TCK"), inside / os.sysconf("SC_CLK_TCK")


def resident(pids):
    """Their resident memory, in MiB."""
    total = 0
    for pid in pids:
        with open("/proc/%d/status" % pid) as status:
            for line in status:
                if line.startswith("VmRSS:"):
                    total += int(line.split()[1])
    return total / 1024


def dropped(port):
    """Datagrams the kernel has thrown away for want of room in a socket's
    buffer: at the sockets that listen on this port, and at every socket."""
    with open("/proc/net/snmp") as snmp:
        lines = [line.split() for line in snmp if line.startswith("Udp:")]
    everywhere = dict(zip(lines[0][1:], map(int, lines[1][1:]))).get("RcvbufErrors", 0)
    here = 0
    with open("/proc/net/udp") as sockets:
        for line in list(sockets)[1:]:
            fields = line.split()
            if int(fields[1].rsplit(":", 1)[1], 16) == port and int(fields[2].rsplit(":", 1)[1], 16) == 0:
                here += int(fields[-1])
    return here, everywhere


def spent():
    """The processor time of the children waited for so far: the clients."""
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return usage.ru_utime + usage.ru_stime


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--ratgnix", required=True)
    parser.add_argument("--nginx", required=True)
    parser.add_argument("--work", required=True)
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--megabytes", type=int, default=256)
    parser.add_argument("--requests", type=int, default=5000)
    parser.add_argument("--connections", type=int, default=1000)
    parser.add_argument("--limit", type=int, default=30)
    parser.add_argument("--only", default="")
    args = parser.parse_args()
    if args.rounds < 1 or args.megabytes < 1 or args.requests < 1 or args.connections < 1 or args.limit < 1:
        parser.error("use at least one round, megabyte, request, connection and second")
    if args.megabytes > 1023:
        parser.error("--megabytes is at most 1023")
    parent = os.path.abspath(args.work)
    if any(ch in parent for ch in '"\\$\r\n; '):
        parser.error("--work cannot be quoted in the configurations")
    if b"HTTP3" not in subprocess.run(["curl", "-V"], capture_output=True).stdout:
        sys.exit("this curl does not speak HTTP/3")
    os.makedirs(parent, exist_ok=True)
    # Only this run's own folder is ever removed.
    work = tempfile.mkdtemp(prefix="ratgnix-h3-", dir=parent)
    root = os.path.join(work, "root")
    os.makedirs(root)
    big = os.path.join(root, "big")
    mebibyte = os.urandom(1 << 20)
    with open(big, "wb") as out:
        for _ in range(args.megabytes):
            out.write(mebibyte)
    with open(os.path.join(root, "1m"), "wb") as out:
        out.write(mebibyte)
    with open(os.path.join(root, "1k"), "wb") as out:
        out.write(mebibyte[:1024])
    whole = args.megabytes << 20

    # name; how much of what one run carries; curl's arguments, where %d is
    # the port; transfers; bytes down and up in each; connections.
    workloads = [
        ("Download, one stream of %d MiB" % args.megabytes, args.megabytes / 1024, "GiB",
         ["https://one.example.test:%d/big"], 1, whole, 0, 1),
        ("Upload, one stream of %d MiB" % args.megabytes, args.megabytes / 1024, "GiB",
         ["-T", big, "https://one.example.test:%d/upload"], 1, 3, whole, 1),
        ("Downloads of 1 MiB, 4 at a time", args.megabytes / 1024, "GiB",
         ["--parallel", "--parallel-max", "4", "https://one.example.test:%%d/1m?[1-%d]" % args.megabytes],
         args.megabytes, 1 << 20, 0, 1),
        ("Downloads of 1 MiB, 16 at a time", args.megabytes / 1024, "GiB",
         ["--parallel", "--parallel-max", "16", "https://one.example.test:%%d/1m?[1-%d]" % args.megabytes],
         args.megabytes, 1 << 20, 0, 1),
        ("Requests for 1 KiB, 64 at a time", args.requests, "request",
         ["--parallel", "--parallel-max", "64", "https://one.example.test:%%d/1k?[1-%d]" % args.requests],
         args.requests, 1024, 0, 1),
        ("Requests for 1 KiB, one at a time", args.requests, "request",
         ["https://one.example.test:%%d/1k?[1-%d]" % args.requests], args.requests, 1024, 0, 1),
        ("A connection for each request, 32 at a time", args.connections, "connection",
         ["--parallel", "--parallel-max", "32", "https://h[1-%d].example.test:%%d/1k" % args.connections],
         args.connections, 1024, 0, args.connections),
    ]
    chosen = [row for row in workloads if args.only in row[0]]
    if not chosen:
        parser.error("--only did not match a workload")

    running = []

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

    def curl(port, suite, rest, limit=None):
        return subprocess.run(
            ["curl", "-sS", "--http3-only", "--cacert", certificate, "--resolve", "*:%d:127.0.0.1" % port,
             *(["--tls13-ciphers", suite] if suite else []), *(["--max-time", str(limit)] if limit else []),
             "-o", "/dev/null",
             "-w", "%{http_version} %{response_code} %{size_download} %{size_upload} %{num_connects} %{time_pretransfer} %{time_starttransfer}\\n",
             *(word % port if "%d" in word else word for word in rest)], capture_output=True, text=True)

    def answers(port, suite):
        done = curl(port, suite, ["https://one.example.test:%d/1k"], 5)
        return done.returncode == 0 and done.stdout.split()[:5] == ["3", "200", "1024", "0", "1"]

    try:
        certificate, key, _ = make_identity(work, name="*.example.test")
        origin = free_port()
        nginx("origin", ORIGIN % {"origin": origin, "root": root})

        rows = []
        port = free_port()
        path = os.path.join(work, "ratgnix.conf")
        with open(path, "w") as out:
            out.write(RATGNIX % {"origin": origin, "port": port, "certificate": certificate, "key": key,
                                 "megabytes": args.megabytes + 1})
        ratgnix = subprocess.Popen([args.ratgnix, "-c", path])
        running.append(ratgnix)
        rows.append(("ratgnix", ratgnix, port, SUITE))
        same = "ssl_conf_command Ciphersuites %s;" % SUITE
        for name, suite, extra, buffering in (
                ("nginx unbuffered, same suite", SUITE, same, "proxy_buffering off; proxy_request_buffering off;"),
                ("nginx, same suite", SUITE, same, ""),
                ("nginx, its suite", None, "", ""),
                ("nginx, its suite, quic_gso", None, "quic_gso on;", "")):
            port = free_port()
            process = nginx(name.replace(" ", "-").replace(",", ""), NGINX % {
                "origin": origin, "port": port, "certificate": certificate, "key": key, "extra": extra, "buffering": buffering})
            rows.append((name, process, port, suite))

        for name, process, port, suite in rows:
            deadline = time.time() + 10
            while not answers(port, suite):
                if process.poll() is not None or time.time() > deadline:
                    sys.exit("%s does not answer over HTTP/3" % name)
                time.sleep(0.05)
            if answers(port, OTHER) != (suite is None):
                sys.exit("%s is not on the suite its row is named for" % name)

        def sample(row, workload):
            """One run: its figures, or the reason it does not count."""
            name, process, port, suite = row
            title, amount, unit, rest, transfers, down, up, connections = workload
            pids = family(process.pid)
            before = seconds(pids), spent(), dropped(port)
            started = time.perf_counter()
            done = curl(port, suite, rest, args.limit)
            took = time.perf_counter() - started
            lost = [after - earlier for after, earlier in zip(dropped(port), before[2])]
            found = {"proxy dropped": lost[0], "client dropped": lost[1] - lost[0], "resident": resident(pids)}
            if process.poll() is not None:
                sys.exit("%s exited with %s during %s" % (name, process.returncode, title))
            lines = [line.split() for line in done.stdout.splitlines()]
            wrong = [line for line in lines if line[:4] != ["3", "200", str(down), str(up)]]
            if done.returncode != 0:
                found["failed"] = (done.stderr.strip().splitlines() or ["curl exited with %d" % done.returncode])[0]
            elif len(lines) != transfers or wrong:
                found["failed"] = "%d transfers of %d, such as %s" % (len(lines) - len(wrong), transfers, wrong[:1])
            elif sum(int(line[4]) for line in lines) != connections:
                found["failed"] = "%d connections, not %d" % (sum(int(line[4]) for line in lines), connections)
            else:
                total, inside = [after - earlier for after, earlier in zip(seconds(pids), before[0])]
                # How long each transfer waited for the first byte of its
                # answer, by the client's own clock.
                waits = [float(line[6]) - float(line[5]) for line in lines]
                found.update({"rate": amount / took, "proxy": total / amount, "kernel": inside / max(total, 1e-9),
                              "client": (spent() - before[1]) / amount, "wait": statistics.median(waits),
                              "slow": sum(wait > 0.5 for wait in waits)})
            return found

        def shown(runs, key, unit):
            good = [run[key] for run in runs if "failed" not in run]
            if not good:
                return "—"
            value = statistics.median(good)
            if key == "kernel":
                return "%.0f%%" % (value * 100)
            if key == "wait":
                return "%.0f µs" % (value * 1e6) if value < 0.01 else "%.0f ms" % (value * 1e3)
            if unit == "GiB":
                return "%.0f MiB/s" % (value * 1024) if key == "rate" else "%.2f s a GiB" % value
            return "{:,.0f} a second".format(value) if key == "rate" else "%.0f µs" % (value * 1e6)

        found = {}
        for workload in chosen:
            for round in range(args.rounds):
                for row in rows if round % 2 == 0 else rows[::-1]:
                    run = sample(row, workload)
                    found.setdefault((workload[0], row[0]), []).append(run)
                    if "failed" in run:
                        print("%s, %s, round %d: %s" % (workload[0], row[0], round + 1, run["failed"]), file=sys.stderr, flush=True)
                print("%s: round %d of %d: %s" % (workload[0], round + 1, args.rounds, ", ".join(
                    "—" if "failed" in runs[-1] else shown(runs[-1:], "rate", workload[2])
                    for runs in (found[workload[0], row[0]] for row in rows))), file=sys.stderr, flush=True)

        print("| Workload | Through | Rate | Proxy time | In the kernel | Client time | First byte | Over 0.5 s | Dropped at the proxy | Dropped at the client | Runs failed |")
        print("| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
        for workload in chosen:
            for row in rows:
                runs = found[workload[0], row[0]]
                print("| %s | %s | %s | %s | %s | %s | %s | %d | %d | %d | %d of %d |" % (
                    workload[0], row[0], shown(runs, "rate", workload[2]), shown(runs, "proxy", workload[2]),
                    shown(runs, "kernel", workload[2]), shown(runs, "client", workload[2]), shown(runs, "wait", workload[2]),
                    sum(run.get("slow", 0) for run in runs), sum(run["proxy dropped"] for run in runs),
                    sum(run["client dropped"] for run in runs), sum("failed" in run for run in runs), len(runs)))
        print()
        print("| | Resident memory at its largest |")
        print("| --- | ---: |")
        for row in rows:
            print("| %s | %.0f MiB |" % (row[0], max(run["resident"] for (_, name), runs in found.items() if name == row[0] for run in runs)))
    finally:
        for process in running:
            process.terminate()
        for process in running:
            process.wait()
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
