#!/usr/bin/env python3
"""Runs the HTTP/1.1 workloads of docs/log.md against ratgnix and nginx.

    tools/bench.py --ratgnix build/ratgnix-fast --nginx REF/nginx/sbin/nginx \\
        --loadgen build/loadgen --work /tmp/bench [--seconds 5] [--rounds 5]

Both proxies read the same configuration file, and nginx is also run with
its buffering off, which is how ratgnix always works. The nginx origin serves
1 KiB and 1 MiB files and reads uploads to their end. The order reverses
each round. Each invocation creates a subdirectory under --work for configs
and logs. A failed, incomplete or clipped run cannot produce a result table.

Besides the request rate it reports the proxy's own processor time per
request, from /proc. On a machine where the load generator, the proxy and the
origin share cores, that is the steadier figure of the two.
"""

import argparse
import contextlib
import math
import os
import socket
import statistics
import subprocess
import sys
import tempfile
import time

ORIGIN_CONF = """
worker_processes 1;
events { worker_connections 4096; }
http {
    access_log off;
    keepalive_requests 1000000000;
    keepalive_timeout 3600s;
    client_max_body_size 0;
    client_body_buffer_size 2m;
    client_body_temp_path "%(temp)s";
    server {
        listen 127.0.0.1:%(origin)d reuseport backlog=4096;
        root "%(root)s";
        # An upload is read to its end before it is answered, as an
        # application would: nginx reads the body in order to pass it on.
        location /upload { proxy_pass http://127.0.0.1:%(origin)d/sink; }
        location /sink { return 200 "ok\\n"; }
    }
}
"""

PROXY_CONF = """
worker_processes %(workers)d;
events { worker_connections 4096; }
http {
    upstream origin {
        server 127.0.0.1:%(origin)d;
        keepalive 256;
    }
    server {
        listen 127.0.0.1:%(port)d;
        access_log off;
        client_max_body_size 16m;
        keepalive_requests 1000000000;
        location / {
            proxy_pass http://origin;
            proxy_http_version 1.1;
            proxy_set_header Connection "";%(extra)s
        }
    }
}
"""

# ratgnix always passes bodies on as they arrive. nginx by default reads a
# whole request body, and as much of a response as fits its buffers, before
# passing them on. These two lines make nginx do what ratgnix does.
UNBUFFERED = """
            proxy_buffering off;
            proxy_request_buffering off;"""

WORKLOADS = [
    # (name, path, connections, request options and expected body bytes)
    ("W1 keep-alive, 1 KiB", "/1k", 64, ["expect", "1024"]),
    ("W2 one request per connection, 1 KiB", "/1k", 64, ["close", "expect", "1024"]),
    ("W5 download, 1 MiB", "/1m", 64, ["expect", str(1 << 20)]),
    ("W5 upload, 1 MiB", "/upload", 64, ["post", str(1 << 20), "expect", "3"]),
]


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def wait_for(port, process):
    deadline = time.time() + 10
    while time.time() < deadline:
        if process.poll() is not None:
            sys.exit("a server exited with %s" % process.returncode)
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
            return
        except OSError:
            time.sleep(0.02)
    sys.exit("a server never listened on %d" % port)


def start_nginx(binary, prefix, conf):
    os.makedirs(os.path.join(prefix, "logs"), exist_ok=True)
    os.makedirs(os.path.join(prefix, "body"), exist_ok=True)
    path = os.path.join(prefix, "nginx.conf")
    with open(path, "w") as out:
        out.write(conf)
    with open(os.path.join(prefix, "stderr"), "w") as log:
        return subprocess.Popen(
            [binary, "-p", prefix, "-c", path, "-g", "daemon off; pid nginx.pid; error_log stderr crit;"],
            stdout=subprocess.DEVNULL,
            stderr=log,
        )


def start_ratgnix(binary, prefix, conf):
    os.makedirs(prefix, exist_ok=True)
    path = os.path.join(prefix, "ratgnix.conf")
    with open(path, "w") as out:
        out.write(conf)
    with open(os.path.join(prefix, "stderr"), "w") as log:
        return subprocess.Popen([binary, "-c", path], stdout=subprocess.DEVNULL, stderr=log)


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def family(pid):
    """A process and its children: nginx's master and its workers."""
    found = [pid]
    for entry in os.listdir("/proc"):
        if entry.isdigit():
            try:
                with open("/proc/%s/stat" % entry) as stat:
                    fields = stat.read().rsplit(")", 1)[1].split()
                if int(fields[1]) == pid:
                    found.append(int(entry))
            except OSError:
                pass
    return found


def cpu_seconds(pids):
    total = 0
    for pid in pids:
        with open("/proc/%d/stat" % pid) as stat:
            fields = stat.read().rsplit(")", 1)[1].split()
        total += int(fields[11]) + int(fields[12])
    return total / os.sysconf("SC_CLK_TCK")


def resident_mib(pids):
    total = 0
    for pid in pids:
        with open("/proc/%d/status" % pid) as status:
            for line in status:
                if line.startswith("VmRSS:"):
                    total += int(line.split()[1])
    return total / 1024


def load(loadgen, port, path, connections, seconds, extra):
    done = subprocess.run([loadgen, str(port), path, str(connections), str(seconds)] + extra, capture_output=True, text=True, timeout=seconds + 10)
    if done.returncode != 0:
        sys.exit("loadgen failed: " + done.stderr)
    sample = dict(pair.split("=", 1) for pair in done.stdout.split())
    if int(sample["failed"]) or int(sample["requests"]) == 0 or int(sample["clipped"]):
        sys.exit("invalid sample for %s on port %d: %s" % (path, port, done.stdout.strip()))
    return sample


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--ratgnix", required=True)
    parser.add_argument("--nginx", required=True)
    parser.add_argument("--loadgen", required=True)
    parser.add_argument("--work", required=True)
    parser.add_argument("--seconds", type=float, default=5)
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--only", default="")
    args = parser.parse_args()

    if not math.isfinite(args.seconds) or not 0.001 <= args.seconds <= 86400:
        parser.error("--seconds must be between 0.001 and 86400")
    if args.rounds < 1 or not 1 <= args.workers <= 64:
        parser.error("use at least one round and 1 to 64 workers")
    if not any(args.only in row[0] for row in WORKLOADS):
        parser.error("--only did not match a workload")
    parent = os.path.abspath(args.work)
    if any(ch in parent for ch in '"\\$\r\n'):
        parser.error("--work cannot be quoted in the nginx configuration")
    os.makedirs(parent, exist_ok=True)
    args.work = tempfile.mkdtemp(prefix="ratgnix-run-", dir=parent)
    print("Configuration and logs in %s" % args.work, file=sys.stderr)
    root = os.path.join(args.work, "root")
    os.makedirs(root)
    with open(os.path.join(root, "1k"), "wb") as out:
        out.write(b"x" * 1024)
    with open(os.path.join(root, "1m"), "wb") as out:
        out.write(b"x" * (1 << 20))

    results = {}
    with contextlib.ExitStack() as cleanup:
        origin_port = free_port()
        origin_prefix = os.path.join(args.work, "origin")
        origin = start_nginx(args.nginx, origin_prefix, ORIGIN_CONF % {"origin": origin_port, "root": root, "temp": os.path.join(origin_prefix, "body")})
        cleanup.callback(stop, origin)
        wait_for(origin_port, origin)

        proxies = {}
        for name, starter, binary, extra in (
            ("ratgnix", start_ratgnix, args.ratgnix, UNBUFFERED),
            ("nginx", start_nginx, args.nginx, ""),
            ("nginx, unbuffered", start_nginx, args.nginx, UNBUFFERED),
        ):
            port = free_port()
            prefix = os.path.join(args.work, name.replace(", ", "-"))
            if starter is start_nginx:
                extra = extra + '\n            client_body_temp_path "%s";' % os.path.join(prefix, "body")
            conf = PROXY_CONF % {"workers": args.workers, "origin": origin_port, "port": port, "extra": extra}
            process = starter(binary, prefix, conf)
            cleanup.callback(stop, process)
            wait_for(port, process)
            proxies[name] = (port, process)

        for workload, path, connections, extra in WORKLOADS:
            if args.only and args.only not in workload:
                continue
            load(args.loadgen, origin_port, path, connections, 1, extra)
            for name, (port, process) in proxies.items():
                load(args.loadgen, port, path, connections, 1, extra)
            for round in range(args.rounds):
                targets = [("direct", origin_port, None)] + [(name, port, process) for name, (port, process) in proxies.items()]
                if round % 2:
                    targets.reverse()
                for name, port, process in targets:
                    pids = family(process.pid) if process else []
                    before = cpu_seconds(pids)
                    found = load(args.loadgen, port, path, connections, args.seconds, extra)
                    spent = cpu_seconds(pids) - before
                    requests = int(found["requests"])
                    results.setdefault((workload, name), []).append(
                        {
                            "rate": float(found["rate"]),
                            "p50": int(found["p50_us"]),
                            "p99": int(found["p99_us"]),
                            "failed": int(found["failed"]),
                            "cpu": spent * 1e6 / requests if requests else 0,
                            "rss": resident_mib(pids),
                        }
                    )
                    if origin.poll() is not None:
                        sys.exit("origin exited with %s during %s" % (origin.returncode, workload))
                    if process and process.poll() is not None:
                        sys.exit("%s exited with %s during %s" % (name, process.returncode, workload))

    print("| Workload | Through | Requests/s | p50 ms | p99 ms | Proxy CPU µs/request | Proxy RSS MiB | Failed |")
    print("| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |")
    for (workload, name), runs in results.items():
        middle = lambda key: statistics.median(run[key] for run in runs)
        print(
            "| %s | %s | %.0f | %.2f | %.2f | %s | %s | %d |"
            % (
                workload,
                name,
                middle("rate"),
                middle("p50") / 1000,
                middle("p99") / 1000,
                "—" if name == "direct" else "%.1f" % middle("cpu"),
                "—" if name == "direct" else "%.0f" % middle("rss"),
                sum(run["failed"] for run in runs),
            )
        )


if __name__ == "__main__":
    main()
