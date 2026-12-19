"""Checks bounded request-path memory (P3/P8): no mapping/VmSize/VmData growth
and no sustained RSS growth across repeated HTTP/1.1, HTTP/2, and TLS 1.3 traffic
after pool warm-up."""

import json
import pathlib
import ssl
import subprocess
import sys
import tempfile
import time
import unittest

import h2lib
from harness import BINARY, Client, free_port, request
from origin import Origin
from test_tls_server import make_identity


def proc_memory(pid):
    status = {}
    for line in pathlib.Path(f"/proc/{pid}/status").read_text().splitlines():
        if line.startswith(("VmSize:", "VmData:", "VmRSS:")):
            key, rest = line.split(":", 1)
            status[key] = int(rest.strip().split()[0])
    maps = len(pathlib.Path(f"/proc/{pid}/maps").read_text().splitlines())
    return status["VmSize"], status["VmData"], status["VmRSS"], maps


@unittest.skipUnless(sys.platform == "linux", "requires Linux /proc")
class BoundedMemory(unittest.TestCase):
    def test_request_path_keeps_fixed_mappings_and_flat_rss(self):
        with tempfile.TemporaryDirectory() as directory:
            cert, key, _ = make_identity(directory)
            origin = Origin("a")
            self.addCleanup(origin.close)
            h1_port, h2_port, tls_port = free_port(), free_port(), free_port()
            conf_text = """worker_processes 1;
events { worker_connections 32; }
http {
    upstream app { server 127.0.0.1:%d; keepalive 4; }
    server {
        listen 127.0.0.1:%d;
        location / { proxy_pass http://app; }
        location = /local { return 200 "ok\\n"; }
    }
    server {
        listen 127.0.0.1:%d;
        http2 on;
        location / { proxy_pass http://app; }
    }
    server {
        listen 127.0.0.1:%d ssl;
        ssl_certificate %s;
        ssl_certificate_key %s;
        location / { proxy_pass http://app; }
    }
}
""" % (origin.port, h1_port, h2_port, tls_port, cert, key)
            conf_path = pathlib.Path(directory) / "ratgnix.conf"
            conf_path.write_text(conf_text)
            ctx = ssl.create_default_context(cafile=cert)
            proc = subprocess.Popen([BINARY, "-c", str(conf_path)], stderr=subprocess.DEVNULL)
            try:
                for _ in range(50):
                    try:
                        with Client(h1_port) as c:
                            c.send(request("GET", "/local"))
                            self.assertEqual(c.response().status, 200)
                        break
                    except OSError:
                        time.sleep(0.05)
                else:
                    self.fail("ratgnix did not start")

                def burst(rounds):
                    with Client(h1_port) as c:
                        for _ in range(rounds):
                            c.send(request("GET", "/bytes/8192"))
                            self.assertEqual(len(c.response().body), 8192)
                            c.send(request("POST", "/echo", body=b"x" * 4096))
                            self.assertEqual(json.loads(c.response().body)["body_length"], 4096)
                            c.send(request("GET", "/local"))
                            self.assertEqual(c.response().body, b"ok\n")
                    h2c = h2lib.Connection(h2_port)
                    try:
                        for _ in range(rounds):
                            s1 = h2c.get(b"/bytes/8192")
                            s2 = h2c.post(b"/echo", b"y" * 4096, length=True)
                            self.assertEqual(len(h2c.wait(s1).body), 8192)
                            self.assertEqual(json.loads(h2c.wait(s2).body)["body_length"], 4096)
                        h2c.ping()
                    finally:
                        h2c.close()
                    for _ in range(rounds):
                        with Client(tls_port) as raw:
                            with ctx.wrap_socket(raw.sock, server_hostname="example.test") as tls_sock:
                                tls_sock.sendall(
                                    request("GET", "/bytes/8192", host="example.test", headers=[("Connection", "close")])
                                )
                                data = b""
                                while True:
                                    chunk = tls_sock.recv(8192)
                                    if not chunk:
                                        break
                                    data += chunk
                                head, _, body = data.partition(b"\r\n\r\n")
                                self.assertIn(b"200 OK", head)
                                self.assertEqual(len(body), 8192)

                # Warm up pools once, then verify two large bursts add no mappings or growth.
                burst(2)
                before = proc_memory(proc.pid)
                burst(20)
                after = proc_memory(proc.pid)
                self.assertEqual(
                    (after[0], after[1], after[3]),
                    (before[0], before[1], before[3]),
                    f"virtual memory changed during requests: before={before} after={after}",
                )
                self.assertLessEqual(
                    after[2],
                    before[2] + 256,
                    f"RSS grew across steady-state burst: before={before} after={after}",
                )
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
