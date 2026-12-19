"""Startup, preflight and termination checks on the real executable."""

import pathlib
import signal
import socket
import subprocess
import tempfile
import unittest

from harness import BINARY, Client, Proxy, free_port, request


class Startup(unittest.TestCase):
    def run_config(self, text, *, options=(), prefix=()):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "test.conf"
            path.write_text(text)
            return subprocess.run([*prefix, BINARY, *options, "-c", path], capture_output=True, timeout=4)

    def test_preflight_checks_support_without_binding(self):
        with socket.socket() as busy:
            busy.bind(("127.0.0.1", 0))
            busy.listen()
            port = busy.getsockname()[1]
            text = "http { server { listen 127.0.0.1:%d; } }" % port
            result = self.run_config(text, options=("-t",))
            self.assertEqual(result.returncode, 0, result.stderr)
            result = self.run_config(text)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn(b"listen", result.stderr)

    def test_preflight_reads_what_a_quic_listener_needs(self):
        text = """http { server {
            listen 127.0.0.1:8443 quic;
            ssl_certificate missing.pem;
            ssl_certificate_key missing.key;
        } }"""
        result = self.run_config(text, options=("-t",))
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(b"cannot read", result.stderr)
        self.assertNotIn(b"configuration is valid", result.stderr)

    def test_preflight_shows_process_wide_resources(self):
        text = """worker_processes 2; events { worker_connections 16; }
                  http {
                    upstream pool {
                      keepalive 32;
                      server 127.0.0.1:1 max_fails=3;
                      server 127.0.0.1:2 max_fails=1000000 down;
                      server 127.0.0.1:3 max_fails=0 backup;
                    }
                    server { listen 8080; listen 8081; }
                    server { listen 8080; }
                  }"""
        result = self.run_config(text, options=("-t",))
        self.assertEqual(result.returncode, 0, result.stderr)
        # Two workers, two distinct listeners, one shared failure history.
        self.assertIn(b"workers=2 buffers_bytes=2097152 failure_history_bytes=16 "
                      b"idle_index_bytes=664 descriptors=42\n", result.stderr)

    def test_idle_index_scales_with_slots_and_peers(self):
        # There is just one set of links per slot. The heads use four
        # bytes per configured peer regardless of the keepalive limit.
        for limit in (0, 1, 1024):
            text = """worker_processes 64; events { worker_connections 65536; }
                      http { %s server { listen 8080; } }""" % " ".join(
                          "upstream g%d { %s keepalive %d; }" % (
                              i, "server 127.0.0.1:80; " * 64, limit) for i in range(64))
            result = self.run_config(text, options=("-t",))
            self.assertEqual(result.returncode, 0, result.stderr)
            size = (min(64 * limit, 65536) * 20 + 64 * 64 * 4) * 64 if limit else 0
            self.assertIn(b"idle_index_bytes=%d " % size, result.stderr)

    def test_preflight_counts_sessions_once_per_worker(self):
        def storage(listeners):
            text = """worker_processes 2; events { worker_connections 16; }
                      http { server { listen 8080; } %s }""" % listeners
            result = self.run_config(text, options=("-t",))
            self.assertEqual(result.returncode, 0, result.stderr)
            values = dict(part.split("=") for part in result.stderr.decode().split() if "=" in part)
            return tuple(int(values[key]) for key in ("slot_arrays_bytes", "http2_sessions", "http2_bytes"))

        slots, count, baseline = storage("")
        self.assertGreater(slots, 0)
        self.assertEqual(count, 0)
        one = storage("server { listen 8081; http2 on; }")
        two = storage("server { listen 8081; listen 8082; http2 on; }")
        self.assertEqual(one, two)
        self.assertEqual(one[:2], (slots, 16))
        self.assertGreaterEqual(one[2] - baseline, 16 * (16384 + 8192) + 2 * 24576)

    def test_insufficient_address_space(self):
        # The Rattle runtime itself needs more than 256 MiB of virtual
        # space. Leave enough room for startup, then request more than
        # is available from each of the large reservations in turn.
        limit = 384 * 1024 * 1024
        prefix = ("prlimit", "--as=%d:%d" % (limit, limit), "--core=0:0")
        for connections, peers, message in [(8192, 0, b"worker memory"), (16, 26, b"failure history")]:
            with self.subTest(connections=connections, peers=peers):
                group = "upstream pool { %s }" % (
                    "server 127.0.0.1:1 max_fails=1000000; " * peers) if peers else ""
                text = """worker_processes 1; events { worker_connections %d; }
                          http { %s server { listen 127.0.0.1:%d; } }""" % (
                              connections, group, free_port())
                result = self.run_config(text, prefix=prefix)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(message, result.stderr)

    def test_last_worker_cannot_open_epoll(self):
        # stdin/out/err, two listeners, signalfd and one epoll fit. The
        # second poller does not. No supervising thread should wait for a
        # signal, nor should the first worker continue on its own.
        text = """worker_processes 2; events { worker_connections 16; }
                  http { server { listen 127.0.0.1:%d; location / { return 200; } } }""" % free_port()
        result = self.run_config(text, prefix=("prlimit", "--nofile=7:7"))
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(b"epoll", result.stderr)

    def test_oversized_or_non_regular_config_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            big = pathlib.Path(directory) / "big.conf"
            big.write_bytes(b" " * ((1 << 20) + 1))
            result = subprocess.run([BINARY, "-t", "-c", big], capture_output=True, timeout=4)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn(b"too long", result.stderr)
            sub = pathlib.Path(directory) / "dir"
            sub.mkdir()
            result = subprocess.run([BINARY, "-t", "-c", sub], capture_output=True, timeout=4)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn(b"cannot read", result.stderr)

    def test_interrupt_stops_idle_workers(self):
        port = free_port()
        text = """worker_processes 4; events { worker_connections 16; }
                  http { server { listen 127.0.0.1:%d; location / { return 200; } } }""" % port
        proxy = Proxy(text, port)
        try:
            with Client(port) as client:
                client.send(request())
                self.assertEqual(client.response().status, 200)
                proxy.signal(signal.SIGINT)
                self.assertTrue(client.ended(timeout=2))
            self.assertEqual(proxy.wait(3), 0)
        finally:
            proxy.stop()
