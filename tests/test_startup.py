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

    def test_preflight_rejects_unimplemented_transport(self):
        text = """http { server {
            listen 127.0.0.1:8443 ssl;
            ssl_certificate missing.pem;
            ssl_certificate_key missing.key;
        } }"""
        result = self.run_config(text, options=("-t",))
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertNotIn(b"configuration is valid", result.stderr)

    def test_last_worker_cannot_open_epoll(self):
        # stdin/out/err, two listeners, signalfd and one epoll fit. The
        # second poller does not. No supervising thread should wait for a
        # signal, nor should the first worker continue on its own.
        text = """worker_processes 2; events { worker_connections 16; }
                  http { server { listen 127.0.0.1:%d; location / { return 200; } } }""" % free_port()
        result = self.run_config(text, prefix=("prlimit", "--nofile=7:7"))
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(b"epoll", result.stderr)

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
