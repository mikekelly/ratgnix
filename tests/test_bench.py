"""Keep benchmark errors out of the reported success rates."""

import pathlib
import socket
import subprocess
import sys
import tempfile
import time
import unittest

from harness import ROOT


@unittest.skipUnless(sys.platform == "linux", "loadgen uses epoll")
class Loadgen(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        work = tempfile.TemporaryDirectory()
        cls.addClassCleanup(work.cleanup)
        cls.binary = pathlib.Path(work.name) / "loadgen"
        subprocess.run(["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                        ROOT / "tools/loadgen/loadgen.c", "-o", cls.binary], check=True)

    def sample(self, reply):
        with socket.socket() as server:
            server.bind(("127.0.0.1", 0))
            server.listen()
            server.settimeout(3)
            args = [self.binary, str(server.getsockname()[1]), "/1k", "1", "0.05", "expect", "3"]
            with subprocess.Popen(args, stdout=subprocess.PIPE, text=True) as proc:
                try:
                    peer, _ = server.accept()
                    with peer:
                        peer.settimeout(3)
                        self.assertTrue(peer.recv(1024).startswith(b"GET /1k "))
                        # Deliver one response after the send deadline. Its
                        # time and its success/failure must both be counted.
                        time.sleep(0.1)
                        if reply is not None:
                            peer.sendall(reply)
                            peer.shutdown(socket.SHUT_WR)
                        output = proc.communicate(timeout=5)[0]
                finally:
                    if proc.poll() is None:
                        proc.kill()
                self.assertEqual(proc.returncode, 0)
                return dict(field.split("=", 1) for field in output.split())

    def test_drain_time_counts(self):
        result = self.sample(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nyes")
        self.assertEqual((result["requests"], result["failed"]), ("1", "0"))
        self.assertGreaterEqual(float(result["seconds"]), 0.09)
        self.assertLess(float(result["rate"]), 15)

    def test_wrong_length_or_status_is_a_failure(self):
        for reply in (b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx",
                      b"HTTP/1.1 200 OK\r\nContent-Length: 3x\r\n\r\nabc",
                      b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\nabc",
                      b"HTTP/1.1 206 Partial Content\r\nContent-Length: 3\r\n\r\nabc"):
            with self.subTest(reply=reply):
                result = self.sample(reply)
                self.assertEqual((result["requests"], result["failed"]), ("0", "1"))

    def test_in_flight_at_drain_deadline_is_a_failure(self):
        result = self.sample(None)
        self.assertEqual((result["requests"], result["failed"]), ("0", "1"))

    def test_reject_invalid_arguments(self):
        for args in (("0", "/", "1", "1"), ("80", "/", "0", "1"),
                     ("80", "/", "1", "nan"), ("80", "/" + "x" * 1024, "1", "1")):
            result = subprocess.run([self.binary, *args], capture_output=True, timeout=2)
            self.assertEqual(result.returncode, 2)

    def test_benchmark_preserves_existing_work_on_startup_failure(self):
        with tempfile.TemporaryDirectory() as work:
            existing = pathlib.Path(work) / "existing"
            existing.write_text("preserve me")
            result = subprocess.run([
                sys.executable, ROOT / "tools/bench.py", "--loadgen", self.binary,
                "--ratgnix", "/bin/false", "--nginx", "/bin/false", "--work", work,
            ], capture_output=True, timeout=5)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"server exited", result.stderr)
            self.assertEqual(existing.read_text(), "preserve me")
