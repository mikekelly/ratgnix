"""Worker invariants under real socket backpressure and connection reuse."""

import json
import os
import random
import signal
import socket
import struct
import time
import unittest

from harness import Client, Incomplete, Proxy, free_port, request
from origin import Origin


class Worker(unittest.TestCase):
    def start(self, server, upstream="", other=""):
        port = free_port()
        proxy = Proxy("""
            events { worker_connections 16; }
            worker_shutdown_timeout 500ms;
            http {
                %s
                server { listen 127.0.0.1:%d; %s }
                %s
            }
        """ % (upstream, port, server, other.replace("PORT", str(port))), port)
        self.addCleanup(self.stop, proxy)
        self.proxy = proxy
        return port

    def stop(self, proxy):
        self.assertEqual(proxy.stop(), 0)

    def test_idle_upstreams_cannot_hold_all_slots(self):
        origin = Origin("a")
        self.addCleanup(origin.close)
        groups = ["upstream g%d { server 127.0.0.1:%d; keepalive 1; }" % (i, origin.port) for i in range(15)]
        routes = ["location = /echo/%d { proxy_pass http://g%d; }" % (i, i) for i in range(15)]
        port = self.start(" ".join(routes), " ".join(groups))
        with Client(port) as first:
            for i in range(15):
                first.send(request(target="/echo/%d" % i))
                self.assertEqual(first.response().status, 200)
            # One client now holds a connection to each group in the idle
            # pool. All 16 slots can be occupied but seven clients still fit.
            with Client(port, timeout=2) as second:
                second.send(request(target="/echo/1"))
                self.assertEqual(second.response().status, 200)
            first.send(request(target="/echo/2"))
            self.assertEqual(first.response().status, 200)

    def test_exact_name_precedes_the_longest_wildcard(self):
        port = self.start('server_name *.test; location / { return 200 "broad"; }', other="""
            server { listen 127.0.0.1:PORT; server_name *.example.test; location / { return 200 "narrow"; } }
            server { listen 127.0.0.1:PORT; server_name app.example.test; location / { return 200 "exact"; } }
        """)
        with Client(port) as client:
            for name, expected in (
                ("app.example.test", b"exact"),
                ("APP.Example.Test.:80", b"exact"),
                ("x.example.test", b"narrow"),
                ("y.test", b"broad"),
                ("example.test", b"broad"),
                ("other.org", b"broad"),
            ):
                with self.subTest(name=name):
                    client.send(request(host=name))
                    self.assertEqual(client.response().body, expected)

    def test_evicts_oldest_idle_socket_across_groups(self):
        origin = Origin("a")
        self.addCleanup(origin.close)
        groups = ["upstream g%d { server 127.0.0.1:%d; keepalive 1; }" % (i, origin.port) for i in range(15)]
        routes = ["location = /echo/%d { proxy_pass http://g%d; }" % (i, i) for i in range(15)]
        port = self.start(" ".join(routes) + " location = /ready { return 204; }", " ".join(groups))
        with Client(port, timeout=2) as client:
            def connection(i):
                client.send(request(target="/echo/%d" % i))
                return json.loads(client.response().body)["connection"]

            oldest = connection(14)
            ids = [connection(i) for i in range(14)]
            # Check out a socket in the middle and put it back last.
            self.assertEqual(connection(7), ids[7])
            with Client(port, timeout=2) as other:
                other.send(request(target="/ready"))
                self.assertEqual(other.response().status, 204)
                self.assertEqual(connection(0), ids[0])
                self.assertEqual(connection(7), ids[7])
                self.assertNotEqual(connection(14), oldest)

    def test_idle_list_survives_expiry_in_arbitrary_order(self):
        class Tracked(Origin):
            def __init__(self):
                self.sockets = {}
                super().__init__("a")

            def _serve(self, conn, number):
                with self.lock:
                    self.sockets[number] = conn
                super()._serve(conn, number)

        origin = Tracked()
        self.addCleanup(origin.close)
        port = self.start("location / { proxy_pass http://app; }",
                          "upstream app { server 127.0.0.1:%d; keepalive 6; }" % origin.port)
        clients = [Client(port, timeout=3) for _ in range(6)]
        for client in clients:
            self.addCleanup(client.close)
        rng = random.Random(71039)
        cached = []
        for step in range(24):
            # Discard arbitrary peers, including the head and tail, between
            # epochs. No concurrent order is assumed when clients connect.
            for _ in range(step % 4):
                victim = cached.pop(rng.randrange(len(cached)))
                origin.sockets[victim].shutdown(socket.SHUT_RDWR)
            before = origin.requests
            for client in clients:
                client.send(request("POST", "/echo", headers=[("Content-Length", "1")]))
            # Holding the last byte requires a distinct socket per request.
            until = time.monotonic() + 2
            while origin.requests < before + len(clients) and time.monotonic() < until:
                time.sleep(0.002)
            self.assertEqual(origin.requests, before + len(clients))
            rng.shuffle(clients)
            returned = []
            for client in clients:
                client.send(b"a")
                seen = json.loads(client.response().body)
                self.assertEqual(seen["body_length"], 1)
                returned.append(seen["connection"])
            self.assertEqual(len(set(returned)), len(clients))
            self.assertLessEqual(set(cached), set(returned))
            cached = returned
            clients[0].send(request())
            self.assertEqual(json.loads(clients[0].response().body)["connection"], cached[-1])

    def test_head_method_does_not_leak_into_next_header_timeout(self):
        port = self.start('client_header_timeout 150ms; location / { return 200 "ok"; }')
        with Client(port, timeout=2) as client:
            client.send(request("HEAD") + b"GET / HTTP/1.1\r\n")
            self.assertEqual(client.response(to_head=True).status, 200)
            found = client.response()
            self.assertEqual((found.status, found.body), (408, b"Request Timeout\n"))

    def test_zero_length_has_no_upload_to_drain(self):
        port = self.start('location / { return 200 "ok"; }')
        with Client(port) as client:
            client.send(request("POST", headers=[("Content-Length", "0")]) + request())
            self.assertIsNone(client.response().get("Connection"))
            self.assertEqual(client.response().body, b"ok")

    def test_local_return_checks_declared_body_limit(self):
        port = self.start('client_max_body_size 100; location / { return 200 "ok"; }')
        with Client(port) as client:
            client.send(request("POST", headers=[("Content-Length", "101")]))
            self.assertEqual(client.response().status, 413)

    def test_bounded_leading_lines(self):
        port = self.start('location / { return 200 "ok"; }')
        with Client(port, timeout=2) as client:
            client.send(b"\r\n" * 8192 + request())
            self.assertEqual(client.response().status, 431)

    def test_blocked_backend_write_uses_proxy_send_timeout(self):
        # A listening socket with a small receive window accepts the
        # connection but consumes no body. Do not block on the client send.
        with socket.socket() as upstream:
            upstream.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            upstream.bind(("127.0.0.1", 0))
            upstream.listen()
            upstream.settimeout(2)
            port = self.start("""
                client_max_body_size 0;
                location / {
                    proxy_pass http://127.0.0.1:%d;
                    proxy_send_timeout 250ms;
                    proxy_read_timeout 20s;
                }
            """ % upstream.getsockname()[1])
            with Client(port, timeout=2) as client:
                client.send(request("POST", headers=[("Content-Length", "64000000")]))
                peer, _ = upstream.accept()
                with peer:
                    client.sock.setblocking(False)
                    block = b"x" * 65536
                    sent = 0
                    while sent < 16 * 1024 * 1024:
                        try:
                            sent += client.sock.send(block)
                        except BlockingIOError:
                            break
                    client.sock.settimeout(3)
                    started = time.monotonic()
                    self.assertEqual(client.response().status, 504)
                    self.assertLess(time.monotonic() - started, 2)

    def test_backend_reads_do_not_refresh_a_stalled_upload(self):
        # Once an early response starts, status bytes can't be replaced
        # with a 408. A slow, independent response mustn't extend the time
        # allowed for missing request body bytes.
        with socket.socket() as upstream:
            upstream.bind(("127.0.0.1", 0))
            upstream.listen()
            upstream.settimeout(2)
            port = self.start("""
                client_body_timeout 200ms;
                location / { proxy_pass http://127.0.0.1:%d; proxy_read_timeout 5s; }
            """ % upstream.getsockname()[1])
            with Client(port, timeout=2) as client:
                client.send(request("POST", headers=[("Content-Length", "100")]) + b"abc")
                peer, _ = upstream.accept()
                with peer:
                    peer.settimeout(2)
                    self.assertTrue(peer.recv(1000))
                    peer.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n")
                    started = time.monotonic()
                    closed = False
                    while time.monotonic() - started < 2:
                        try:
                            peer.sendall(b"x")
                            if not client.sock.recv(4096):
                                closed = True
                                break
                        except (ConnectionResetError, BrokenPipeError):
                            closed = True
                            break
                        time.sleep(0.05)
                    self.assertTrue(closed, "reply progress kept a stalled upload open")

    def early_reset(self, *, started, truncated=False, close_framed=False):
        # Make the client upload, upstream response and write error ready
        # together. A reset cannot invalidate a complete, framed response
        # queued by the kernel before it.
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(2)
            port = self.start("location / { proxy_pass http://127.0.0.1:%d; }" % listener.getsockname()[1])
            with Client(port, timeout=2) as client:
                client.send(request("POST", headers=[("Content-Length", "64000"), ("Connection", "close")]))
                peer, _ = listener.accept()
                with peer:
                    peer.settimeout(2)
                    self.assertIn(b"POST ", peer.recv(65536))
                    length = b"" if close_framed else b"Content-Length: 9\r\n"
                    head = b"HTTP/1.1 413 Too Large\r\n" + length + b"Connection: close\r\n\r\n"
                    if started:
                        peer.sendall(head + b"too")
                        while b"too" not in client.buffer:
                            self.assertTrue(client._more())
                    self.proxy.signal(signal.SIGSTOP)
                    try:
                        _, status = os.waitpid(self.proxy.process.pid, os.WUNTRACED)
                        self.assertTrue(os.WIFSTOPPED(status))
                        client.send(b"x" * 16384)
                        if not truncated:
                            peer.sendall(b" large" if started else head + b"too large")
                        peer.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                        peer.close()
                    finally:
                        self.proxy.signal(signal.SIGCONT)
                if truncated:
                    with self.assertRaises(Incomplete):
                        client.response()
                    return
                reply = client.response()
                self.assertEqual((reply.status, reply.body), (413, b"too large"))
                self.assertTrue(client.ended(timeout=1))

    def test_early_response_survives_a_write_error(self):
        self.early_reset(started=False)

    def test_early_response_can_finish_after_a_write_error(self):
        self.early_reset(started=True)

    def test_reset_cannot_complete_a_truncated_early_reply(self):
        self.early_reset(started=True, truncated=True)

    def test_reset_is_not_orderly_eof_on_a_close_framed_body(self):
        self.early_reset(started=True, truncated=True, close_framed=True)
