"""Worker invariants under real socket backpressure and connection reuse."""

import unittest

from harness import Client, Proxy, free_port, request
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
