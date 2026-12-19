"""End-to-end tests: clients on raw sockets, the proxy, scripted origins.

Every test ends by checking that the proxy is still running and still
answers, because a panic anywhere would abort the whole process.
"""

import hashlib
import json
import random
import signal
import socket
import threading
import time
import unittest

from cases import BAD_BODY, REJECTED
from harness import Client, Incomplete, Proxy, chunked, free_port, once, request
from origin import Origin, pattern

CONFIG = """
worker_processes 2;
worker_shutdown_timeout 5s;
events { worker_connections 64; }
http {
    upstream solo { server 127.0.0.1:%(a)d; keepalive 8; }
    upstream pool { server 127.0.0.1:%(a)d; server 127.0.0.1:%(b)d; keepalive 8; }
    upstream least { least_conn; server 127.0.0.1:%(a)d; server 127.0.0.1:%(b)d; keepalive 8; }
    upstream nokeep { server 127.0.0.1:%(a)d; }
    upstream dead { server 127.0.0.1:%(dead)d; }
    upstream half { server 127.0.0.1:%(dead)d; server 127.0.0.1:%(a)d; keepalive 4; }
    upstream backup { server 127.0.0.1:%(dead)d; server 127.0.0.1:%(b)d backup; }
    server {
        listen 127.0.0.1:%(port)d;
        client_max_body_size 8m;
        client_header_timeout 1s;
        client_body_timeout 1s;
        keepalive_timeout 2s;
        location / {
            proxy_pass http://solo;
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto $scheme;
        }
        location /pool/ { proxy_pass http://pool; }
        location /least/ { proxy_pass http://least; }
        location /nokeep/ { proxy_pass http://nokeep; }
        location /dead/ { proxy_pass http://dead; }
        location /half/ { proxy_pass http://half; }
        location /backup/ { proxy_pass http://backup; }
        location /quick/ { proxy_pass http://solo; proxy_read_timeout 1s; }
        location /added/ { proxy_pass http://solo; add_header X-Frame-Options DENY; }
        location = /healthz { return 200 "ok\\n"; }
        location /empty204 { return 204; }
        location /empty205 { return 205; }
        location /empty304 { return 304; }
        location /echo/preserve/ {
            proxy_pass http://solo;
            proxy_set_header Host $http_host;
            proxy_set_header X-Forwarded-Host $http_host;
        }
        location /gone { return 410; }
    }
    server {
        listen 127.0.0.1:%(port)d;
        server_name other.test *.wild.test;
        client_max_body_size 1k;
        location / { return 200 "other\\n"; }
        location /small/ { proxy_pass http://solo; }
    }
}
"""


class ProxyCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.a = Origin("a")
        cls.b = Origin("b")
        cls.port = free_port()
        cls.dead = free_port()
        cls.proxy = Proxy(CONFIG % {"a": cls.a.port, "b": cls.b.port, "dead": cls.dead, "port": cls.port}, cls.port)

    @classmethod
    def tearDownClass(cls):
        status = cls.proxy.stop()
        cls.a.close()
        cls.b.close()
        assert status == 0, "the proxy ended with %r" % (status,)

    def tearDown(self):
        self.assertTrue(self.proxy.alive(), "the proxy died: " + self.proxy.output())
        with Client(self.port) as client:
            client.send(request(target="/healthz"))
            self.assertEqual(client.response().body, b"ok\n")
        self.assertEqual(self.a.malformed, [])
        self.assertEqual(self.b.malformed, [])

    def exchange(self, data, to_head=False):
        with Client(self.port) as client:
            client.send(data)
            return client.response(to_head)

    def echo(self, data):
        found = self.exchange(data)
        self.assertEqual(found.status, 200, found)
        return json.loads(found.body)


class Forwarding(ProxyCase):
    def test_local_return(self):
        found = self.exchange(request(target="/healthz"))
        self.assertEqual((found.status, found.body), (200, b"ok\n"))
        self.assertEqual(found.get("Server"), "ratgnix")
        self.assertRegex(found.get("Date"), r"^\w{3}, \d\d \w{3} \d{4} \d\d:\d\d:\d\d GMT$")
        found = self.exchange(request(target="/gone/away"))
        self.assertEqual(found.status, 410)

    def test_no_location(self):
        # Every path starts with "/", so the first server always has a match.
        # The second server has one too. An origin 404 passes through.
        found = self.exchange(request(target="/nothing-here"))
        self.assertEqual((found.status, found.body), (404, b"no such action\n"))

    def test_get(self):
        seen = self.echo(request(target="/echo?x=1&y=%20", host="Example.TEST:8080"))
        self.assertEqual(seen["method"], "GET")
        self.assertEqual(seen["target"], "/echo?x=1&y=%20")
        headers = dict((name.lower(), value) for name, value in seen["headers"])
        self.assertEqual(headers["host"], "example.test")
        self.assertEqual(headers["x-real-ip"], "127.0.0.1")
        self.assertEqual(headers["x-forwarded-for"], "127.0.0.1")
        self.assertEqual(headers["x-forwarded-proto"], "http")

    def test_forwarded_for_is_appended(self):
        seen = self.echo(request(headers=[("X-Forwarded-For", "203.0.113.9"), ("X-Forwarded-For", "198.51.100.2")]))
        values = [value for name, value in seen["headers"] if name.lower() == "x-forwarded-for"]
        self.assertEqual(values, ["203.0.113.9, 198.51.100.2, 127.0.0.1"])

    def test_forwarded_for_skips_empty_values(self):
        seen = self.echo(request(headers=[("X-Forwarded-For", ""), ("X-Forwarded-For", "  ")]))
        self.assertEqual([v for n, v in seen["headers"] if n.lower() == "x-forwarded-for"], ["127.0.0.1"])

    def test_default_host_is_the_upstream(self):
        seen = self.echo(request(target="/pool/echo"))
        hosts = [value for name, value in seen["headers"] if name.lower() == "host"]
        self.assertEqual(hosts, ["pool"])

    def test_hop_by_hop_fields_stay_behind(self):
        seen = self.echo(
            request(
                headers=[
                    ("Connection", "X-Secret, keep-alive"),
                    ("X-Secret", "1"),
                    ("Keep-Alive", "timeout=5"),
                    ("Proxy-Connection", "keep-alive"),
                    ("pRoXy-AuThOrIzAtIoN", "Basic eA=="),
                    ("Authorization", "Bearer application-token"),
                    ("TE", "trailers"),
                    ("Upgrade", "websocket"),
                    ("X-Kept", "yes"),
                ]
            )
        )
        names = [name.lower() for name, _ in seen["headers"]]
        for gone in ("x-secret", "keep-alive", "proxy-connection", "proxy-authorization", "te", "upgrade"):
            self.assertNotIn(gone, names)
        self.assertIn(["Authorization", "Bearer application-token"], seen["headers"])
        self.assertIn("x-kept", names)

    def test_response_hop_fields_stay_behind(self):
        found = self.exchange(request(target="/hop-fields"))
        self.assertEqual(found.status, 200)
        self.assertEqual(found.all("X-Hop"), [])
        self.assertEqual(found.all("Keep-Alive"), [])
        self.assertEqual(found.all("Proxy-Authenticate"), [])
        self.assertEqual(found.all("Proxy-Authentication-Info"), [])
        self.assertEqual(found.all("WWW-Authenticate"), ["Basic"])
        self.assertEqual(found.all("X-Keep"), ["yes"])
        self.assertEqual(found.all("Set-Cookie"), ["a=1", "b=2"])

    def test_add_header(self):
        found = self.exchange(request(target="/added/echo"))
        self.assertEqual(found.all("X-Frame-Options"), ["DENY"])
        found = self.exchange(request(target="/echo"))
        self.assertEqual(found.all("X-Frame-Options"), [])

    def test_virtual_hosts(self):
        for host, body in (("other.test", b"other\n"), ("OTHER.test:80", b"other\n"), ("a.b.wild.test", b"other\n")):
            found = self.exchange(request(target="/x", host=host))
            self.assertEqual((found.status, found.body), (200, body), host)
        found = self.exchange(request(target="/healthz", host="wild.test"))
        self.assertEqual(found.body, b"ok\n")

    def test_absolute_form(self):
        data = b"GET http://other.test/x HTTP/1.1\r\nHost: example.test\r\n\r\n"
        found = self.exchange(data)
        self.assertEqual(found.body, b"other\n")
        seen = self.echo(b"GET http://Example.test:81/echo?q=1 HTTP/1.1\r\nHost: ignored.test\r\n\r\n")
        self.assertEqual(seen["target"], "/echo?q=1")
        self.assertEqual([v for n, v in seen["headers"] if n.lower() == "host"], ["example.test"])

    def test_head(self):
        with Client(self.port) as client:
            client.send(request("HEAD", "/bytes/1234"))
            found = client.response(to_head=True)
            self.assertEqual((found.status, found.get("Content-Length")), (200, "1234"))
            # The connection is in step: the next response is whole.
            client.send(request(target="/bytes/10"))
            self.assertEqual(client.response().body, pattern(10))

    def test_local_bodyless_responses_end_before_the_next_status_line(self):
        for status in (204, 205, 304):
            with self.subTest(status=status), Client(self.port) as client:
                client.send(request(target="/empty%d" % status) + request(target="/healthz"))
                first = client.response()
                self.assertEqual(first.status, status)
                self.assertEqual(first.all("Content-Length"), ["0"] if status == 205 else [])
                self.assertEqual(first.all("Transfer-Encoding"), [])
                self.assertEqual(first.body, b"")
                self.assertEqual(client.response().body, b"ok\n")

    def test_absolute_form_replaces_host_when_preserving_the_port(self):
        seen = self.echo(request(target="http://example.test:81/echo/preserve/echo", host="ignored.test:82"))
        self.assertEqual([v for n, v in seen["headers"] if n.lower() == "host"], ["example.test:81"])
        self.assertEqual([v for n, v in seen["headers"] if n.lower() == "x-forwarded-host"], ["example.test:81"])

    def test_normalized_route_preserves_original_target(self):
        self.assertEqual(self.exchange(request(target="/x%2F%2e%2e//healthz?check=1")).body, b"ok\n")
        raw = "/echo//a%2Fb/./c?query=%25"
        self.assertEqual(self.echo(request(target=raw))["target"], raw)

    def test_no_body_statuses(self):
        with Client(self.port) as client:
            for status in (204, 304):
                client.send(request(target="/status/%d" % status))
                found = client.response()
                self.assertEqual(found.status, status)
                self.assertEqual(found.all("Transfer-Encoding"), [])
            client.send(request(target="/status/500"))
            self.assertEqual(client.response().body, b"status 500\n")

    def test_reset_content_preserves_empty_framing(self):
        with Client(self.port) as client:
            for case in (0, 2, 5):
                client.send(request(target="/reset-content/%d" % case) + request(target="/healthz"))
                found = client.response()
                self.assertEqual((found.status, found.body), (205, b""), case)
                self.assertEqual(client.response().body, b"ok\n")

    def test_reset_content_cannot_forward_payload(self):
        for case in (1, 3, 4, 6):
            with self.subTest(case=case):
                answer = once(self.port, request(target="/reset-content/%d" % case))
                if case == 1 or not answer.startswith(b"HTTP/1.1 205 "):
                    self.assertTrue(answer.startswith(b"HTTP/1.1 502 "), (case, answer))
                else:
                    # If the status has gone out, the proxy signals failure
                    # by closing before the terminating chunk.
                    head, body = answer.split(b"\r\n\r\n", 1)
                    self.assertIn(b"Transfer-Encoding: chunked", head)
                    self.assertEqual(body, b"", case)

    def test_http_1_0_client(self):
        data = once(self.port, b"GET /bytes/300 HTTP/1.0\r\n\r\n")
        head, body = data.split(b"\r\n\r\n", 1)
        self.assertTrue(head.startswith(b"HTTP/1.1 200"), head)
        self.assertIn(b"connection: close", head.lower())
        self.assertEqual(body, pattern(300))
        # A length the origin did not give is given by the close, not by
        # chunks an HTTP/1.0 client would not understand.
        data = once(self.port, b"GET /chunked/5000/700 HTTP/1.0\r\n\r\n")
        head, body = data.split(b"\r\n\r\n", 1)
        self.assertNotIn(b"transfer-encoding", head.lower())
        self.assertEqual(body, pattern(5000))


class Bodies(ProxyCase):
    def test_upload_with_length(self):
        body = pattern(300_000)
        seen = self.echo(request("POST", "/echo", body=body))
        self.assertEqual((seen["framing"], seen["body_length"]), ("length", len(body)))
        self.assertEqual(seen["body_sha256"], hashlib.sha256(body).hexdigest())

    def test_upload_in_small_pieces(self):
        body = pattern(20_000)
        data = request("PUT", "/echo", headers=[("Transfer-Encoding", "chunked")]) + chunked(body, 333)
        with Client(self.port) as client:
            for at in range(0, len(data), 97):
                client.send(data[at:at + 97])
            seen = json.loads(client.response().body)
        self.assertEqual((seen["framing"], seen["body_length"]), ("chunked", len(body)))
        self.assertEqual(seen["body_sha256"], hashlib.sha256(body).hexdigest())

    def test_chunked_upload_with_extensions_and_trailers(self):
        data = request("POST", "/echo", headers=[("Transfer-Encoding", "chunked")])
        data += b"5;a=b\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: dropped\r\n\r\n"
        seen = self.echo(data)
        self.assertEqual(seen["body_sha256"], hashlib.sha256(b"hello world").hexdigest())

    def test_large_upload_to_a_slow_reader(self):
        body = pattern(3_000_000)
        with Client(self.port, timeout=30) as client:
            client.send(request("POST", "/slow-read", body=body))
            seen = json.loads(client.response().body)
        self.assertEqual(seen["body_sha256"], hashlib.sha256(body).hexdigest())

    def test_download_framings(self):
        for target, size in (("/bytes/700000", 700000), ("/chunked/200000/777", 200000), ("/close/150000", 150000), ("/dribble/60000", 60000), ("/bytes/0", 0), ("/chunked/0", 0)):
            found = self.exchange(request(target=target))
            self.assertEqual(found.status, 200, target)
            self.assertEqual(found.body, pattern(size), target)

    def test_trailers_are_dropped(self):
        found = self.exchange(request(target="/chunked/100/10"))
        self.assertEqual(found.all("Trailer"), [])
        self.assertEqual(found.all("X-Sum"), [])

    def test_pipelining(self):
        body = pattern(5000)
        data = (
            request(target="/bytes/10")
            + request(target="/chunked/3000/100")
            + request("POST", "/echo", body=body)
            + request(target="/healthz")
            + request(target="/bytes/70000")
        )
        with Client(self.port) as client:
            client.send(data)
            self.assertEqual(client.response().body, pattern(10))
            self.assertEqual(client.response().body, pattern(3000))
            self.assertEqual(json.loads(client.response().body)["body_length"], 5000)
            self.assertEqual(client.response().body, b"ok\n")
            self.assertEqual(client.response().body, pattern(70000))

    def test_expect_continue(self):
        with Client(self.port) as client:
            client.send(request("POST", "/echo", headers=[("Expect", "100-continue"), ("Content-Length", "5")]))
            time.sleep(0.2)
            client.send(b"hello")
            found = client.response()
            self.assertEqual(client.interim, [100])
            self.assertEqual(json.loads(found.body)["body_length"], 5)
        found = self.exchange(request("POST", "/echo", headers=[("Expect", "something-else"), ("Content-Length", "5")]))
        self.assertEqual(found.status, 417)

    def test_early_response_from_a_backend_that_closes(self):
        # The rest of the upload is read and dropped, and the connection
        # goes on to carry another request.
        with Client(self.port) as client:
            client.send(request("POST", "/early", headers=[("Content-Length", "500000")]) + b"x" * 1000)
            found = client.response()
            self.assertEqual((found.status, found.body), (403, b"early\n"))
            client.send(b"x" * 499000 + request(target="/bytes/10"))
            self.assertEqual(client.response().body, pattern(10))

    def test_early_response_from_a_backend_that_stays(self):
        # The backend is sent the rest of the upload, and both connections
        # go on to carry another request.
        before = self.a.connections
        with Client(self.port) as client:
            for _ in range(3):
                client.send(request("POST", "/early-keep", headers=[("Content-Length", "500000")]) + b"x" * 1000)
                found = client.response()
                self.assertEqual((found.status, found.body), (200, b"early\n"))
                client.send(b"x" * 499000 + request(target="/echo"))
                seen = json.loads(client.response().body)
                self.assertEqual(seen["body_length"], 0)
        self.assertLessEqual(self.a.connections - before, 1)

    def test_early_response_to_a_client_that_stalls(self):
        with Client(self.port) as client:
            client.send(request("POST", "/early", headers=[("Content-Length", "500000")]) + b"x" * 1000)
            self.assertEqual(client.response().status, 403)
            started = time.time()
            self.assertTrue(client.ended(timeout=4))
            self.assertGreater(time.time() - started, 0.5)

    def test_early_response_to_a_chunked_upload(self):
        with Client(self.port) as client:
            client.send(request("POST", "/early", headers=[("Transfer-Encoding", "chunked")]) + b"5\r\nhello\r\n")
            self.assertEqual(client.response().status, 403)
            client.send(chunked(b"y" * 100000, 4096) + request(target="/bytes/10"))
            self.assertEqual(client.response().body, pattern(10))

    def test_body_limits(self):
        big = request("POST", "/small/echo", host="other.test", headers=[("Content-Length", "1025")])
        self.assertEqual(self.exchange(big).status, 413)
        ok = request("POST", "/small/echo", host="other.test", body=b"x" * 1024)
        self.assertEqual(self.exchange(ok).status, 200)
        data = request("POST", "/small/echo", host="other.test", headers=[("Transfer-Encoding", "chunked")]) + chunked(b"x" * 3000, 500)
        with Client(self.port) as client:
            client.send(data)
            self.assertEqual(client.response().status, 413)
            self.assertTrue(client.ended())


class Connections(ProxyCase):
    def test_keepalive_to_client_and_backend(self):
        before = self.a.connections
        with Client(self.port) as client:
            numbers = set()
            for _ in range(20):
                client.send(request(target="/echo"))
                numbers.add(json.loads(client.response().body)["connection"])
        # One worker serves this client and keeps one connection for it.
        self.assertEqual(len(numbers), 1, numbers)
        self.assertLessEqual(self.a.connections - before, 1)

    def test_without_keepalive_each_request_connects(self):
        with Client(self.port) as client:
            numbers = []
            for _ in range(5):
                client.send(request(target="/nokeep/echo"))
                seen = json.loads(client.response().body)
                numbers.append(seen["connection"])
                self.assertIn(["Connection", "close"], seen["headers"])
        self.assertEqual(len(set(numbers)), 5)

    def test_client_asks_to_close(self):
        with Client(self.port) as client:
            client.send(request(target="/bytes/10", headers=[("Connection", "close")]))
            found = client.response()
            self.assertEqual(found.get("Connection"), "close")
            self.assertTrue(client.ended())

    def test_backend_that_closes_between_requests(self):
        with Client(self.port) as client:
            for round in range(40):
                client.send(request(target="/once-then-close"))
                self.assertEqual(client.response().body, b"once\n", round)
                client.send(request(target="/bytes/100"))
                self.assertEqual(client.response().body, pattern(100), round)

    def test_idle_client_is_closed(self):
        with Client(self.port) as client:
            client.send(request(target="/healthz"))
            client.response()
            started = time.time()
            self.assertTrue(client.ended(timeout=5))
            self.assertGreater(time.time() - started, 1.5)

    def test_slow_head_is_refused(self):
        with Client(self.port) as client:
            client.send(b"GET /echo HTTP/1.1\r\nHost: example.test\r\n")
            for _ in range(8):
                time.sleep(0.25)
                try:
                    client.send(b"X-Slow: 1\r\n")
                except OSError:
                    break
            data = client.everything(timeout=3)
            self.assertTrue(data.startswith(b"HTTP/1.1 408 "), data[:80])

    def test_slow_body_is_refused(self):
        with Client(self.port) as client:
            client.send(request("POST", "/echo", headers=[("Content-Length", "100")]) + b"x" * 10)
            data = client.everything(timeout=4)
            self.assertTrue(data.startswith(b"HTTP/1.1 408 "), data[:80])

    def test_client_leaves_mid_upload(self):
        for _ in range(10):
            client = Client(self.port)
            client.send(request("POST", "/echo", headers=[("Content-Length", "100000")]) + b"x" * 5000)
            client.close()

    def test_client_leaves_mid_download(self):
        for _ in range(10):
            client = Client(self.port)
            client.send(request(target="/bytes/5000000"))
            client.sock.recv(1000)
            client.close()

    def test_more_clients_than_slots(self):
        results = []

        def one():
            try:
                with Client(self.port, timeout=30) as client:
                    client.send(request(target="/slow/30"))
                    results.append(client.response().status)
            except Exception as problem:
                results.append(repr(problem))

        threads = [threading.Thread(target=one) for _ in range(200)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(results, [200] * 200)

    def test_many_slow_readers(self):
        size = 1_500_000
        results = []

        def one():
            try:
                with Client(self.port, timeout=60) as client:
                    client.send(request(target="/bytes/%d" % size))
                    # Read slowly at first, so the proxy has to hold back.
                    for _ in range(5):
                        client.buffer += client.sock.recv(4096)
                        time.sleep(0.05)
                    results.append(client.response().body == pattern(size))
            except Exception as problem:
                results.append(repr(problem))

        threads = [threading.Thread(target=one) for _ in range(48)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(results, [True] * 48)


class Backends(ProxyCase):
    def test_dead_backend(self):
        found = self.exchange(request(target="/dead/echo"))
        self.assertEqual(found.status, 502)
        self.assertEqual(found.get("Server"), "ratgnix")

    def test_next_backend_after_a_refused_connect(self):
        for _ in range(8):
            seen = self.echo(request(target="/half/echo"))
            self.assertEqual(seen["origin"], "a")

    def test_backup(self):
        for _ in range(4):
            seen = self.echo(request(target="/backup/echo"))
            self.assertEqual(seen["origin"], "b")

    def test_round_robin(self):
        counts = {"a": 0, "b": 0}
        with Client(self.port) as client:
            for _ in range(40):
                client.send(request(target="/pool/echo"))
                counts[json.loads(client.response().body)["origin"]] += 1
        self.assertEqual(counts, {"a": 20, "b": 20})

    def test_least_conn(self):
        # Hold four requests on whichever backends they land on, then see
        # that the two backends were given two each.
        held = []
        for _ in range(4):
            client = Client(self.port)
            client.send(request(target="/least/slow/600"))
            held.append(client)
            time.sleep(0.05)
        origins = sorted(client.response().get("X-Origin") for client in held)
        for client in held:
            client.close()
        self.assertEqual(origins, ["a", "a", "b", "b"])

    def test_cut_short_responses_are_not_passed_off_as_whole(self):
        for target in ("/cut-length/1000", "/cut-chunked"):
            with Client(self.port) as client:
                client.send(request(target=target))
                with self.assertRaisesRegex(Incomplete, "ended inside", msg=target):
                    client.response()

    def test_bad_body_before_downstream_write_gets_502(self):
        # The head and bad chunk are delivered in the same loopback write.
        # A previous response on the client must not affect this decision.
        with Client(self.port) as client:
            client.send(request(target="/healthz"))
            self.assertEqual(client.response().status, 200)
            client.send(request(target="/bad-chunk"))
            self.assertEqual(client.response().status, 502)
            self.assertTrue(client.ended())

    def test_malformed_responses(self):
        for target in ("/garbage", "/huge-head", "/te-cl", "/two-lengths", "/lf-only", "/drop", "/reset", "/interim/20"):
            found = self.exchange(request(target=target))
            self.assertEqual(found.status, 502, target)

    def test_interim_responses(self):
        found = self.exchange(request(target="/interim/3"))
        self.assertEqual((found.status, found.body), (200, b"after interim\n"))

    def test_backend_timeout(self):
        started = time.time()
        found = self.exchange(request(target="/quick/hang"))
        self.assertEqual(found.status, 504)
        self.assertLess(time.time() - started, 3)

    def test_post_is_not_sent_twice(self):
        before = self.a.requests
        found = self.exchange(request("POST", "/drop", body=b"once"))
        self.assertEqual(found.status, 502)
        self.assertEqual(self.a.requests - before, 1)


class Rejections(ProxyCase):
    def test_rejected_requests(self):
        for what, data, status in REJECTED:
            before = self.a.requests, self.b.requests
            with Client(self.port) as client:
                client.send(data)
                found = client.response()
                self.assertEqual(found.status, status, what)
                self.assertEqual(found.get("Connection"), "close", what)
                self.assertTrue(client.ended(), what)
            if what not in BAD_BODY:
                # A bad body is found after the head has gone on. Everything
                # else is refused before the backend hears of it.
                self.assertEqual((self.a.requests, self.b.requests), before, what)

    def test_nothing_follows_a_rejected_request(self):
        # The second request must not be read as if it stood alone.
        smuggled = b"GET /echo?smuggled HTTP/1.1\r\nHost: a\r\n\r\n"
        for what, data, status in REJECTED:
            before_a, before_b = self.a.requests, self.b.requests
            answer = once(self.port, data + smuggled)
            self.assertEqual(answer.count(b"HTTP/1.1 "), 1, what)
            self.assertNotIn(b"smuggled", answer, what)
            seen = self.a.heads_since(before_a) + self.b.heads_since(before_b)
            self.assertFalse(any(b"smuggled" in head for head in seen), what)

    def test_leading_empty_lines(self):
        found = self.exchange(b"\r\n\r\n" + request(target="/healthz"))
        self.assertEqual(found.status, 200)

    def test_request_fragments(self):
        data = request("POST", "/echo", headers=[("X-A", "1"), ("X-B", "2")], body=b"hello")
        for size in (1, 2, 3, 5, 7):
            with Client(self.port) as client:
                for at in range(0, len(data), size):
                    client.send(data[at:at + size])
                    if size == 1 and at % 8 == 0:
                        time.sleep(0.001)
                self.assertEqual(json.loads(client.response().body)["body_length"], 5)

    def test_mutated_requests(self):
        """The proxy answers or closes, whatever arrives, and what it sends
        on is always well formed."""
        seeds = [
            request(target="/echo?a=b", headers=[("Accept", "*/*"), ("X-Forwarded-For", "1.2.3.4")]),
            request("POST", "/echo", headers=[("Content-Type", "text/plain")], body=b"hello world"),
            request("POST", "/echo", headers=[("Transfer-Encoding", "chunked")]) + chunked(b"hello world", 4),
            request("HEAD", "/bytes/100", headers=[("Connection", "close, X-Y"), ("X-Y", "1")]),
            b"GET http://example.test/chunked/100/7 HTTP/1.1\r\nHost: example.test\r\n\r\n",
            request("PUT", "/pool/echo", headers=[("Expect", "100-continue")], body=b"abc"),
        ]
        spice = [b"\r", b"\n", b"\r\n", b"\0", b" ", b"\t", b":", b",", b";", b"%", b"/", b"..", b"chunked", b"Content-Length: 3\r\n", b"Transfer-Encoding: chunked\r\n", b"Host: x\r\n", b"0\r\n\r\n", b"\xff", b"HTTP/1.1", b"ffffffffffffffff", b"-1"]
        rng = random.Random(20261218)
        for round in range(1500):
            data = bytearray(rng.choice(seeds))
            for _ in range(rng.randint(1, 4)):
                kind = rng.randint(0, 5)
                at = rng.randrange(len(data) + 1)
                if kind == 0 and at < len(data):
                    data[at] = rng.randrange(256)
                elif kind == 1:
                    data[at:at] = rng.choice(spice)
                elif kind == 2:
                    del data[at:at + rng.randint(1, 8)]
                elif kind == 3:
                    end = rng.randrange(at, len(data) + 1)
                    data[at:at] = data[at:end]
                elif kind == 4:
                    del data[at:]
                else:
                    data[at:at] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 6)))
            answer = once(self.port, bytes(data), timeout=4)
            if answer:
                self.assertRegex(answer[:13], rb"^HTTP/1\.1 [1-5][0-9][0-9] ", bytes(data))
            if round % 100 == 0:
                self.assertTrue(self.proxy.alive(), bytes(data))
        self.assertEqual(self.a.malformed, [])
        self.assertEqual(self.b.malformed, [])


class Stopping(unittest.TestCase):
    def test_graceful_stop(self):
        a = Origin("a")
        port = free_port()
        proxy = Proxy(CONFIG % {"a": a.port, "b": a.port, "dead": free_port(), "port": port}, port)
        try:
            busy = Client(port)
            self.addCleanup(busy.close)
            busy.send(request(target="/slow/700"))
            idle = Client(port)
            self.addCleanup(idle.close)
            idle.send(request(target="/healthz"))
            idle.response()
            time.sleep(0.1)
            proxy.signal(signal.SIGTERM)
            # The idle connection is closed, the busy one is finished.
            self.assertTrue(idle.ended(timeout=3))
            found = busy.response()
            self.assertEqual((found.status, found.body), (200, b"slow\n"))
            self.assertEqual(found.get("Connection"), "close")
            self.assertEqual(proxy.wait(10), 0)
            with self.assertRaises(OSError):
                socket.create_connection(("127.0.0.1", port), timeout=1)
        finally:
            proxy.stop()
            a.close()

    def test_stop_gives_up_after_the_timeout(self):
        a = Origin("a")
        port = free_port()
        config = (CONFIG % {"a": a.port, "b": a.port, "dead": free_port(), "port": port}).replace("worker_shutdown_timeout 5s", "worker_shutdown_timeout 1s")
        proxy = Proxy(config, port)
        try:
            busy = Client(port)
            self.addCleanup(busy.close)
            busy.send(request(target="/hang"))
            time.sleep(0.2)
            started = time.time()
            proxy.signal(signal.SIGTERM)
            self.assertEqual(proxy.wait(10), 0)
            self.assertLess(time.time() - started, 4)
        finally:
            proxy.stop()
            a.close()

    def test_bad_configuration_is_refused(self):
        import subprocess
        import tempfile
        from harness import BINARY

        for text in ("http { server { listen 127.0.0.1:1; gzip on; } }", "http {", "events { worker_connections 0; }"):
            with tempfile.NamedTemporaryFile("w", suffix=".conf") as out:
                out.write(text)
                out.flush()
                done = subprocess.run([BINARY, "-t", "-c", out.name], capture_output=True)
                self.assertEqual(done.returncode, 1, text)
                self.assertIn(b"line ", done.stdout + done.stderr, text)


if __name__ == "__main__":
    unittest.main()
