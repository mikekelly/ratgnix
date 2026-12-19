"""HTTP/2 against the running proxy: requests and responses through real
backends, flow control in both directions, and what a hostile client gets
for its trouble."""

import hashlib
import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import threading
import time
import unittest

import h2lib
from h2lib import (CONTINUATION, DATA, END_HEADERS, END_STREAM, HEADERS, PING, PRIORITY, RST_STREAM, SETTINGS,
                   WINDOW_UPDATE, Closed, Connection, frame)
from harness import Client, Proxy, free_port, request
from origin import Origin, pattern

NO_ERROR, PROTOCOL_ERROR, INTERNAL_ERROR, FLOW_CONTROL_ERROR = 0, 1, 2, 3
STREAM_CLOSED, FRAME_SIZE_ERROR, REFUSED_STREAM, COMPRESSION_ERROR, ENHANCE_YOUR_CALM = 5, 6, 7, 9, 11

GET = [(b":method", b"GET"), (b":scheme", b"http"), (b":authority", b"example.test")]


class Live(unittest.TestCase):
    def start(self, server="", slots=600, events="", http=""):
        self.origin = Origin("a")
        self.addCleanup(self.origin.close)
        port = free_port()
        proxy = Proxy("""
            events { worker_connections %d; %s }
            worker_shutdown_timeout 2s;
            http {
                upstream app { server 127.0.0.1:%d; keepalive 8; }
                server {
                    listen 127.0.0.1:%d;
                    http2 on;
                    %s
                    location / { proxy_pass http://app; }
                    location = /hello { return 200 "hello\\n"; }
                    location = /nothing { return 204; }
                    location = /moved { return 301 "/hello"; add_header X-Why "moved"; }
                }
                %s
            }
        """ % (slots, events, self.origin.port, port, server, http.replace("PORT", str(port))), port)
        self.addCleanup(self.stop, proxy)
        self.proxy = proxy
        self.port = port
        return port

    def stop(self, proxy):
        self.assertEqual(proxy.stop(), 0)

    def connect(self, **options):
        connection = Connection(self.port, **options)
        self.addCleanup(connection.close)
        return connection

    def echo(self, response):
        self.assertEqual(response.status, 200, response.fields)
        self.assertTrue(response.ended)
        return json.loads(response.body)

    def usable(self, connection):
        """The connection still carries a request after whatever happened."""
        response = connection.wait(connection.get(b"/hello"))
        self.assertEqual((response.status, response.body, response.reset), (200, b"hello\n", None))


class Requests(Live):
    def test_get(self):
        self.start()
        connection = self.connect()
        seen = self.echo(connection.wait(connection.get(b"/echo/1?x=y", extra=[(b"x-thing", b"one"), (b"cookie", b"a=1"), (b"cookie", b"b=2")])))
        self.assertEqual((seen["method"], seen["target"], seen["framing"], seen["body_length"]), ("GET", "/echo/1?x=y", "none", 0))
        headers = {name.lower(): value for name, value in seen["headers"]}
        self.assertEqual(headers["host"], "app")
        self.assertEqual(headers["x-thing"], "one")
        self.assertEqual(headers["cookie"], "a=1; b=2")
        self.assertTrue(connection.settings_acked)
        self.assertEqual(connection.settings, {3: 128, 4: 16384, 6: 16384})

    def test_responses_of_the_proxy_itself(self):
        self.start()
        connection = self.connect()
        hello = connection.wait(connection.get(b"/hello"))
        self.assertEqual((hello.status, hello.body, hello.get(b"content-length")), (200, b"hello\n", [b"6"]))
        self.assertEqual(hello.get(b"server"), [b"ratgnix"])
        head = connection.wait(connection.headers([(b":method", b"HEAD"), (b":scheme", b"http"), (b":path", b"/hello"), (b":authority", b"x")]))
        self.assertEqual((head.status, head.body, head.get(b"content-length"), head.ended), (200, b"", [b"6"], True))
        nothing = connection.wait(connection.get(b"/nothing"))
        self.assertEqual((nothing.status, nothing.body, nothing.get(b"content-length"), nothing.get(b"content-type")), (204, b"", [], []))
        moved = connection.wait(connection.get(b"/moved"))
        self.assertEqual((moved.status, moved.get(b"x-why"), moved.get(b"location")), (301, [b"moved"], [b"/hello"]))
        # Only DATA frames carry a body, and each stream ends exactly once.
        ends = [stream for kind, flags, stream, _ in connection.frames if kind in (DATA, HEADERS) and flags & END_STREAM]
        self.assertEqual(sorted(ends), [1, 3, 5, 7])

    def test_bodies_up(self):
        self.start()
        connection = self.connect()
        for size in (0, 1, 16384, 16385, 70000, 300000):
            body = pattern(size)
            for length in (True, False):
                seen = self.echo(connection.wait(connection.post(b"/echo", body, length=length), timeout=20))
                self.assertEqual(seen["body_sha256"], hashlib.sha256(body).hexdigest(), (size, length))
                self.assertEqual(seen["framing"], "length" if length else "chunked", (size, length))

    def test_bodies_down(self):
        self.start()
        connection = self.connect()
        for path, size in ((b"/bytes/0", 0), (b"/bytes/1", 1), (b"/bytes/300000", 300000), (b"/chunked/70000/999", 70000),
                           (b"/close/50000", 50000), (b"/dribble/40000", 40000)):
            response = connection.wait(connection.get(path), timeout=20)
            self.assertEqual((response.status, response.reset, len(response.body)), (200, None, size), path)
            self.assertEqual(response.body, pattern(size), path)
            self.assertIsNone(response.trailers)
        for status in (204, 304):
            response = connection.wait(connection.get(b"/status/%d" % status))
            self.assertEqual((response.status, response.body, response.ended), (status, b"", True))
        head = connection.wait(connection.headers([(b":method", b"HEAD"), (b":scheme", b"http"), (b":path", b"/bytes/5000"), (b":authority", b"x")]))
        self.assertEqual((head.status, head.body, head.get(b"content-length")), (200, b"", [b"5000"]))
        self.usable(connection)

    def test_many_streams_at_once(self):
        self.start()
        connection = self.connect()
        sizes = {}
        for index in range(100):
            sizes[connection.get(b"/bytes/%d" % (index * 977))] = index * 977
        uploads = {}
        for index in range(20):
            body = pattern(3000 * index + 5)
            uploads[connection.post(b"/echo", body, length=index % 2 == 0)] = body
        for stream, size in sizes.items():
            response = connection.wait(stream, timeout=30)
            self.assertEqual((response.status, response.body), (200, pattern(size)), stream)
        for stream, body in uploads.items():
            self.assertEqual(self.echo(connection.wait(stream, timeout=30))["body_sha256"], hashlib.sha256(body).hexdigest())

    def test_a_body_sent_before_the_settings_are_read(self):
        self.start()
        body = pattern(60000)
        fields = [(b":method", b"POST"), (b":scheme", b"http"), (b":path", b"/echo"), (b":authority", b"x")]
        flight = h2lib.PREFACE + h2lib.settings() + frame(HEADERS, END_HEADERS, 1, h2lib.encode(fields))
        for at in range(0, len(body), 16384):
            last = at + 16384 >= len(body)
            flight += frame(DATA, END_STREAM if last else 0, 1, body[at:at + 16384])
        flight += frame(HEADERS, END_HEADERS | END_STREAM, 3, h2lib.encode(GET + [(b":path", b"/hello")]))
        connection = self.connect(preface=False)
        connection.send(flight)
        self.assertEqual(self.echo(connection.wait(1, timeout=20))["body_sha256"], hashlib.sha256(body).hexdigest())
        self.assertEqual(connection.wait(3).body, b"hello\n")

    def test_padding_priority_and_continuation(self):
        self.start()
        connection = self.connect()
        block = h2lib.encode([(b":method", b"POST"), (b":scheme", b"http"), (b":path", b"/echo"), (b":authority", b"x"), (b"x-long", b"v" * 3000)])
        padded = bytes([7]) + struct.pack(">IB", 0, 200) + block[:100] + bytes(7)
        connection.send(frame(HEADERS, h2lib.PADDED | h2lib.HAS_PRIORITY, 1, padded))
        for at in range(100, len(block), 1000):
            connection.send(frame(CONTINUATION, END_HEADERS if at + 1000 >= len(block) else 0, 1, block[at:at + 1000]))
        connection.send(frame(PRIORITY, 0, 1, struct.pack(">IB", 0, 16)))
        connection.send(frame(DATA, h2lib.PADDED, 1, bytes([5]) + b"hello" + bytes(5)))
        connection.send(frame(0x40, 0, 1, b"an unknown frame type is ignored"))
        connection.send(frame(DATA, h2lib.PADDED | END_STREAM, 1, bytes([0]) + b" world"))
        seen = self.echo(connection.wait(1))
        self.assertEqual((seen["body_length"], seen["body_sha256"]), (11, hashlib.sha256(b"hello world").hexdigest()))
        self.assertEqual(dict((name.lower(), value) for name, value in seen["headers"])["x-long"], "v" * 3000)

    def test_trailers_end_a_request(self):
        self.start()
        connection = self.connect()
        stream = connection.headers([(b":method", b"POST"), (b":scheme", b"http"), (b":path", b"/echo"), (b":authority", b"x"), (b"te", b"trailers")], end_stream=False)
        connection.data(stream, b"abc", end_stream=False)
        connection.headers([(b"x-sum", b"1")], stream=stream)
        seen = self.echo(connection.wait(stream))
        self.assertEqual((seen["body_length"], seen["framing"]), (3, "chunked"))

    def test_expect_continue(self):
        self.start()
        connection = self.connect()
        fields = [(b":method", b"POST"), (b":scheme", b"http"), (b":path", b"/echo"), (b":authority", b"x"), (b"expect", b"100-continue"), (b"content-length", b"4")]
        stream = connection.headers(fields, end_stream=False)
        deadline = time.monotonic() + 5
        while not connection.response(stream).heads and time.monotonic() < deadline:
            connection.read_some(1)
        self.assertEqual(connection.response(stream).heads, [[(b":status", b"100")]])
        connection.data(stream, b"body")
        response = connection.wait(stream)
        self.assertEqual(len(response.heads), 2)
        self.assertEqual(self.echo(response)["body_length"], 4)

    def test_interim_responses_of_a_backend_are_dropped(self):
        self.start()
        connection = self.connect()
        response = connection.wait(connection.get(b"/interim/3"))
        self.assertEqual((len(response.heads), response.status, response.body), (1, 200, b"after interim\n"))

    def test_servers_are_chosen_by_authority(self):
        self.start(http='server { listen 127.0.0.1:PORT; server_name other.test; location / { return 200 "other\\n"; } }')
        connection = self.connect()
        self.assertEqual(connection.wait(connection.get(b"/hello", authority=b"other.test")).body, b"other\n")
        self.assertEqual(connection.wait(connection.get(b"/hello", authority=b"example.test")).body, b"hello\n")

    def test_http1_on_the_same_listener(self):
        self.start()
        with Client(self.port) as client:
            client.send(request(target="/hello"))
            self.assertEqual(client.response().body, b"hello\n")
            client.send(request("PUT", target="/echo", body=b"P"))
            self.assertEqual(client.response().status, 200)
        # A preface that comes a byte at a time is still one.
        connection = self.connect(preface=False)
        for byte in h2lib.PREFACE + h2lib.settings():
            connection.send(bytes([byte]))
            time.sleep(0.002)
        self.usable(connection)

    def test_the_preface_means_nothing_where_http2_is_off(self):
        plain = free_port()
        self.start(http='server { listen 127.0.0.1:%d; location / { return 200 "plain\\n"; } }' % plain)
        with socket.create_connection(("127.0.0.1", plain), timeout=5) as raw:
            raw.sendall(h2lib.PREFACE + h2lib.settings())
            answer = raw.recv(4096)
        self.assertTrue(answer.startswith(b"HTTP/1.1 4") or answer.startswith(b"HTTP/1.1 5"), answer[:40])

    @unittest.skipUnless(shutil.which("curl"), "curl is not installed")
    def test_curl(self):
        self.start()
        base = "http://127.0.0.1:%d" % self.port
        run = lambda *args: subprocess.run(["curl", "-sS", "--http2-prior-knowledge", "--max-time", "20"] + list(args), capture_output=True)
        version = subprocess.run(["curl", "--version"], capture_output=True).stdout
        if b"HTTP2" not in version:
            self.skipTest("curl has no HTTP/2")
        got = run("-w", "%{http_version} %{http_code}", base + "/hello")
        self.assertEqual(got.stdout, b"hello\n2 200", got.stderr)
        got = run("-o", "/dev/null", "-w", "%{http_version} %{http_code} %{size_download}", base + "/bytes/2000000")
        self.assertEqual(got.stdout, b"2 200 2000000", got.stderr)
        body = pattern(900000)
        for extra in ([], ["-H", "Transfer-Encoding: chunked"], ["-H", "Expect: 100-continue"]):
            got = subprocess.run(["curl", "-sS", "--http2-prior-knowledge", "--max-time", "20", "--data-binary", "@-", base + "/echo"] + extra,
                                 input=body, capture_output=True)
            self.assertEqual(json.loads(got.stdout)["body_sha256"], hashlib.sha256(body).hexdigest(), got.stderr)
        got = run("-I", base + "/bytes/777")
        self.assertIn(b"HTTP/2 200", got.stdout)
        self.assertIn(b"content-length: 777", got.stdout)
        got = run("-w", "%{http_code}", base + "/hello", base + "/nothing", base + "/status/404")
        self.assertEqual(got.stdout, b"hello\n200204status 404\n404", got.stderr)


class Windows(Live):
    def test_a_response_waits_for_the_clients_windows(self):
        self.start()
        connection = self.connect(credit=False)
        stream = connection.get(b"/bytes/200000")
        other = connection.get(b"/bytes/1000")
        while connection.read_some(0.5):
            pass
        response = connection.response(stream)
        # The connection's window is spent, between the two streams.
        self.assertEqual(len(response.body) + len(connection.response(other).body), 65535)
        self.assertFalse(response.ended)
        connection.send(h2lib.window_update(0, 1000))
        while connection.read_some(0.5):
            pass
        self.assertEqual(len(response.body) + len(connection.response(other).body), 65535 + 1000)
        connection.send(h2lib.window_update(0, 1 << 20) + h2lib.window_update(stream, 1 << 20))
        self.assertEqual(connection.wait(stream, timeout=20).body, pattern(200000))
        self.assertEqual(connection.wait(other).body, pattern(1000))

    def test_a_stream_window_holds_only_its_stream(self):
        self.start()
        connection = self.connect(own_settings=[(4, 1000)], credit=False)
        connection.send(h2lib.window_update(0, 1 << 24))
        slow = connection.get(b"/bytes/5000")
        while connection.read_some(0.3):
            pass
        self.assertEqual(connection.response(slow).body, pattern(5000)[:1000])
        self.usable(connection)
        # A larger initial window reaches the stream that is open.
        connection.send(h2lib.settings([(4, 3000)]))
        while connection.read_some(0.3):
            pass
        self.assertEqual(len(connection.response(slow).body), 3000)
        connection.send(h2lib.window_update(slow, 100000))
        self.assertEqual(connection.wait(slow).body, pattern(5000))

    def test_a_small_window_is_served(self):
        self.start()
        connection = self.connect(own_settings=[(4, 100)])
        response = connection.wait(connection.get(b"/bytes/20000"), timeout=20)
        self.assertEqual(response.body, pattern(20000))

    def test_dribbling_windows_end_the_connection(self):
        self.start()
        connection = self.connect(own_settings=[(4, 1)], credit=False)
        connection.send(h2lib.window_update(0, 1 << 24))
        stream = connection.get(b"/bytes/100000")
        response = connection.response(stream)
        # A byte of window at a time, each asked for once the last came.
        # Updates that come together are served together, which is no harm.
        try:
            for count in range(1, 3000):
                connection.send(h2lib.window_update(stream, 1))
                while len(response.body) < count + 1 and connection.goaway is None:
                    self.assertTrue(connection.read_some(5), "no DATA or GOAWAY within five seconds")
                if connection.goaway is not None:
                    break
        except Closed:
            pass
        self.assertEqual(connection.goaway and connection.goaway[1], ENHANCE_YOUR_CALM)
        self.assertGreater(len(response.body), 900)
        self.assertLess(len(response.body), 1200)
        self.assertTrue(connection.closed or connection.wait_closed(5))

    def test_a_client_that_sends_past_its_window(self):
        self.start()
        connection = self.connect()
        connection.ping()
        self.assertTrue(connection.settings_acked)
        stream = connection.headers([(b":method", b"POST"), (b":scheme", b"http"), (b":path", b"/slow-read"), (b":authority", b"x")], end_stream=False)
        connection.ping()
        # Separate sends can race valid WINDOW_UPDATEs from the worker.
        # Queue both frames in one small read before letting it run.
        self.proxy.signal(signal.SIGSTOP)
        try:
            _, status = os.waitpid(self.proxy.process.pid, os.WUNTRACED)
            self.assertTrue(os.WIFSTOPPED(status))
            window = connection.settings[4]
            connection.send(frame(DATA, 0, stream, bytes(window)) + frame(DATA, 0, stream, b"x"))
        finally:
            self.proxy.signal(signal.SIGCONT)
        self.assertEqual(connection.wait(stream).reset, FLOW_CONTROL_ERROR)
        connection.send(frame(DATA, END_STREAM, stream, b"still in flight"))
        self.usable(connection)
        resets = [payload for kind, _, where, payload in connection.frames if kind == RST_STREAM and where == stream]
        self.assertEqual(resets, [struct.pack(">I", FLOW_CONTROL_ERROR)])

    def test_padding_is_given_back(self):
        self.start(server="client_body_timeout 5s;")
        connection = self.connect()
        connection.ping()
        stream = connection.headers([(b":method", b"POST"), (b":scheme", b"http"), (b":path", b"/echo"), (b":authority", b"x")], end_stream=False)
        # Frames of nothing but padding spend the stream's whole window.
        for _ in range(64):
            connection.send(frame(DATA, h2lib.PADDED, stream, bytes([255]) + bytes(255)))
        connection.ping(b"pingpong")
        while connection.read_some(0.3):
            pass
        given = sum(struct.unpack(">I", payload)[0] for kind, _, where, payload in connection.frames if kind == WINDOW_UPDATE and where == stream)
        self.assertEqual(given, 64 * 256)
        connection.windows[stream] = 16384
        connection.data(stream, pattern(20000))
        self.assertEqual(self.echo(connection.wait(stream))["body_sha256"], hashlib.sha256(pattern(20000)).hexdigest())

    def test_window_updates_that_overflow_or_add_nothing(self):
        self.start()
        connection = self.connect()
        connection.send(h2lib.window_update(0, 0x7FFFFFFF))
        self.assertEqual(connection.wait_goaway(), FLOW_CONTROL_ERROR)
        connection = self.connect()
        connection.send(h2lib.window_update(0, 0))
        self.assertEqual(connection.wait_goaway(), PROTOCOL_ERROR)
        connection = self.connect(credit=False)
        stream = connection.get(b"/slow/300")
        connection.send(h2lib.window_update(stream, 0))
        self.assertEqual(connection.wait(stream).reset, PROTOCOL_ERROR)
        stream = connection.get(b"/slow/300")
        connection.send(h2lib.window_update(stream, 0x7FFFFFFF))
        self.assertEqual(connection.wait(stream).reset, FLOW_CONTROL_ERROR)
        self.usable(connection)
        connection.send(h2lib.settings([(4, 0x80000000)]))
        self.assertEqual(connection.wait_goaway(), FLOW_CONTROL_ERROR)

    def test_repeated_window_settings_respect_intermediate_limits_and_error_order(self):
        self.start()
        for settings, code in (
                ([(4, 0), (4, 65536), (4, 0)], FLOW_CONTROL_ERROR),
                ([(4, 65536), (2, 2)], FLOW_CONTROL_ERROR),
                ([(2, 2), (4, 65536)], PROTOCOL_ERROR)):
            connection = self.connect(credit=False)
            stream = connection.get(b"/echo", end_stream=False)
            # A different, smaller window is also live. Only the maximum
            # determines whether all the intermediate changes are legal.
            connection.get(b"/echo", end_stream=False)
            connection.send(h2lib.window_update(stream, 0x7FFFFFFF - 65535) + h2lib.settings(settings))
            self.assertEqual(connection.wait_goaway(), code)

    def test_maximum_number_of_window_settings_moves_each_stream_by_the_net_change(self):
        self.start()
        connection = self.connect(own_settings=[(4, 0)], credit=False)
        streams = [connection.get(b"/bytes/1000") for _ in range(8)]
        connection.ping()
        # 2,730 entries fit in a single frame. No intermediate credit can
        # be spent before the last setting has been applied.
        connection.send(h2lib.settings([(4, 50000), (4, 0)] * 1364 + [(4, 123), (4, 100)]))
        for stream in streams:
            response = connection.response(stream)
            while len(response.body) < 100:
                self.assertTrue(connection.read_some(5))
            self.assertEqual(response.body, pattern(100))
        connection.send(h2lib.settings([(4, 2000)]))
        for stream in streams:
            self.assertEqual(connection.wait(stream).body, pattern(1000))

    def test_a_stalled_stream_times_out_alone(self):
        self.start(server="send_timeout 300ms;")
        connection = self.connect(own_settings=[(4, 0)], credit=False)
        stream = connection.get(b"/bytes/5000")
        self.assertEqual(connection.wait(stream).reset, INTERNAL_ERROR)
        connection.send(h2lib.settings([(4, 65535)]))
        self.usable(connection)


class Faults(Live):
    def refused(self, fields, code=PROTOCOL_ERROR, **more):
        connection = self.connect()
        response = connection.wait(connection.headers(fields, **more))
        self.assertEqual((response.reset, response.heads), (code, []), fields)
        self.usable(connection)

    def test_malformed_requests_are_reset(self):
        self.start()
        path = [(b":path", b"/echo")]
        for fields in (
            GET,
            GET + path + [(b"X-Upper", b"1")],
            GET + path + [(b"connection", b"close")],
            GET + path + [(b"te", b"gzip")],
            GET + path + [(b"transfer-encoding", b"chunked")],
            GET + path + [(b"x", b"a\r\nb: c")],
            GET + path + [(b"x y", b"1")],
            GET + path + [(b":path", b"/other")],
            GET + path + [(b":status", b"200")],
            [(b"x", b"1")] + GET + path,
            GET + [(b":path", b"")],
            GET + path + [(b"x", b" padded")],
            GET + path + [(b"content-length", b"3")],
        ):
            self.refused(fields)
        self.assertEqual(self.origin.requests, 0)

    def test_bad_requests_are_answered(self):
        self.start(server="client_max_body_size 10;")
        connection = self.connect()
        for fields, status in (
            ([(b":method", b"GET"), (b":scheme", b"ftp"), (b":path", b"/echo"), (b":authority", b"x")], 400),
            ([(b":method", b"GET"), (b":scheme", b"http"), (b":path", b"/echo"), (b":authority", b"a b")], 400),
            ([(b":method", b"GET"), (b":scheme", b"http"), (b":path", b"/echo"), (b":authority", b"a"), (b"host", b"b")], 400),
            ([(b":method", b"CONNECT"), (b":authority", b"a:80")], 405),
            (GET + [(b":path", b"/echo/../../x")], 400),
        ):
            response = connection.wait(connection.headers(fields))
            self.assertEqual((response.status, response.reset), (status, None), fields)
        stream = connection.headers([(b":method", b"POST"), (b":scheme", b"http"), (b":path", b"/echo"), (b":authority", b"x"), (b"content-length", b"11")], end_stream=False)
        response = connection.wait(stream)
        self.assertEqual((response.status, response.reset), (413, NO_ERROR))
        stream = connection.post(b"/echo", bytes(11), length=False)
        self.assertEqual(connection.wait(stream).status, 413)
        self.assertEqual(self.origin.malformed, [])
        self.usable(connection)

    def test_a_body_must_match_its_length(self):
        self.start()
        connection = self.connect()
        fields = [(b":method", b"POST"), (b":scheme", b"http"), (b":path", b"/echo"), (b":authority", b"x"), (b"content-length", b"10")]
        short = connection.headers(fields, end_stream=False)
        connection.data(short, b"12345")
        self.assertEqual(connection.wait(short).reset, PROTOCOL_ERROR)
        long = connection.headers(fields, end_stream=False)
        connection.data(long, b"12345678901", end_stream=False)
        self.assertEqual(connection.wait(long).reset, PROTOCOL_ERROR)
        trailers = connection.headers(fields, end_stream=False)
        connection.data(trailers, b"123", end_stream=False)
        connection.headers([(b"x-sum", b"1")], stream=trailers)
        self.assertEqual(connection.wait(trailers).reset, PROTOCOL_ERROR)
        self.usable(connection)

    def test_connection_errors(self):
        self.start()
        get = h2lib.encode(GET + [(b":path", b"/hello")])
        for name, data, code in (
            ("an index that names nothing", frame(HEADERS, END_HEADERS | END_STREAM, 1, b"\xff\x80\x80\x01"), COMPRESSION_ERROR),
            ("a header list that is too large", frame(HEADERS, END_HEADERS | END_STREAM, 1, get + h2lib.encode([(b"x", b"1")] * 200)), ENHANCE_YOUR_CALM),
            ("a header list that is too long", frame(HEADERS, END_HEADERS | END_STREAM, 1, get + h2lib.encode([(b"x", b"v" * 600)] * 26, True)), ENHANCE_YOUR_CALM),
            ("a frame over the limit", frame(DATA, 0, 1, bytes(16385)), FRAME_SIZE_ERROR),
            ("data on a stream that was never opened", frame(DATA, 0, 1, b"x"), PROTOCOL_ERROR),
            ("an even stream", frame(HEADERS, END_HEADERS | END_STREAM, 2, get), PROTOCOL_ERROR),
            ("headers on stream zero", frame(HEADERS, END_HEADERS | END_STREAM, 0, get), PROTOCOL_ERROR),
            ("a continuation of nothing", frame(CONTINUATION, END_HEADERS, 1, get), PROTOCOL_ERROR),
            ("a block that another frame interrupts", frame(HEADERS, END_STREAM, 1, get) + frame(PING, 0, 0, bytes(8)), PROTOCOL_ERROR),
            ("a block that another stream continues", frame(HEADERS, END_STREAM, 1, get) + frame(CONTINUATION, END_HEADERS, 3, b""), PROTOCOL_ERROR),
            ("a pushed request", frame(5, END_HEADERS, 1, bytes(4) + get), PROTOCOL_ERROR),
            ("settings of a broken length", frame(SETTINGS, 0, 0, bytes(5)), FRAME_SIZE_ERROR),
            ("settings on a stream", frame(SETTINGS, 0, 1, b""), PROTOCOL_ERROR),
            ("an acknowledgement that says something", frame(SETTINGS, 1, 0, bytes(6)), FRAME_SIZE_ERROR),
            ("push switched to nonsense", h2lib.settings([(2, 2)]), PROTOCOL_ERROR),
            ("a frame size below the least", h2lib.settings([(5, 16383)]), PROTOCOL_ERROR),
            ("a short ping", frame(PING, 0, 0, bytes(7)), FRAME_SIZE_ERROR),
            ("a ping on a stream", frame(PING, 0, 1, bytes(8)), PROTOCOL_ERROR),
            ("a reset of a stream that was never opened", h2lib.rst_stream(1, 0), PROTOCOL_ERROR),
            ("a short reset", frame(RST_STREAM, 0, 1, bytes(3)), FRAME_SIZE_ERROR),
            ("a window update of the wrong size", frame(WINDOW_UPDATE, 0, 0, bytes(5)), FRAME_SIZE_ERROR),
            ("a window for a stream that was never opened", h2lib.window_update(1, 5), PROTOCOL_ERROR),
            ("padding longer than the frame", frame(HEADERS, END_HEADERS | h2lib.PADDED, 1, bytes([200]) + get), PROTOCOL_ERROR),
            ("a priority on stream zero", frame(PRIORITY, 0, 0, bytes(5)), PROTOCOL_ERROR),
            ("a table size update over the limit", frame(HEADERS, END_HEADERS | END_STREAM, 1, b"\x3f\xe2\x1f" + get), COMPRESSION_ERROR),
        ):
            connection = self.connect()
            connection.send(data)
            self.assertEqual(connection.wait_goaway(), code, name)
            self.assertTrue(connection.wait_closed(5), name)
        connection = self.connect(preface=False)
        connection.send(h2lib.PREFACE + frame(PING, 0, 0, bytes(8)))
        self.assertEqual(connection.wait_goaway(), PROTOCOL_ERROR, "a first frame that isn't settings")
        connection = self.connect()
        self.usable(connection)

    def test_stream_errors_leave_the_connection(self):
        self.start()
        connection = self.connect()
        get = h2lib.encode(GET + [(b":path", b"/hello")])
        connection.send(frame(HEADERS, END_HEADERS | END_STREAM | h2lib.HAS_PRIORITY, 1, struct.pack(">IB", 1, 0) + get))
        self.assertEqual(connection.wait(1).reset, PROTOCOL_ERROR)
        # On an open stream, bad priority information resets just that stream.
        connection.headers(GET + [(b":path", b"/echo")], stream=3, end_stream=False)
        connection.send(frame(PRIORITY, 0, 3, struct.pack(">IB", 3, 0)))
        self.assertEqual(connection.wait(3).reset, PROTOCOL_ERROR)
        connection.headers(GET + [(b":path", b"/echo")], stream=5, end_stream=False)
        connection.send(frame(PRIORITY, 0, 5, bytes(4)))
        self.assertEqual(connection.wait(5).reset, FRAME_SIZE_ERROR)
        done = connection.get(b"/hello", stream=7)
        self.assertEqual(connection.wait(done).body, b"hello\n")
        connection.send(frame(DATA, END_STREAM, done, b"late"))
        # A discarded block still inserts a dynamic table entry. A later
        # request must decode index 62 even though this stream has ended.
        insert = b"\x40" + h2lib.string(b"x-state") + h2lib.string(b"tracked")
        connection.send(frame(HEADERS, END_HEADERS | END_STREAM, done, insert))
        block = h2lib.encode(GET + [(b":path", b"/echo")]) + b"\xbe"
        connection.send(frame(HEADERS, END_HEADERS | END_STREAM, 9, block))
        self.assertIn(["x-state", "tracked"], self.echo(connection.wait(9))["headers"])
        connection.next_stream = 11
        self.usable(connection)
        self.assertEqual([k for k, _, stream, _ in connection.frames if k == RST_STREAM and stream == done], [])

    def test_cannot_reset_an_idle_stream_on_a_priority_error(self):
        self.start()
        for payload, code in ((struct.pack(">IB", 3, 0), PROTOCOL_ERROR), (bytes(4), FRAME_SIZE_ERROR)):
            connection = self.connect()
            connection.send(frame(PRIORITY, 0, 3, payload))
            self.assertEqual(connection.wait_goaway(1), code)
            self.assertFalse(any(k == RST_STREAM for k, *_ in connection.frames))

    def test_failing_backends(self):
        self.start()
        connection = self.connect()
        for path, cut in ((b"/garbage", False), (b"/drop", False), (b"/huge-head", False), (b"/cut-chunked", True), (b"/cut-length/4000", True), (b"/bad-chunk", True)):
            response = connection.wait(connection.get(path))
            # A response that fails before any of it has left is replaced.
            # One that fails later ends in a reset, never as if it were whole.
            if cut and response.status == 200:
                self.assertEqual((response.reset, response.ended), (INTERNAL_ERROR, False), path)
            else:
                self.assertEqual((response.status, response.reset, response.ended), (502, None, True), path)
        self.usable(connection)
        self.origin.close()
        response = connection.wait(connection.get(b"/echo"))
        self.assertEqual(response.status, 502)
        self.usable(connection)

    def test_a_backend_that_answers_early(self):
        self.start()
        connection = self.connect()
        for path in (b"/early", b"/early-keep"):
            stream = connection.headers([(b":method", b"POST"), (b":scheme", b"http"), (b":path", path), (b":authority", b"x")], end_stream=False)
            connection.data(stream, bytes(1000), end_stream=False)
            response = connection.wait(stream)
            self.assertEqual((response.body, response.ended), (b"early\n", True), path)
        self.usable(connection)

    def test_an_early_answer_while_the_body_is_held_back(self):
        self.early_answer(b"Connection: close\r\n")

    def test_an_early_answer_from_a_backend_that_keeps_its_connection(self):
        # It keeps it and reads no more. The proxy owes such a backend the
        # rest of the body, but not at the price of its client's connection.
        self.early_answer(b"")

    def test_a_large_early_answer_while_the_body_is_held_back(self):
        self.early_answer(b"Connection: close\r\n", size=200000)

    def test_a_large_early_answer_from_a_backend_that_keeps_its_connection(self):
        self.early_answer(b"", size=200000)

    def early_answer(self, fields, size=5000):
        # A backend that takes the head, leaves the body, and then answers
        # with more than the client's window for the stream. The client
        # has sent all that the window it began with allows, which is more
        # than the stream has room for, so a frame of the body waits at
        # the connection. The answer must not wait behind it: the window
        # update that lets the rest go is behind that frame.
        listener = socket.socket()
        self.addCleanup(listener.close)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        listener.bind(("127.0.0.1", 0))
        listener.listen(8)
        answer, over = threading.Event(), threading.Event()
        self.addCleanup(over.set)

        def serve():
            backend, _ = listener.accept()
            with backend:
                head = b""
                while not head.endswith(b"\r\n\r\n"):
                    byte = backend.recv(1)
                    if not byte:
                        return
                    head += byte
                answer.wait(30)
                backend.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: %d\r\n" % size + fields + b"\r\n" + pattern(size))
                over.wait(30)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        self.start(server="client_max_body_size 0; location /raw { proxy_pass http://raw; }",
                   http="upstream raw { server 127.0.0.1:%d; }" % listener.getsockname()[1])
        connection = self.connect(own_settings=[(4, 1000)], credit=False)
        # This client never says it has read the proxy's settings, so the
        # window it may fill stays the one every stream begins with.
        acknowledgment, send = h2lib.settings(ack=True), connection.send
        connection.send = lambda data: None if data == acknowledgment else send(data)
        stream = connection.headers([(b":method", b"POST"), (b":scheme", b"http"), (b":path", b"/raw"), (b":authority", b"x")], end_stream=False)
        sent = 0

        def allowed():
            given = sum(struct.unpack(">I", payload)[0] for kind, _, number, payload in connection.frames
                        if kind == WINDOW_UPDATE and number == stream)
            return 65535 + given - sent

        while True:
            chunk = min(allowed(), connection.window, 16384)
            if chunk > 0:
                connection.send(frame(DATA, 0, stream, bytes(chunk)))
                connection.window -= chunk
                sent += chunk
            elif not connection.read_some(0.5):
                break
        # It is the stream's window that ran out, with more of the body
        # on its way than one stream holds.
        self.assertEqual(allowed(), 0)
        self.assertGreater(connection.window, 0)
        self.assertEqual(connection.response(stream).heads, [])
        answer.set()
        while connection.read_some(0.5):
            pass
        response = connection.response(stream)
        self.assertEqual((len(response.body), response.ended), (1000, False))
        connection.send(h2lib.window_update(0, size + 100000))
        connection.send(h2lib.window_update(stream, size + 100000))
        response = connection.wait(stream, timeout=5)
        self.assertEqual((response.status, response.body, response.ended), (403, pattern(size), True))
        self.usable(connection)

    def test_a_reset_gives_up_the_backend(self):
        self.start()
        connection = self.connect()
        for _ in range(40):
            stream = connection.get(b"/hang")
            connection.ping()
            connection.send(h2lib.rst_stream(stream, 8))
        self.usable(connection)
        self.assertEqual([payload for kind, _, _, payload in connection.frames if kind == RST_STREAM], [])

    def test_clients_that_vanish(self):
        self.start(slots=16)
        for round in range(12):
            connection = Connection(self.port)
            for _ in range(5):
                connection.get(b"/hang")
            connection.post(b"/echo", bytes(10), length=True)
            connection.ping()
            connection.close()
        connection = self.connect()
        deadline = time.monotonic() + 5
        while True:
            response = connection.wait(connection.get(b"/echo"))
            if response.status == 200 or time.monotonic() > deadline:
                break
            time.sleep(0.05)
        self.assertEqual(response.status, 200)


class Limits(Live):
    def test_streams_beyond_the_limit_are_refused(self):
        self.start()
        connection = self.connect()
        connection.ping()
        streams = [connection.get(b"/slow/1500") for _ in range(128)]
        extra = connection.get(b"/hello")
        self.assertEqual(connection.wait(extra).reset, REFUSED_STREAM)
        for stream in streams:
            self.assertEqual(connection.wait(stream, timeout=20).body, b"slow\n")
        self.usable(connection)

    def test_a_full_worker_refuses_streams(self):
        self.start(slots=16)
        connection = self.connect()
        # Half the slots are for clients: the connection and seven streams.
        streams = [connection.get(b"/slow/700") for _ in range(9)]
        results = [connection.wait(stream, timeout=10) for stream in streams]
        self.assertEqual([response.status for response in results[:7]], [200] * 7)
        self.assertEqual([response.reset for response in results[7:]], [REFUSED_STREAM] * 2)
        self.usable(connection)

    def test_requests_per_connection(self):
        self.start(server="keepalive_requests 3;")
        connection = self.connect()
        streams = [connection.get(b"/slow/200") for _ in range(4)]
        self.assertEqual(connection.wait_goaway(), NO_ERROR)
        self.assertEqual(connection.goaway[0], 5)
        for stream in streams[:3]:
            self.assertEqual(connection.wait(stream).body, b"slow\n")
        self.assertTrue(connection.wait_closed(5))
        self.assertEqual(connection.response(streams[3]).heads, [])

    def test_resets_without_end(self):
        self.start()
        connection = self.connect()
        for _ in range(150):
            stream = connection.get(b"/hang")
            connection.send(h2lib.rst_stream(stream, 8))
        self.assertEqual(connection.wait_goaway(), ENHANCE_YOUR_CALM)
        self.assertTrue(connection.wait_closed(5))

    def test_frames_that_carry_nothing(self):
        self.start()
        for flood in (frame(PING, 0, 0, bytes(8)), h2lib.settings(), frame(PRIORITY, 0, 1, struct.pack(">IB", 0, 1)), frame(0x77, 0, 0, bytes(100))):
            connection = self.connect()
            connection.socket.settimeout(10)
            sender = lambda: connection.send(flood * (700000 // len(flood)))
            import threading
            thread = threading.Thread(target=sender, daemon=True)
            thread.start()
            self.assertEqual(connection.wait_goaway(15), ENHANCE_YOUR_CALM)
            connection.close()
            thread.join(5)
        self.usable(self.connect())

    def test_header_blocks_without_end(self):
        self.start()
        connection = self.connect()
        connection.send(frame(HEADERS, 0, 1, b""))
        connection.send(frame(CONTINUATION, 0, 1, b"") * 70)
        self.assertEqual(connection.wait_goaway(), ENHANCE_YOUR_CALM)
        connection = self.connect()
        connection.send(frame(HEADERS, 0, 1, bytes(9000)) + frame(CONTINUATION, 0, 1, bytes(9000)))
        self.assertEqual(connection.wait_goaway(), ENHANCE_YOUR_CALM)

    def test_timeouts(self):
        self.start(server="client_header_timeout 300ms; keepalive_timeout 400ms; client_body_timeout 300ms;")
        idle = self.connect()
        started = time.monotonic()
        self.assertEqual(idle.wait_goaway(), NO_ERROR)
        self.assertTrue(idle.wait_closed(5))
        self.assertLess(time.monotonic() - started, 2)
        # A frame, a header block and a preface that never finish.
        for data in (frame(PING, 0, 0, bytes(8))[:12], frame(HEADERS, 0, 1, b"\x82")):
            connection = self.connect()
            connection.ping()
            connection.send(data)
            self.assertEqual(connection.wait_goaway(), NO_ERROR)
            self.assertTrue(connection.wait_closed(5))
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as raw:
            raw.sendall(h2lib.PREFACE[:10])
            raw.settimeout(3)
            answer = raw.recv(4096)
            self.assertTrue(answer == b"" or answer.startswith(b"HTTP/1.1 408"), answer[:40])
        # A body that stops coming ends its stream and not the connection.
        connection = self.connect()
        stream = connection.headers([(b":method", b"POST"), (b":scheme", b"http"), (b":path", b"/echo"), (b":authority", b"x")], end_stream=False)
        connection.data(stream, b"some", end_stream=False)
        response = connection.wait(stream)
        self.assertEqual(response.status, 408)
        # Streams keep a connection from being idle.
        busy = self.connect()
        self.assertEqual(busy.wait(busy.get(b"/slow/900")).body, b"slow\n")

    def test_stopping(self):
        self.start()
        connection = self.connect()
        slow = connection.get(b"/slow/600")
        connection.ping()
        self.proxy.signal(signal.SIGTERM)
        self.assertEqual(connection.wait_goaway(), NO_ERROR)
        self.assertEqual(connection.wait(slow).body, b"slow\n")
        self.assertTrue(connection.wait_closed(5))
        self.assertEqual(self.proxy.wait(), 0)

    def test_a_preface_that_comes_as_the_proxy_stops(self):
        # A client that was let in before the proxy was told to stop and
        # says only after that it speaks HTTP/2. It is told to go, as
        # every connection was, and opens no stream. The proxy ends when
        # it has gone, and not at worker_shutdown_timeout.
        self.start()
        raw = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        self.addCleanup(raw.close)
        raw.sendall(h2lib.PREFACE[:10])
        time.sleep(0.3)
        self.proxy.signal(signal.SIGTERM)
        started = time.monotonic()
        time.sleep(0.2)
        connection = Connection(self.port, preface=False, sock=raw)
        connection.send(h2lib.PREFACE[10:] + h2lib.settings())
        stream = connection.get(b"/hello")
        self.assertEqual(connection.wait_goaway(), NO_ERROR)
        self.assertEqual(connection.goaway[0], 0)
        self.assertTrue(connection.closed or connection.wait_closed(5))
        self.assertEqual(connection.response(stream).heads, [])
        raw.close()
        self.assertEqual(self.proxy.wait(), 0)
        self.assertLess(time.monotonic() - started, 1.5)


class Fuzz(Live):
    def test_frames_of_every_kind_leave_the_proxy_answering(self):
        import importlib.util
        import os
        import random
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools", "h2fuzz.py")
        spec = importlib.util.spec_from_file_location("h2fuzz", path)
        fuzz = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fuzz)
        self.start(slots=64, server="client_header_timeout 2s; client_body_timeout 2s; send_timeout 2s; keepalive_timeout 2s;")

        def capacity():
            """How many of 40 streams at once the worker has slots for."""
            connection = Connection(self.port)
            streams = [connection.get(b"/slow/300") for _ in range(40)]
            results = [connection.wait(stream) for stream in streams]
            connection.close()
            served = [result for result in results if result.reset is None]
            self.assertEqual([result.body for result in served], [b"slow\n"] * len(served))
            self.assertEqual({result.reset for result in results} - {None}, {REFUSED_STREAM})
            return len(served)

        before = capacity()
        self.assertGreater(before, 20)
        self.assertLess(before, 40)
        rng = random.Random(int(os.environ.get("H2FUZZ_SEED", "7")))
        for index in range(int(os.environ.get("H2FUZZ_ROUNDS", "300"))):
            fuzz.one(self.port, rng)
            self.assertTrue(self.proxy.alive(), "the proxy died at round %d" % index)
        # Whatever was left half done is given up within the timeouts. A
        # slot that never came back would leave room for one stream fewer.
        deadline = time.time() + 20
        after = None
        while after != before:
            self.assertLess(time.time(), deadline, "%s streams fit where %d did" % (after, before))
            time.sleep(0.2)
            try:
                after = capacity()
            except (Closed, OSError, TimeoutError, AssertionError):
                after = None


if __name__ == "__main__":
    unittest.main()
