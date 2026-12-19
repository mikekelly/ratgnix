"""HTTP/3 against the running proxy: a UDP listener, real backends, and
the clock on the wall. What `test_h3.py` and `test_quic.py` say of one
connection with no socket, this says of a worker that has many."""

import collections
import hashlib
import json
import os
import random
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import unittest

import h2lib
import h3lib
import quiclib
import tlslib
from h3lib import (CLOSED_CRITICAL_STREAM, DATA, DECOMPRESSION_FAILED, EXCESSIVE_LOAD, FRAME_ERROR, FRAME_UNEXPECTED, GOAWAY, HEADERS,
                   INTERNAL_ERROR, MESSAGE_ERROR, MISSING_SETTINGS, NO_ERROR, REQUEST_CANCELLED, REQUEST_INCOMPLETE,
                   STREAM_CREATION_ERROR, frame, settings)
from harness import Client as Plain, Proxy, free_port, request
from origin import Origin, pattern
from quiclib import INITIAL, ONE, RETRY, Closed, Connection, connection_close, crypto, max_data, max_stream_data, stream as stream_frame
from test_quic import Serving
from test_tls_server import OPENSSL, make_identity

WINDOW = 16384
CURL3 = bool(shutil.which("curl")) and b"HTTP3" in subprocess.run(["curl", "-V"], capture_output=True).stdout


def fields(method=b"GET", path=b"/", extra=(), authority=b"example.test"):
    return [(b":method", method), (b":scheme", b"https"), (b":path", path), (b":authority", authority)] + list(extra)


class Lossy:
    """A client's socket that loses, repeats and delays datagrams, both
    ways, once `on`."""

    def __init__(self, port, rng, rate=0.1):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.connect(("127.0.0.1", port))
        self.rng, self.rate, self.on = rng, rate, False
        self.held = {"in": [], "out": []}
        self.queue = collections.deque()
        self.lost = 0

    def fate(self, way, data):
        if not self.on or self.rng.random() >= self.rate:
            found = False
        else:
            found = self.rng.choice([True, "twice", "late"])
            self.lost += 1
        if found == "late":
            self.held[way].append(data)
            return []
        held, self.held[way] = self.held[way], []
        return ([] if found is True else [data, data] if found == "twice" else [data]) + held

    def settimeout(self, timeout):
        self.sock.settimeout(timeout)

    def send(self, data):
        for found in self.fate("in", data):
            self.sock.send(found)

    def recv(self, size):
        while not self.queue:
            self.queue.extend(self.fate("out", self.sock.recv(size)))
        return self.queue.popleft()

    def close(self):
        self.sock.close()


class Client(h3lib.Client):
    """An HTTP/3 client that sends no more on a stream than the proxy has
    said it takes, as a real one may not."""

    def limit(self, stream):
        """How far into a stream the proxy lets this side write."""
        found = quiclib.number_of(self.connection.peer, quiclib.MAX_STREAM_DATA_REMOTE, 0)
        for entry in self.connection.frames:
            if entry[1] == "max_stream_data" and entry[2] == stream:
                found = max(found, entry[3])
        return found

    def upload(self, stream, data, fin=True, timeout=10):
        """Sends bytes on a stream as its window allows. False if the
        proxy stopped taking them."""
        at = 0
        while at < len(data):
            room = self.limit(stream) - self.sent.get(stream, 0)
            if room <= 0:
                before = self.limit(stream)
                self.connection.until(lambda: self.limit(stream) > before or stream in self.connection.stops
                                      or stream in self.connection.resets, timeout)
                if self.limit(stream) <= before:
                    return False
                continue
            part = data[at:at + room]
            at += len(part)
            self.send(stream, part, fin and at == len(data))
        if not data and fin:
            self.send(stream, b"", True)
        return True

    def send_request(self, method, path, content=None, extra=(), length=True, trailers=None, timeout=10):
        """A request whose content goes as the window allows."""
        found = fields(method, path)
        if content is not None and length:
            found.append((b"content-length", b"%d" % len(content)))
        stream = self.next
        self.next += 4
        data = frame(HEADERS, h3lib.encode(found + list(extra)))
        if content is not None:
            data += frame(DATA, content)
        if trailers is not None:
            data += frame(HEADERS, h3lib.encode(trailers))
        self.upload(stream, data, True, timeout)
        return stream

    def goaway(self):
        """The stream the proxy's GOAWAY names, or None if it sent none."""
        found, _ = h3lib.read_frames(self.connection.streams.get(3, b"")[1:])
        for kind, payload in found:
            if kind == GOAWAY:
                return quiclib.read_varint(payload, 0)[0]
        return None


@unittest.skipUnless(OPENSSL, "openssl is not installed")
class Live(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.mkdtemp(prefix="ratgnix-h3-")
        cls.certificate, cls.key, cls.public = make_identity(cls.directory)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.directory, ignore_errors=True)

    def start(self, server="", slots=600, top="", http="", upstream="keepalive 8;", locations=""):
        """A proxy that takes HTTP/3 and HTTP/1.1 on the same port number,
        in front of one origin."""
        self.origin = Origin("a")
        self.addCleanup(self.origin.close)
        port = free_port()
        proxy = Proxy("""
            %s
            events { worker_connections %d; }
            worker_shutdown_timeout 2s;
            http {
                upstream app { server 127.0.0.1:%d; %s }
                server {
                    listen 127.0.0.1:%d;
                    listen 127.0.0.1:%d quic;
                    ssl_certificate %s;
                    ssl_certificate_key %s;
                    %s
                    location / { proxy_pass http://app; }
                    location = /hello { return 200 "hello\\n"; }
                    location = /nothing { return 204; }
                    location = /moved { return 301 "/hello"; add_header X-Why "moved"; }
                    %s
                }
                %s
            }
        """ % (top, slots, self.origin.port, upstream, port, port, self.certificate, self.key, server, locations,
               http.replace("PORT", str(port))), port)
        self.addCleanup(self.stop, proxy)
        self.proxy = proxy
        self.port = port
        return port

    def stop(self, proxy):
        self.assertEqual(proxy.stop(), 0)

    def connect(self, greet=True, own=None, sock=None, **options):
        """A client past its handshake."""
        connection = Connection(sock or self.port, **options)
        self.addCleanup(connection.close)
        connection.handshake(self.public, own=Serving.own(connection, **(own or {})))
        return connection, Client(connection, greet)

    def half(self):
        """A client that says hello and no more."""
        connection = Connection(self.port)
        self.addCleanup(connection.close)
        connection.send_crypto(INITIAL, connection.hello())
        return connection

    def echo(self, response):
        self.assertEqual(response.status, 200, response.fields)
        return json.loads(response.content)

    def closed(self, connection, timeout=5):
        """How the proxy ends a connection."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                connection.receive(max(deadline - time.monotonic(), 0.01))
            except Closed as found:
                return found
            except socket.timeout:
                pass
        raise AssertionError("the connection was not closed")

    def failed(self, connection, timeout=5):
        """The error of HTTP/3's that the proxy ends a connection with."""
        found = self.closed(connection, timeout)
        self.assertTrue(found.application, found)
        return found.error

    def quiet(self, connection, seconds=0.3):
        """Takes in what comes for a while."""
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            try:
                connection.receive(max(deadline - time.monotonic(), 0.01))
            except socket.timeout:
                pass

    def reset_of(self, connection, stream, timeout=5):
        connection.until(lambda: stream in connection.resets, timeout)
        return connection.resets[stream]

    def usable(self, client):
        found = client.response(client.get(b"/hello"))
        self.assertEqual((found.status, found.content), (200, b"hello\n"))

    def capacity(self, count=40):
        """How many of `count` requests at once the worker has room for."""
        connection, client = self.connect()
        streams = [client.get(b"/slow/400") for _ in range(count)]
        self.quiet(connection, 1.5)
        served = [stream for stream in streams if connection.complete(stream)]
        self.assertEqual([client.read(stream).content for stream in served], [b"slow\n"] * len(served))
        connection.send(ONE, connection_close(0, application=True))
        connection.close()
        return len(served)


class Requests(Live):
    def test_get(self):
        self.start()
        connection, client = self.connect()
        seen = self.echo(client.response(client.get(b"/echo/1?x=y", [(b"x-thing", b"one"), (b"cookie", b"a=1"), (b"cookie", b"b=2")])))
        self.assertEqual((seen["method"], seen["target"], seen["framing"], seen["body_length"]), ("GET", "/echo/1?x=y", "none", 0))
        headers = {name.lower(): value for name, value in seen["headers"]}
        self.assertEqual(headers["host"], "app")
        self.assertEqual(headers["x-thing"], "one")
        self.assertEqual(headers["cookie"], "a=1; b=2")
        # The proxy's control stream, and nothing else of its own.
        connection.until(lambda: len(connection.streams.get(3, b"")) >= 8)
        self.assertEqual(connection.streams[3], b"\x00" + settings([(h3lib.MAX_FIELD_SECTION_SIZE, 16384)]))
        self.assertEqual(set(connection.streams) - {0, 3}, set())
        self.assertEqual(connection.protocol, b"h3")

    def test_responses_of_the_proxy_itself(self):
        self.start()
        connection, client = self.connect()
        hello = client.response(client.get(b"/hello"))
        self.assertEqual((hello.status, hello.content, hello.get(b"content-length")), (200, b"hello\n", [b"6"]))
        self.assertEqual(hello.get(b"server"), [b"ratgnix"])
        stream = client.request([(b":method", b"HEAD"), (b":scheme", b"https"), (b":path", b"/hello"), (b":authority", b"x")])
        head = client.response(stream)
        self.assertEqual((head.status, head.content, head.get(b"content-length")), (200, b"", [b"6"]))
        self.assertEqual([kind for kind, _ in h3lib.read_frames(connection.streams[stream])[0]], [HEADERS])
        nothing = client.response(client.get(b"/nothing"))
        self.assertEqual((nothing.status, nothing.content, nothing.get(b"content-length"), nothing.get(b"content-type")), (204, b"", [], []))
        moved = client.response(client.get(b"/moved"))
        self.assertEqual((moved.status, moved.get(b"x-why"), moved.get(b"location")), (301, [b"moved"], [b"/hello"]))
        missing = client.response(client.get(b"/../etc"))
        self.assertEqual(missing.status, 400)

    def test_bodies_up(self):
        self.start()
        connection, client = self.connect()
        for size in (0, 1, 16384, 16385, 70000, 300000):
            body = pattern(size)
            for length in (True, False):
                seen = self.echo(client.response(client.send_request(b"POST", b"/echo", body, length=length), timeout=20))
                self.assertEqual(seen["body_sha256"], hashlib.sha256(body).hexdigest(), (size, length))
                self.assertEqual(seen["framing"], "length" if length else "chunked", (size, length))

    def test_bodies_down(self):
        self.start()
        connection, client = self.connect(own={"MAX_STREAM_DATA_LOCAL": 1 << 24})
        for path, size in ((b"/bytes/0", 0), (b"/bytes/1", 1), (b"/bytes/300000", 300000), (b"/chunked/70000/999", 70000),
                           (b"/close/50000", 50000), (b"/dribble/40000", 40000)):
            stream = client.get(path)
            found = client.response(stream, timeout=20)
            self.assertEqual((found.status, len(found.content), found.rest), (200, size, b""), path)
            self.assertEqual(found.content, pattern(size), path)
            self.assertNotIn(stream, connection.resets)


    def test_many_streams_at_once(self):
        self.start()
        connection, client = self.connect(own={"MAX_STREAM_DATA_LOCAL": 1 << 22})
        streams = [client.get(b"/echo/%d" % index) for index in range(100)]
        sized = [(client.get(b"/bytes/%d" % (20000 + index)), 20000 + index) for index in range(20)]
        for index, stream in enumerate(streams):
            self.assertEqual(self.echo(client.response(stream, timeout=20))["target"], "/echo/%d" % index)
        for stream, size in sized:
            self.assertEqual(client.response(stream, timeout=20).content, pattern(size))
        self.assertEqual(connection.resets, {})

    def test_more_requests_than_streams_at_first(self):
        self.start()
        connection, client = self.connect()
        for index in range(300):
            found = client.response(client.get(b"/hello"))
            self.assertEqual(found.content, b"hello\n", index)
        limits = [entry[2] for entry in connection.frames if entry[1] == "max_streams" and not entry[3]]
        self.assertGreaterEqual(max(limits), 300)
        self.assertEqual(sorted(limits), limits)

    def test_a_request_in_pieces(self):
        rng = random.Random(3)
        self.start()
        connection, client = self.connect()
        client.send(6, b"\x02\x20")
        client.send(10, b"\x03" + h2lib.integer(0x40, 6, 400))
        asked = fields(path=b"/echo/pieces", extra=[(b"accept-encoding", b"gzip, deflate, br"), (b"cookie", b"a=b"), (b"cookie", b"c=d")])
        for round in range(30):
            seen = self.echo(client.response(client.request(asked, rng=rng, piece=rng.choice([1100, 7, 1]))))
            headers = {name.lower(): value for name, value in seen["headers"]}
            self.assertEqual((seen["target"], headers["accept-encoding"], headers["cookie"]), ("/echo/pieces", "gzip, deflate, br", "a=b; c=d"), round)

    def test_head_through_a_backend(self):
        self.start()
        connection, client = self.connect()
        stream = client.request(fields(b"HEAD", b"/bytes/777"))
        found = client.response(stream)
        self.assertEqual((found.status, found.get(b"content-length"), found.content), (200, [b"777"], b""))
        self.assertEqual([kind for kind, _ in h3lib.read_frames(connection.streams[stream])[0]], [HEADERS])
        found = client.response(client.get(b"/status/204"))
        self.assertEqual((found.status, found.get(b"content-length"), found.content), (204, [], b""))
        found = client.response(client.get(b"/status/404"))
        self.assertEqual((found.status, found.content), (404, b"status 404\n"))

    def test_trailers(self):
        self.start()
        connection, client = self.connect()
        seen = self.echo(client.response(client.post(b"/echo", b"abc", trailers=[(b"x-sum", b"6")])))
        self.assertEqual((seen["body_length"], seen["framing"]), (3, "length"))
        self.assertNotIn("x-sum", [name.lower() for name, _ in seen["headers"]])
        seen = self.echo(client.response(client.post(b"/echo", b"abc", length=False, trailers=[])))
        self.assertEqual((seen["body_length"], seen["framing"]), (3, "chunked"))
        # Trailers that say what trailers may not.
        for trailers in ([(b"content-length", b"3")], [(b":path", b"/")], [(b"X-Upper", b"1")], [(b"host", b"example.test")]):
            stream = client.post(b"/echo", b"abc", trailers=trailers)
            self.assertEqual(self.reset_of(connection, stream), MESSAGE_ERROR, trailers)
        self.usable(client)

    def test_expect_continue(self):
        self.start()
        connection, client = self.connect()
        stream = client.request(fields(b"POST", b"/echo", [(b"expect", b"100-continue"), (b"content-length", b"4")]), fin=False)
        connection.until(lambda: client.read(stream).sections)
        self.assertEqual(client.read(stream).sections, [[(b":status", b"100")]])
        client.send(stream, frame(DATA, b"body"), fin=True)
        found = client.response(stream)
        self.assertEqual(len(found.sections), 2)
        self.assertEqual(self.echo(found)["body_length"], 4)

    def test_interim_responses_of_a_backend_are_dropped(self):
        self.start()
        connection, client = self.connect()
        found = client.response(client.get(b"/interim/3"))
        self.assertEqual((len(found.sections), found.status, found.content), (1, 200, b"after interim\n"))

    def test_servers_are_chosen_by_name(self):
        directory = tempfile.mkdtemp(prefix="ratgnix-h3-other-")
        self.addCleanup(shutil.rmtree, directory, True)
        certificate, key, public = make_identity(directory, name="other.test")
        self.start(http="""server { listen 127.0.0.1:PORT quic; server_name other.test; ssl_certificate %s; ssl_certificate_key %s;
                                    location / { return 200 "other\\n"; } }""" % (certificate, key))
        connection, client = self.connect()
        self.assertEqual(client.response(client.request(fields(path=b"/hello", authority=b"other.test"))).content, b"other\n")
        self.assertEqual(client.response(client.request(fields(path=b"/hello"))).content, b"hello\n")
        # The name in the hello chooses the certificate.
        other = Connection(self.port)
        self.addCleanup(other.close)
        found = tlslib.extensions(name=b"other.test", shares=((0x1d, other.tls.share),), alpn=(b"h3",),
                                  last=[(0x39, quiclib.parameters(Serving.own(other)))])
        other.handshake(public, found=found)
        self.assertEqual(Client(other).response(Client(other, greet=False).request(fields(path=b"/x", authority=b"other.test"))).content, b"other\n")

    def test_http1_on_the_same_port(self):
        self.start(locations="location = /echo/scheme { proxy_pass http://app; proxy_set_header X-Forwarded-Proto $scheme; }")
        connection, client = self.connect()
        seen = self.echo(client.response(client.get(b"/echo/scheme")))
        self.assertEqual({name.lower(): value for name, value in seen["headers"]}["x-forwarded-proto"], "https")
        with Plain(self.port) as plain:
            plain.send(request(target="/echo/scheme"))
            seen = json.loads(plain.response().body)
            self.assertEqual({name.lower(): value for name, value in seen["headers"]}["x-forwarded-proto"], "http")
        self.usable(client)

    @unittest.skipUnless(CURL3, "needs a curl that speaks HTTP/3")
    def test_curl(self):
        self.start()
        base = "https://example.test:%d" % self.port

        def run(*args, **more):
            return subprocess.run(["curl", "-sS", "--http3-only", "--cacert", self.certificate, "--resolve",
                                   "example.test:%d:127.0.0.1" % self.port, "--max-time", "60"] + list(args), capture_output=True, **more)

        got = run("-w", "%{http_version} %{http_code}", base + "/hello")
        self.assertEqual(got.stdout, b"hello\n3 200", got.stderr)
        got = run("-o", "/dev/null", "-w", "%{http_version} %{http_code} %{size_download}", base + "/bytes/3000000")
        self.assertEqual(got.stdout, b"3 200 3000000", got.stderr)
        got = run(base + "/chunked/70000/999")
        self.assertEqual(got.stdout, pattern(70000), got.stderr)
        body = pattern(900000)
        for extra in ([], ["-H", "Expect: 100-continue"], ["-T", "-", "-X", "POST"]):
            args = extra if "-T" in extra else ["--data-binary", "@-"] + extra
            got = run(base + "/echo", *args, input=body)
            self.assertEqual(json.loads(got.stdout)["body_sha256"], hashlib.sha256(body).hexdigest(), got.stderr)
        got = run("-I", base + "/bytes/777")
        self.assertIn(b"HTTP/3 200", got.stdout)
        self.assertIn(b"content-length: 777", got.stdout)
        got = run("-w", "%{http_code}", base + "/hello", base + "/nothing", base + "/status/404")
        self.assertEqual(got.stdout, b"hello\n200204status 404\n404", got.stderr)


class Errors(Live):
    def test_malformed_requests_are_reset(self):
        self.start()
        connection, client = self.connect()
        get = fields()
        cases = [
            [(b":method", b"GET"), (b":path", b"/"), (b":authority", b"example.test")],
            get + [(b":path", b"/again")],
            get + [(b"Accept", b"*/*")],
            get + [(b"connection", b"close")],
            get + [(b"te", b"gzip")],
            get + [(b"x-a", b"new\nline")],
            [(b"accept", b"*/*")] + get,
            get + [(b":status", b"200")],
            [],
        ]
        for case in cases:
            stream = client.request(case)
            self.assertEqual(self.reset_of(connection, stream), MESSAGE_ERROR, case)
        # A stream that ends before it has said anything, or said enough.
        for said in (b"", frame(0x21, b"grease")):
            stream = client.next
            client.next += 4
            client.send(stream, said, fin=True)
            self.assertEqual(self.reset_of(connection, stream), REQUEST_INCOMPLETE)
        self.usable(client)
        self.assertEqual(self.origin.requests, 0)

    def test_bad_requests_are_answered(self):
        self.start()
        connection, client = self.connect()
        get = fields()
        cases = [
            (400, get[:2] + [(b":path", b"no-slash"), (b":authority", b"example.test")]),
            (400, get[:3]),
            (400, get + [(b"host", b"other.test")]),
            (405, [(b":method", b"CONNECT"), (b":authority", b"example.test:443")]),
            (417, get + [(b"expect", b"something")]),
            (431, get + [(b"x-a", b"b")] * 110),
            (431, get + [(b"x-a", b"v" * 16200)]),
            (414, get[:2] + [(b":path", b"/" + b"p" * 9000), (b":authority", b"example.test")]),
            (400, fields(path=b"/../hello")),
        ]
        for status, case in cases:
            found = client.response(client.request(case))
            self.assertEqual(found.status, status, case[:6])
            self.assertEqual(found.get(b"content-length"), [b"%d" % len(found.content)])
        # A section longer than is kept is refused when its length is
        # read, and the stream is asked to stop, since none of it is.
        stream = client.next
        client.next += 4
        client.send(stream, frame(HEADERS, b"", length=16385) + bytes(1000))
        connection.until(lambda: stream in connection.stops and connection.complete(stream))
        self.assertEqual(connection.stops[stream], EXCESSIVE_LOAD)
        self.assertEqual(client.read(stream).status, 431)
        # One of exactly the length that is kept is read, though it is as
        # long as the stream's window.
        section = h3lib.encode(get + [(b"x-a", b"v" * 100)] * 3 + [(b"x-b", b"")])
        section += h3lib.lines([(b"x-c", b"v" * (16384 - len(section) - 7))])
        self.assertEqual(len(section), 16384)
        stream = client.next
        client.next += 4
        self.assertTrue(client.upload(stream, frame(HEADERS, section), True))
        self.assertEqual(client.response(stream).status, 431)
        # A request with content is answered at once, and its content is
        # not waited for.
        stream = client.request(get + [(b"host", b"other.test"), (b"content-length", b"100000")], fin=False)
        found = client.response(stream)
        self.assertEqual(found.status, 400)
        connection.until(lambda: stream in connection.stops)
        self.assertEqual(connection.stops[stream], NO_ERROR)
        # The client gives the rest up, as it was asked to, and the
        # response is no less whole for it.
        client.reset(stream, NO_ERROR)
        self.quiet(connection)
        self.assertNotIn(stream, connection.resets)
        self.usable(client)
        self.assertEqual(self.origin.requests, 0)

    def test_a_body_must_match_its_length(self):
        self.start()
        connection, client = self.connect()
        for said, content in ((5, b"abc"), (2, b"abc"), (1, None), (0, b"a")):
            stream = client.request(fields(b"POST", b"/echo", [(b"content-length", b"%d" % said)]), content)
            self.assertEqual(self.reset_of(connection, stream), MESSAGE_ERROR, (said, content))
        self.assertEqual(self.echo(client.response(client.post(b"/echo", b"")))["body_length"], 0)

    def test_frames_that_end_the_connection(self):
        self.start()
        head = frame(HEADERS, h3lib.encode(fields(path=b"/echo")))
        tail = frame(HEADERS, h3lib.encode([(b"x-sum", b"1")]))
        cases = [
            (FRAME_UNEXPECTED, frame(DATA, b"abc")),
            (FRAME_UNEXPECTED, head + tail + frame(DATA, b"abc")),
            (FRAME_UNEXPECTED, head + tail + tail),
            (FRAME_UNEXPECTED, head + frame(h3lib.SETTINGS, b"")),
            (FRAME_UNEXPECTED, frame(GOAWAY, b"\x00")),
            (FRAME_UNEXPECTED, frame(2, b"")),
            (FRAME_ERROR, head[:-1]),
            (FRAME_ERROR, head + frame(DATA, b"abc", length=4)),
            (DECOMPRESSION_FAILED, frame(HEADERS, b"")),
            (DECOMPRESSION_FAILED, frame(HEADERS, h3lib.prefix() + h3lib.indexed(0, static=False))),
            (DECOMPRESSION_FAILED, head + frame(DATA, b"") + frame(HEADERS, h3lib.prefix() + b"\x10")),
        ]
        for error, said in cases:
            with self.subTest(said=said[:20]):
                connection, client = self.connect()
                client.get(b"/slow/3000")
                client.send(4, said, fin=True)
                self.assertEqual(self.failed(connection), error)
                connection.close()
        # Every request that was in hand went with its connection.
        connection, client = self.connect()
        self.usable(client)
        deadline = time.monotonic() + 5
        while self.origin.live and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertEqual(len(self.origin.live), 0)

    def test_streams_of_one_way(self):
        self.start()
        cases = [
            (MISSING_SETTINGS, [(2, b"\x00" + frame(GOAWAY, b"\x00"), False)]),
            (STREAM_CREATION_ERROR, [(2, b"\x00" + settings(), False), (6, b"\x00" + settings(), False)]),
            (STREAM_CREATION_ERROR, [(2, b"\x01\x00", False)]),
            (CLOSED_CRITICAL_STREAM, [(2, b"\x00" + settings(), True)]),
            (FRAME_UNEXPECTED, [(2, b"\x00" + settings() + settings(), False)]),
            (FRAME_UNEXPECTED, [(2, b"\x00" + settings() + frame(DATA, b"x"), False)]),
        ]
        for error, said in cases:
            with self.subTest(said=said):
                connection, client = self.connect(greet=False)
                for stream, data, fin in said:
                    client.send(stream, data, fin)
                self.assertEqual(self.failed(connection), error)
                connection.close()
        # Streams of kinds unknown are asked to stop, and do no harm.
        connection, client = self.connect()
        client.send(6, b"\x21" + bytes(40))
        connection.until(lambda: 6 in connection.stops)
        self.assertEqual(connection.stops[6], STREAM_CREATION_ERROR)
        client.send(10, b"\x02")
        client.send(2, frame(0x21, b"grease") + frame(GOAWAY, b"\x00"))
        self.usable(client)

    def test_failing_backends(self):
        self.start()
        connection, client = self.connect()
        for path, cut in ((b"/garbage", False), (b"/drop", False), (b"/huge-head", False), (b"/cut-chunked", True), (b"/cut-length/4000", True),
                          (b"/bad-chunk", True)):
            stream = client.get(path)
            connection.until(lambda: connection.complete(stream) or stream in connection.resets)
            # A response that fails before any of it has left is replaced.
            # One that fails later ends in a reset, never as if it were whole.
            if cut and stream in connection.resets:
                self.assertEqual((connection.resets[stream], connection.complete(stream)), (INTERNAL_ERROR, False), path)
            else:
                self.assertEqual((client.read(stream).status, stream in connection.resets), (502, False), path)
        self.usable(client)
        self.origin.close()
        self.assertEqual(client.response(client.get(b"/echo")).status, 502)
        self.usable(client)

    def test_a_backend_that_fails_after_the_client_was_told_to_go_on(self):
        self.start()
        connection, client = self.connect()
        for path in (b"/drop", b"/garbage"):
            stream = client.request(fields(b"POST", path, [(b"expect", b"100-continue"), (b"content-length", b"4")]), fin=False)
            connection.until(lambda: client.read(stream).sections)
            self.assertEqual(client.read(stream).sections, [[(b":status", b"100")]])
            client.send(stream, frame(DATA, b"body"), fin=True)
            # What has gone stays as it went, and the error follows it.
            found = client.response(stream)
            self.assertEqual((len(found.sections), found.status), (2, 502), path)
        self.assertEqual(connection.resets, {})
        self.usable(client)

    def test_a_client_that_gives_up_too_much(self):
        self.start()
        connection, client = self.connect()

        def give_up():
            # Less than it said it would send, so that it is not answered.
            stream = client.request(fields(b"POST", b"/echo", [(b"content-length", b"10")]), fin=False)
            client.send(stream, frame(DATA, b"abc"))
            client.reset(stream)
            return stream

        # A hundred streams may be given up, and two more for each
        # exchange that is completed.
        for _ in range(100):
            self.assertEqual(self.reset_of(connection, give_up()), REQUEST_CANCELLED)
        # An exchange counts once the proxy has let go of its stream, which
        # is a moment after the client has the whole answer.
        self.usable(client)
        self.quiet(connection, 0.2)
        for _ in range(2):
            self.assertEqual(self.reset_of(connection, give_up()), REQUEST_CANCELLED)
        self.usable(client)
        self.quiet(connection, 0.2)
        for _ in range(2):
            self.assertEqual(self.reset_of(connection, give_up()), REQUEST_CANCELLED)
        # A malformed request counts as one given up.
        client.request(fields() + [(b"connection", b"close")])
        self.assertEqual(self.failed(connection), EXCESSIVE_LOAD)

    def test_a_backend_that_answers_early(self):
        self.start()
        connection, client = self.connect()
        for path in (b"/early", b"/early-keep"):
            stream = client.request(fields(b"POST", path), fin=False)
            client.send(stream, frame(DATA, bytes(1000)))
            found = client.response(stream)
            self.assertEqual(found.content, b"early\n", path)
        self.usable(client)

    def test_a_request_given_up(self):
        self.start()
        connection, client = self.connect(own={"MAX_STREAM_DATA_LOCAL": 1 << 24})
        # Before it is all there: the stream is given up the other way too.
        stream = client.request(fields(b"POST", b"/echo", [(b"content-length", b"10")]), fin=False)
        client.send(stream, frame(DATA, b"abc"))
        client.reset(stream)
        self.assertEqual(self.reset_of(connection, stream), REQUEST_CANCELLED)
        # A response that the client wants no more of, and ones that have
        # not begun: each backend is let go.
        stream = client.get(b"/bytes/5000000")
        connection.until(lambda: len(connection.streams.get(stream, b"")) > 10000)
        client.stop(stream)
        self.assertEqual(self.reset_of(connection, stream), REQUEST_CANCELLED)
        hung = [client.get(b"/hang") for _ in range(40)]
        connection.until(lambda: len(self.origin.live) >= 40)
        for stream in hung:
            client.stop(stream, 0x33)
        for stream in hung:
            self.assertEqual(self.reset_of(connection, stream), 0x33)
        deadline = time.monotonic() + 5
        while len(self.origin.live) > 1 and time.monotonic() < deadline:
            self.quiet(connection, 0.05)
        self.assertLessEqual(len(self.origin.live), 1)
        self.usable(client)

    def test_clients_that_vanish(self):
        self.start(slots=32, server="keepalive_timeout 1s;")
        for round in range(6):
            try:
                connection, client = self.connect(timeout=1)
            except (socket.timeout, TimeoutError):
                # Full of those that went without a word, for a second.
                continue
            for _ in range(5):
                client.get(b"/hang")
            client.send_request(b"POST", b"/echo", bytes(10))
            self.quiet(connection, 0.1)
            if round % 2:
                # Some say that they go, and some just go.
                connection.send(ONE, connection_close(0, application=True))
            connection.close()
        deadline = time.monotonic() + 10
        while True:
            try:
                connection, client = self.connect(timeout=1)
                found = client.response(client.get(b"/echo"), timeout=1)
                if found.status == 200:
                    break
            except (socket.timeout, TimeoutError):
                pass
            self.assertLess(time.monotonic(), deadline)
        self.assertEqual(self.capacity(20), 14)


class Windows(Live):
    def test_a_response_waits_for_the_client_s_windows(self):
        self.start()
        connection, client = self.connect(own={"MAX_STREAM_DATA_LOCAL": 20000})
        stream = client.get(b"/bytes/200000")
        self.quiet(connection, 0.5)
        self.assertEqual(len(connection.streams[stream]), 20000)
        # Another stream is not held by it.
        self.usable(client)
        connection.send(ONE, max_stream_data(stream, 100000))
        self.quiet(connection, 0.5)
        self.assertEqual(len(connection.streams[stream]), 100000)
        connection.send(ONE, max_stream_data(stream, 1 << 20))
        self.assertEqual(client.response(stream).content, pattern(200000))

    def test_a_response_waits_for_the_connection_s_window(self):
        self.start()
        connection, client = self.connect(own={"MAX_DATA": 50000, "MAX_STREAM_DATA_LOCAL": 1 << 20})
        first, second = client.get(b"/bytes/40000"), client.get(b"/bytes/40000")
        self.quiet(connection, 0.5)
        # The proxy's control stream counts too.
        self.assertEqual(sum(len(data) for data in connection.streams.values()), 50000)
        connection.send(ONE, max_data(1 << 20))
        self.assertEqual((client.response(first).content, client.response(second).content), (pattern(40000), pattern(40000)))

    def test_a_client_that_sends_past_its_window(self):
        self.start()
        connection, client = self.connect()
        stream = client.request(fields(b"POST", b"/slow-read"), fin=False)
        self.quiet(connection, 0.1)
        connection.send(ONE, stream_frame(stream, b"x", 100000, False))
        found = self.closed(connection)
        self.assertEqual((found.application, found.error), (False, quiclib.FLOW_CONTROL_ERROR))

    def test_content_is_let_in_as_it_is_passed_on(self):
        self.start()
        connection, client = self.connect()
        body = pattern(200000)
        stream = client.send_request(b"POST", b"/echo", body)
        seen = self.echo(client.response(stream, timeout=20))
        self.assertEqual(seen["body_sha256"], hashlib.sha256(body).hexdigest())
        # No limit was ever more than a window past what had been sent,
        # and they came in steps and not for every packet.
        limits = [entry[3] for entry in connection.frames if entry[1] == "max_stream_data" and entry[2] == stream]
        self.assertEqual(sorted(limits), limits)
        self.assertLessEqual(max(limits), client.sent[stream] + WINDOW)
        self.assertLess(len(limits), 60)

    def test_content_of_no_known_length_waits_too(self):
        self.start(server="send_timeout 2s;")
        for path in (b"/chunked/200000/999", b"/close/200000"):
            connection, client = self.connect(own={"MAX_STREAM_DATA_LOCAL": 20000})
            stream = client.get(path)
            self.quiet(connection, 0.5)
            self.assertEqual(len(connection.streams[stream]), 20000, path)
            self.usable(client)
            connection.send(ONE, max_stream_data(stream, 1 << 20))
            found = client.response(stream)
            self.assertEqual((found.status, found.content), (200, pattern(200000)), path)
            self.assertEqual(connection.resets, {})
            # And one whose client never makes room is given up alone.
            stalled = client.get(path)
            self.assertEqual(self.reset_of(connection, stalled), INTERNAL_ERROR)
            self.assertEqual(len(connection.streams[stalled]), 20000, path)
            self.usable(client)
            connection.close()

    def test_a_stalled_stream_times_out_alone(self):
        self.start(server="send_timeout 500ms;")
        connection, client = self.connect(own={"MAX_STREAM_DATA_LOCAL": 30000})
        stalled = client.get(b"/bytes/200000")
        self.assertEqual(self.reset_of(connection, stalled), INTERNAL_ERROR)
        self.assertEqual(len(connection.streams[stalled]), 30000)
        self.usable(client)


class Limits(Live):
    def test_a_full_worker_keeps_requests_waiting(self):
        self.start(slots=16)
        connection, client = self.connect()
        # Half the slots are for clients: the connection and seven streams.
        streams = [client.get(b"/slow/700") for _ in range(9)]
        self.quiet(connection, 1.2)
        self.assertEqual([connection.complete(stream) for stream in streams], [True] * 7 + [False] * 2)
        # What there was no room for was not acknowledged, and is taken
        # when it comes again.
        for stream in streams[7:]:
            connection.stream_send(stream, frame(HEADERS, h3lib.encode(fields(path=b"/slow/700"))), True)
        for stream in streams:
            self.assertEqual(client.response(stream).content, b"slow\n")
        self.usable(client)

    def test_requests_per_connection(self):
        self.start(server="keepalive_requests 3;")
        connection, client = self.connect()
        streams = [client.get(b"/slow/300") for _ in range(4)]
        connection.until(lambda: client.goaway() is not None)
        self.assertEqual(client.goaway(), 12)
        for stream in streams[:3]:
            self.assertEqual(client.response(stream).content, b"slow\n")
        found = self.closed(connection)
        self.assertEqual((found.application, found.error), (True, NO_ERROR))
        self.assertNotIn(streams[3], connection.streams)
        self.assertEqual(self.origin.requests, 3)

    def test_streams_beyond_the_limit_end_the_connection(self):
        self.start()
        connection, client = self.connect()
        self.assertEqual(quiclib.number_of(connection.peer, quiclib.MAX_STREAMS_BIDI), 128)
        client.next = 4 * 128
        client.get(b"/hello")
        found = self.closed(connection)
        self.assertEqual((found.application, found.error), (False, quiclib.STREAM_LIMIT_ERROR))

    def follow(self, connection, hello):
        """Takes a Retry and says hello again with its token."""
        (packet,) = connection.receive()
        self.assertEqual(packet.level, RETRY)
        self.assertEqual(packet.destination, connection.source)
        self.assertEqual(packet.tag, quiclib.retry_tag(connection.original, packet.raw[:-16]))
        connection.destination, connection.token, connection.retry_source = packet.source, packet.token, packet.source
        connection.write[INITIAL], connection.read[INITIAL] = quiclib.initial_keys(connection.destination)
        connection.send(INITIAL, crypto(0, hello))
        connection.crypto_sent[INITIAL] = len(hello)
        return packet

    def test_handshakes_under_pressure(self):
        # Ten handshakes fit, one of which is never used. With half of
        # the rest taken, a client is sent away for a token first.
        self.start(slots=64, server="client_header_timeout 3s;")
        for _ in range(4):
            self.half()
        connection = Connection(self.port)
        self.addCleanup(connection.close)
        hello = connection.hello(own=Serving.own(connection))
        connection.send(INITIAL, crypto(0, hello))
        packet = self.follow(connection, hello)
        connection.finish(self.public)
        self.assertEqual(connection.peer[quiclib.ORIGINAL_DESTINATION], connection.original)
        self.assertEqual(connection.peer[quiclib.RETRY_SOURCE], packet.source)
        self.assertEqual(connection.peer[quiclib.INITIAL_SOURCE], connection.destination)
        self.assertNotEqual(connection.destination, packet.source)
        self.usable(Client(connection))
        # A token is for the one who was given it, as it was given.
        for change in (lambda token: token[:-1] + bytes([token[-1] ^ 1]), lambda token: token[:-1], lambda token: b""):
            other = Connection(self.port)
            self.addCleanup(other.close)
            hello = other.hello(own=Serving.own(other))
            other.send(INITIAL, crypto(0, hello))
            (packet,) = other.receive()
            self.assertEqual(packet.level, RETRY)
            other.destination, other.token = packet.source, change(packet.token)
            other.write[INITIAL], other.read[INITIAL] = quiclib.initial_keys(other.destination)
            other.send(INITIAL, crypto(0, hello))
            (packet,) = other.receive()
            self.assertEqual(packet.level, RETRY)
        # Nor is it for another place: the port is part of where a client
        # is, so that one token cannot be used from many at once.
        first = Connection(self.port)
        self.addCleanup(first.close)
        hello = first.hello(own=Serving.own(first))
        first.send(INITIAL, crypto(0, hello))
        (packet,) = first.receive()
        self.assertEqual(packet.level, RETRY)
        other = Connection(self.port)
        self.addCleanup(other.close)
        hello = other.hello(own=Serving.own(other))
        other.destination, other.token = packet.source, packet.token
        other.write[INITIAL], other.read[INITIAL] = quiclib.initial_keys(other.destination)
        other.send(INITIAL, crypto(0, hello))
        (packet,) = other.receive()
        self.assertEqual(packet.level, RETRY)
        # Those who have shown where they are fill the rest, and then
        # there is no answer at all.
        held = []
        for _ in range(8):
            other = Connection(self.port, timeout=0.3)
            self.addCleanup(other.close)
            hello = other.hello(own=Serving.own(other))
            other.send(INITIAL, crypto(0, hello))
            try:
                self.follow(other, hello)
                other.receive()
                held.append(other)
            except socket.timeout:
                break
        self.assertEqual(len(held), 5)
        # When the stuck ones have run out of time, there is room again,
        # and no token is asked for.
        time.sleep(3.5)
        connection, client = self.connect()
        self.assertEqual([packet.level for packet in connection.packets if packet.level == RETRY], [])
        self.usable(client)

    @unittest.skipUnless(CURL3, "needs a curl that speaks HTTP/3")
    def test_curl_is_sent_away_and_comes_back(self):
        self.start(slots=64, server="client_header_timeout 5s;")
        for _ in range(4):
            self.half()
        got = subprocess.run(["curl", "-sS", "--http3-only", "--cacert", self.certificate, "--resolve", "example.test:%d:127.0.0.1" % self.port,
                              "--max-time", "20", "-w", "%{http_version} %{http_code}", "https://example.test:%d/hello" % self.port],
                             capture_output=True)
        self.assertEqual(got.stdout, b"hello\n3 200", got.stderr)

    def test_a_stream_the_client_does_not_let_go_of(self):
        self.start()
        connection, client = self.connect()
        # Answered before its content came, and asked to stop.
        stream = client.request(fields(extra=[(b"host", b"other.test"), (b"content-length", b"100000")]), fin=False)
        self.assertEqual(client.response(stream).status, 400)
        connection.until(lambda: stream in connection.stops)
        self.usable(client)
        started = time.monotonic()
        self.assertEqual(self.failed(connection, 10), EXCESSIVE_LOAD)
        self.assertGreater(time.monotonic() - started, 3)


class Timers(Live):
    def test_an_idle_connection_is_forgotten(self):
        self.start(server="keepalive_timeout 1s;")
        connection, client = self.connect()
        self.assertEqual(quiclib.number_of(connection.peer, quiclib.IDLE_TIMEOUT), 1000)
        self.usable(client)
        connection.auto_ack = False
        time.sleep(1.5)
        # A client that said nothing for that long knows without a word.
        stream = client.get(b"/hello")
        self.quiet(connection, 0.5)
        self.assertNotIn(stream, connection.streams)
        self.assertEqual(connection.closed, None)

    def test_a_connection_with_no_request_is_closed(self):
        self.start(server="keepalive_timeout 1s;")
        # Whatever else the client says in that time. It is requests that
        # keep a connection, as for HTTP/2.
        connection, client = self.connect()
        self.usable(client)
        started = time.monotonic()
        with self.assertRaises(Closed) as found:
            while time.monotonic() - started < 3:
                connection.send(ONE, quiclib.PING)
                self.quiet(connection, 0.1)
        self.assertEqual((found.exception.application, found.exception.error), (True, NO_ERROR))
        self.assertGreater(time.monotonic() - started, 0.8)
        # And one that never asked for anything.
        connection, client = self.connect()
        started = time.monotonic()
        with self.assertRaises(Closed) as found:
            while time.monotonic() - started < 3:
                connection.send(ONE, quiclib.PING)
                self.quiet(connection, 0.1)
        self.assertEqual((found.exception.application, found.exception.error), (True, NO_ERROR))
        self.assertGreater(time.monotonic() - started, 0.8)
        # One that asks in time is kept, each time for as long again.
        connection, client = self.connect()
        for _ in range(6):
            self.quiet(connection, 0.4)
            self.usable(client)

    def test_a_deadline_far_off_is_kept_too(self):
        # Further off than the wheel of timers turns in one round.
        self.start(server="keepalive_timeout 3s;")
        gone, client = self.connect()
        kept, other = self.connect()
        self.usable(client)
        gone.auto_ack = False
        time.sleep(2)
        self.usable(other)
        time.sleep(1.6)
        stream = client.get(b"/hello")
        self.quiet(gone, 0.3)
        self.assertNotIn(stream, gone.streams)
        self.usable(other)
        # The one that pings is told when its time without a request is up.
        started = time.monotonic()
        with self.assertRaises(Closed) as found:
            while time.monotonic() - started < 5:
                kept.send(ONE, quiclib.PING)
                self.quiet(kept, 0.2)
        self.assertEqual((found.exception.application, found.exception.error), (True, NO_ERROR))
        self.assertGreater(time.monotonic() - started, 2.5)
        self.assertLess(time.monotonic() - started, 3.8)

    def test_requests_keep_a_connection(self):
        self.start(server="keepalive_timeout 1s;")
        connection, client = self.connect()
        found = client.response(client.get(b"/slow/2500"))
        self.assertEqual(found.content, b"slow\n")
        # It asked whether the client was still there.
        self.assertTrue([entry for entry in connection.frames if entry[0] == ONE and entry[1] == "ping"])
        self.usable(client)

    def test_requests_that_do_not_come(self):
        self.start(server="client_header_timeout 300ms; client_body_timeout 300ms;")
        connection, client = self.connect()
        # A head that never finishes.
        head = frame(HEADERS, h3lib.encode(fields(b"POST", b"/echo")))
        stream = client.next
        client.next += 4
        client.send(stream, head[:-3])
        found = client.response(stream)
        self.assertEqual(found.status, 408)
        connection.until(lambda: stream in connection.stops)
        client.reset(stream, NO_ERROR)
        # Content that stops coming.
        stream = client.request(fields(b"POST", b"/echo"), fin=False)
        client.send(stream, frame(DATA, b"some"))
        found = client.response(stream)
        self.assertEqual(found.status, 408)
        client.reset(stream, NO_ERROR)
        self.usable(client)
        self.quiet(connection, 0.3)
        self.assertEqual(connection.resets, {})

    def test_a_backend_that_does_not_answer(self):
        self.start(locations="location /hang { proxy_pass http://app; proxy_read_timeout 300ms; }")
        connection, client = self.connect()
        self.assertEqual(client.response(client.get(b"/hang")).status, 504)
        self.usable(client)

    def test_a_handshake_that_does_not_end(self):
        self.start(slots=16, server="client_header_timeout 500ms;")
        # Three handshakes fit at once. One is taken by a client that says
        # no more, which leaves too few to give away unasked: the others
        # are sent away for a token. It is given back when its time is up.
        stuck = [self.half() for _ in range(4)]
        for client in stuck:
            self.quiet(client, 0.1)
        self.assertEqual([len([packet for packet in client.packets if packet.level == RETRY]) for client in stuck], [0, 1, 1, 1])
        time.sleep(1.2)
        connection, client = self.connect()
        self.usable(client)
        self.assertEqual([packet.level for packet in connection.packets if packet.level == RETRY], [])

    def test_stopping(self):
        self.start()
        connection, client = self.connect()
        idle, _ = self.connect()
        slow = client.get(b"/slow/600")
        self.quiet(connection, 0.1)
        self.proxy.signal(signal.SIGTERM)
        found = self.closed(idle)
        self.assertEqual((found.application, found.error), (True, NO_ERROR))
        connection.until(lambda: client.goaway() is not None)
        self.assertEqual(client.goaway(), 4)
        # A request that comes now is not taken.
        late = client.get(b"/hello")
        self.assertEqual(client.response(slow).content, b"slow\n")
        found = self.closed(connection)
        self.assertEqual((found.application, found.error), (True, NO_ERROR))
        self.assertNotIn(late, connection.streams)
        self.assertEqual(self.proxy.wait(), 0)


class Datagrams(Live):
    def test_a_version_the_proxy_does_not_speak(self):
        self.start()
        client = Connection(self.port, version=0x1a2a3a4a, timeout=0.3)
        self.addCleanup(client.close)
        client.send(INITIAL, crypto(0, client.hello()), pad=0)
        with self.assertRaises(socket.timeout):
            client.receive()
        client.send(INITIAL, crypto(0, client.hello()))
        (packet,) = client.receive()
        self.assertEqual(packet.level, "negotiation")
        self.assertEqual((packet.destination, packet.source), (client.source, client.original))
        self.assertIn(1, packet.versions)

    def test_what_is_not_a_client_s_first_datagram(self):
        self.start()
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(probe.close)
        probe.connect(("127.0.0.1", self.port))
        probe.settimeout(0.2)
        rng = random.Random(5)
        client = Connection(self.port)
        hello = client.packet(INITIAL, crypto(0, client.hello()), number=0)
        client.close()
        said = [b"", b"\x00", bytes(1200), b"\x40" + bytes(40), b"\xc0" + bytes(1300), hello, hello + bytes(600),
                b"\xc0\x00\x00\x00\x01\x04abcd\x00" + bytes(1200), b"\xc0\x00\x00\x00\x01\xff" + bytes(1300)]
        said += [rng.randbytes(rng.choice([1, 20, 60, 1200, 1400, 1473, 3000])) for _ in range(300)]
        for data in said:
            probe.send(data)
        answers = 0
        try:
            while True:
                data = probe.recv(65536)
                # Nothing but an offer of versions answers any of these.
                self.assertEqual(data[1:5], bytes(4), data[:20])
                answers += 1
        except socket.timeout:
            pass
        self.assertLess(answers, 100)
        connection, client = self.connect()
        self.usable(client)

    def test_a_connection_stays_where_it_was_made(self):
        self.start()
        connection, client = self.connect()
        self.usable(client)
        # Its packets from another port are not listened to.
        other = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(other.close)
        other.settimeout(0.3)
        request = frame(HEADERS, h3lib.encode(fields(path=b"/hello")))
        other.sendto(connection.packet(ONE, stream_frame(4, request, 0, True)), ("127.0.0.1", self.port))
        with self.assertRaises(socket.timeout):
            other.recv(65536)
        self.quiet(connection, 0.2)
        self.assertNotIn(4, connection.streams)
        client.next = 8
        self.usable(client)

    def test_what_is_lost_comes_again(self):
        self.start()
        for seed in range(int(os.environ.get("H3LIVE_LOSSES", "3"))):
            with self.subTest(seed=seed):
                sock = Lossy(self.port, random.Random(seed))
                connection, client = self.connect(sock=sock, own={"MAX_STREAM_DATA_LOCAL": 1 << 24})
                sock.on = True
                content = pattern(12000)
                up = frame(HEADERS, h3lib.encode(fields(b"POST", b"/echo", [(b"content-length", b"12000")]))) + frame(DATA, content)
                self.deliver(connection, 0, up)
                self.deliver(connection, 4, frame(HEADERS, h3lib.encode(fields(path=b"/bytes/200000"))))
                connection.until(lambda: connection.complete(0) and connection.complete(4), 60)
                self.assertEqual(self.echo(client.read(0))["body_sha256"], hashlib.sha256(content).hexdigest())
                self.assertEqual(client.read(4).content, pattern(200000))
                self.assertGreater(sock.lost, 10)
                connection.close()

    def deliver(self, connection, number, data, piece=1000):
        """Sends a stream's bytes the way a real client does: again, for
        as long as the proxy has not acknowledged them."""
        waiting = {}

        def send(at, part):
            waiting[connection.next[2]] = (at, part)
            connection.send(ONE, stream_frame(number, part, at, at + len(part) >= len(data)))

        for at in range(0, max(len(data), 1), piece):
            send(at, data[at:at + piece])
        for _ in range(400):
            self.quiet(connection, 0.1)
            left = sorted(found for sent, found in waiting.items() if sent not in connection.acked[2])
            waiting.clear()
            if not left:
                return
            for at, part in left:
                send(at, part)
        self.fail("the proxy never took the stream")

    def test_connections_at_once(self):
        self.start(top="worker_processes 2;")
        clients = [self.connect() for _ in range(60)]
        streams = [(client, client.get(b"/echo/%d" % index), index) for index, (_, client) in enumerate(clients)]
        for client, stream, index in streams:
            self.assertEqual(self.echo(client.response(stream))["target"], "/echo/%d" % index)
        for connection, client in clients:
            self.usable(client)


class Fuzz(Live):
    def test_streams_of_any_kind_leave_the_proxy_answering(self):
        self.start(slots=64, server="client_header_timeout 1s; client_body_timeout 1s; send_timeout 1s; keepalive_timeout 1s;",
                   locations="location /hang { proxy_pass http://app; proxy_read_timeout 1s; }")
        before = self.capacity()
        self.assertGreater(before, 20)
        self.assertLess(before, 40)
        rng = random.Random(int(os.environ.get("H3LIVE_SEED", "11")))
        known = {FRAME_UNEXPECTED, FRAME_ERROR, DECOMPRESSION_FAILED, STREAM_CREATION_ERROR, CLOSED_CRITICAL_STREAM, MISSING_SETTINGS,
                 h3lib.SETTINGS_ERROR, h3lib.ID_ERROR, h3lib.ENCODER_STREAM_ERROR, h3lib.DECODER_STREAM_ERROR, EXCESSIVE_LOAD}
        ended, answered = set(), 0
        for round in range(int(os.environ.get("H3LIVE_CONNECTIONS", "60"))):
            try:
                connection, client = self.connect(greet=False, timeout=0.5)
            except (socket.timeout, TimeoutError):
                # Full of what earlier rounds left behind, for a while.
                continue
            connection.sock.settimeout(0.05)
            head = frame(HEADERS, h3lib.encode(rng.choice([fields(path=b"/echo"), fields(path=b"/hello"), fields(path=b"/hang"),
                                                           fields(path=b"/bytes/50000"), fields(b"POST", b"/echo", [(b"content-length", b"3")]),
                                                           fields()[:2], fields(extra=[(b"X", b"y")])]), rng))

            def some():
                roll = rng.random()
                if roll < 0.4:
                    return head
                if roll < 0.6:
                    return frame(DATA, rng.randbytes(rng.choice([0, 3, 3, 500])))
                if roll < 0.7:
                    return frame(rng.choice([0x21, 0x40, 3, 4, 5, 7, 13, 2, rng.randrange(1 << 16)]), rng.randbytes(rng.randrange(20)))
                if roll < 0.8:
                    return frame(HEADERS, rng.randbytes(rng.randrange(1, 40)))
                if roll < 0.9:
                    whole = head + frame(DATA, b"abc")
                    return whole[:rng.randrange(len(whole) + 1)]
                return rng.randbytes(rng.randrange(1, 60))

            try:
                for _ in range(rng.randrange(1, 30)):
                    roll = rng.random()
                    if roll < 0.1:
                        which = rng.choice([2, 6, 10])
                        said = rng.choice([b"\x00" + settings([(rng.choice([1, 6, 7, 0x21, 4]), rng.randrange(100))]), b"\x02\x20", b"\x03",
                                           b"\x03" + h2lib.integer(0x40, 6, rng.randrange(1000)), frame(0x21, b"x"), frame(GOAWAY, b"\x04"),
                                           rng.randbytes(rng.randrange(1, 9))])
                        client.send(which, said, fin=rng.random() < 0.05)
                    elif roll < 0.8 and client.next < 400:
                        stream = client.next
                        client.next += 4
                        said = b"".join(some() for _ in range(rng.randrange(1, 4))) if rng.random() < 0.5 else head
                        client.send(stream, said, fin=rng.random() < 0.9, piece=rng.choice([1100, 1100, 9]))
                    elif client.sent:
                        stream = rng.choice(list(client.sent))
                        rng.choice([lambda: client.reset(stream, rng.randrange(1 << 12)), lambda: client.stop(stream, rng.randrange(1 << 12)),
                                    lambda: connection.send(ONE, quiclib.PING),
                                    lambda: connection.send(ONE, max_stream_data(stream, rng.randrange(1 << 20))),
                                    lambda: connection.send(ONE, stream_frame(stream, rng.randbytes(20), rng.randrange(1 << 16), rng.random() < 0.3))])()
                    if rng.random() < 0.3:
                        self.quiet(connection, 0.02)
                self.quiet(connection, 0.1)
            except Closed as found:
                # An error of HTTP/3's, or the transport's for a frame
                # about a stream in a state it cannot be in.
                self.assertTrue((found.application and found.error in known)
                                or (not found.application and found.error in (quiclib.STREAM_STATE_ERROR, quiclib.FINAL_SIZE_ERROR,
                                                                              quiclib.STREAM_LIMIT_ERROR, quiclib.FLOW_CONTROL_ERROR)), found)
                ended.add((found.application, found.error))
            for stream in connection.streams:
                if stream % 4 == 0 and connection.complete(stream):
                    answered += client.read(stream).status in (200, 400, 431)
            # Most go without a word.
            if rng.random() < 0.3 and connection.closed is None:
                connection.send(ONE, connection_close(0, application=True))
            connection.close()
            self.assertTrue(self.proxy.alive(), "the proxy died at round %d" % round)
        self.assertGreater(len(ended), 3)
        self.assertGreater(answered, 8)
        # Whatever was left half done is given up within the timeouts. A
        # slot that never came back would leave room for one request fewer.
        deadline = time.time() + 20
        after = None
        while after != before:
            self.assertLess(time.time(), deadline, "%s requests fit where %d did" % (after, before))
            time.sleep(0.5)
            try:
                after = self.capacity()
            except (Closed, OSError, TimeoutError, AssertionError):
                after = None
        with Plain(self.port) as plain:
            plain.send(request(target="/hello"))
            self.assertEqual(plain.response().body, b"hello\n")


if __name__ == "__main__":
    unittest.main()
