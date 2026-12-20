"""The proxy behind a TLS listener: what curl and openssl make of it, and
what it makes of a client that does everything a TLS client may do and a
good deal that one may not."""

import hashlib
import json
import os
import random
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import time
import unittest

import h2lib
import tlslib
from h2lib import Connection
from harness import BINARY, Client, Incomplete, Proxy, free_port, request
from origin import Origin, pattern
from test_tls_server import OPENSSL, disturb, make_identity, signed_as_expected
from tlslib import extensions

CURL = shutil.which("curl")
HELLO = request("GET", "/hello")


@unittest.skipUnless(OPENSSL, "openssl is not installed")
class Secure(unittest.TestCase):
    def identity(self, name="example.test", stem="server"):
        if not hasattr(self, "directory"):
            self.directory = tempfile.mkdtemp(prefix="ratgnix-tls.")
            self.addCleanup(shutil.rmtree, self.directory, True)
        return make_identity(self.directory, name, stem=stem)

    def start(self, server="", slots=64, http="", http2=True):
        """A proxy with one TLS listener whose default server is for
        example.test. `http` adds servers: PORT in it is the listener's."""
        self.certificate, self.key, self.public = self.identity()
        self.origin = Origin("a")
        self.addCleanup(self.origin.close)
        self.port = free_port()
        self.proxy = Proxy("""
            events { worker_connections %d; }
            worker_shutdown_timeout 2s;
            http {
                upstream app { server 127.0.0.1:%d; keepalive 8; }
                server {
                    listen 127.0.0.1:%d ssl;
                    server_name example.test;
                    ssl_certificate %s;
                    ssl_certificate_key %s;
                    client_max_body_size 0;
                    %s
                    %s
                    location / { proxy_pass http://app; proxy_set_header X-Forwarded-Proto $scheme; }
                    location = /hello { return 200 "hello\\n"; }
                }
                %s
            }
        """ % (slots, self.origin.port, self.port, self.certificate, self.key, "http2 on;" if http2 else "", server,
               http.replace("PORT", str(self.port))), self.port)
        self.addCleanup(self.stop)

    def stop(self):
        self.assertEqual(self.proxy.stop(), 0)

    def raw(self, timeout=10):
        """A TLS client that has sent nothing yet."""
        sock = socket.create_connection(("127.0.0.1", self.port))
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.addCleanup(sock.close)
        return tlslib.Client(sock, timeout=timeout)

    def secure(self, alpn=(), name=b"example.test", public=None, pieces=16384, timeout=10):
        """An open connection, as a socket."""
        client = self.raw(timeout)
        client.handshake(public or self.public, found=extensions(name=name, shares=((0x1d, client.share),), alpn=alpn))
        return tlslib.Stream(client, pieces)

    def http1(self, **more):
        stream = self.secure(**more)
        return Client(self.port, sock=stream), stream

    def http2(self, **options):
        return Connection(self.port, sock=self.secure(alpn=(b"h2",)), **options)

    def hello(self, client):
        """The connection carries a request."""
        client.send(HELLO)
        response = client.response()
        self.assertEqual((response.status, response.body), (200, b"hello\n"))

    def closes(self, sock, within=5):
        """Waits for the proxy to close a socket and returns how long that
        took. What it sends first is thrown away."""
        started = time.monotonic()
        sock.settimeout(within)
        try:
            while sock.recv(65536):
                pass
        except ConnectionError:
            pass
        except socket.timeout:
            self.fail("the proxy kept the connection for %s seconds" % within)
        return time.monotonic() - started


@unittest.skipUnless(CURL, "curl is not installed")
class Curl(Secure):
    def curl(self, *arguments, name="example.test", certificate=None, input=None):
        return subprocess.run([CURL, "-sS", "--cacert", certificate or self.certificate, "--resolve",
                               "%s:%d:127.0.0.1" % (name, self.port), "--max-time", "60", *arguments],
                              input=input, capture_output=True)

    def url(self, path, name="example.test"):
        return "https://%s:%d%s" % (name, self.port, path)

    def test_curl_checks_the_certificate_and_speaks_both_versions(self):
        self.start()
        for flag, version in (("--http1.1", b"1.1"), ("--http2", b"2")):
            done = self.curl(flag, "-w", "%{http_version} %{http_code} %{ssl_verify_result}", self.url("/hello"))
            self.assertEqual((done.returncode, done.stdout), (0, b"hello\n" + version + b" 200 0"), done.stderr)
        # The certificate is for one name, and curl holds the proxy to it.
        done = self.curl("--http1.1", self.url("/hello", "other.test"), name="other.test")
        self.assertEqual(done.returncode, 60, done.stderr)

    def test_the_origin_is_told_the_request_came_by_https(self):
        self.start()
        for flag in ("--http1.1", "--http2"):
            done = self.curl(flag, self.url("/echo"))
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertIn(["X-Forwarded-Proto", "https"], json.loads(done.stdout)["headers"])

    def test_downloads_arrive_whole(self):
        self.start()
        for flag in ("--http1.1", "--http2"):
            done = self.curl(flag, self.url("/bytes/3000000"))
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertTrue(done.stdout == pattern(3000000), len(done.stdout))

    def test_uploads_arrive_whole(self):
        self.start()
        body = os.urandom(2500000)
        for arguments in (["--http1.1"], ["--http1.1", "-H", "Transfer-Encoding: chunked"], ["--http2"]):
            # The second origin reads slowly, so the proxy has to hold
            # records it has already read until there is room for them.
            for path in ("/echo", "/slow-read"):
                with self.subTest(arguments=arguments, path=path):
                    done = self.curl(*arguments, "--data-binary", "@-", "-H", "Content-Type: application/octet-stream",
                                     self.url(path), input=body)
                    self.assertEqual(done.returncode, 0, done.stderr)
                    seen = json.loads(done.stdout)
                    self.assertEqual((seen["body_length"], seen["body_sha256"]), (len(body), hashlib.sha256(body).hexdigest()))

    def test_a_connection_carries_request_after_request(self):
        self.start()
        for flag in ("--http1.1", "--http2"):
            done = self.curl(flag, "-w", "%{http_code} %{num_connects}\n", "-o", "/dev/null", self.url("/hello"),
                             "-o", "/dev/null", self.url("/bytes/70000"), "-o", "/dev/null", self.url("/hello"))
            self.assertEqual((done.returncode, done.stdout), (0, b"200 1\n200 0\n200 0\n"), done.stderr)


class OpenSsl(Secure):
    def s_client(self, sent, *arguments):
        done = subprocess.run([OPENSSL, "s_client", "-connect", "127.0.0.1:%d" % self.port, "-CAfile", self.certificate,
                               "-servername", "example.test", "-ign_eof", *arguments], input=sent, capture_output=True, timeout=30)
        return done.returncode, done.stdout.decode("latin-1"), done.stderr.decode("latin-1")

    def test_openssl_verifies_the_handshake_and_reads_the_answer(self):
        self.start()
        once = request("GET", "/hello", headers=[("Connection", "close")])
        code, out, err = self.s_client(once, "-tls1_3", "-alpn", "http/1.1", "-verify_return_error")
        self.assertEqual(code, 0, err)
        for expected in ("Verification: OK", "TLSv1.3, Cipher is TLS_CHACHA20_POLY1305_SHA256", "ALPN protocol: http/1.1",
                         "HTTP/1.1 200 OK", "hello"):
            self.assertIn(expected, out)
        self.assertTrue(signed_as_expected(out), out)
        # A client that starts with a group this server lacks is asked to
        # start again, and then served.
        code, out, err = self.s_client(once, "-tls1_3", "-groups", "P-256:X25519")
        self.assertEqual(code, 0, err)
        self.assertIn("HTTP/1.1 200 OK", out)

    def test_protocols_are_agreed_from_what_the_listener_speaks(self):
        self.start()
        # HTTP/2 is agreed, so the proxy ends a connection that then
        # brings a request in HTTP/1.1.
        code, out, err = self.s_client(HELLO, "-tls1_3", "-alpn", "h2,http/1.1")
        self.assertIn("ALPN protocol: h2", out)
        self.assertNotIn("HTTP/1.1 200", out)
        code, out, err = self.s_client(HELLO, "-tls1_3", "-alpn", "spdy/3")
        self.assertIn("alert number 120", err)

    def test_clients_this_proxy_shares_nothing_with(self):
        self.start()
        for arguments, alert in ((["-tls1_2"], 70), (["-tls1_3", "-ciphersuites", "TLS_AES_128_GCM_SHA256"], 40),
                                 (["-tls1_3", "-groups", "P-256:P-384"], 40),
                                 (["-tls1_3", "-sigalgs", "rsa_pss_rsae_sha256:ed25519"], 40)):
            with self.subTest(arguments=arguments):
                code, out, err = self.s_client(b"", *arguments)
                self.assertNotEqual(code, 0)
                self.assertIn("alert number %d" % alert, err)
        client, _ = self.http1()
        self.hello(client)


class Names(Secure):
    OTHER = """
        server {
            listen 127.0.0.1:PORT ssl;
            server_name other.test *.wild.test;
            ssl_certificate %s;
            ssl_certificate_key %s;
            location = /hello { return 200 "other\\n"; }
        }"""

    def begin(self):
        self.other_certificate, other_key, self.other_public = self.identity("other.test", "other")
        self.start(http=self.OTHER % (self.other_certificate, other_key))

    def test_the_name_asked_for_picks_the_certificate(self):
        self.begin()
        for name, public, acknowledged in ((b"example.test", self.public, True), (b"other.test", self.other_public, True),
                                           (b"OTHER.Test", self.other_public, True), (b"deep.wild.test", self.other_public, True),
                                           (b"wild.test", self.public, False), (b"unknown.test", self.public, False),
                                           (None, self.public, False)):
            with self.subTest(name=name):
                stream = self.secure(name=name, public=public)
                # The name is acknowledged only if a server has it.
                self.assertEqual(0 in stream.client.encrypted_extensions, acknowledged)
                self.hello(Client(self.port, sock=stream))

    def test_the_request_and_not_the_handshake_picks_the_server(self):
        # As in nginx, the name in the handshake chooses a certificate and
        # nothing else: requests go by their own Host.
        self.begin()
        client, _ = self.http1(name=b"example.test")
        client.send(request("GET", "/hello", host="other.test"))
        self.assertEqual(client.response().body, b"other\n")
        client.send(request("GET", "/hello", host="example.test"))
        self.assertEqual(client.response().body, b"hello\n")

    @unittest.skipUnless(CURL, "curl is not installed")
    def test_curl_verifies_each_name_against_its_own_certificate(self):
        self.begin()
        for name, certificate, body in (("example.test", self.certificate, b"hello\n"), ("other.test", self.other_certificate, b"other\n")):
            done = subprocess.run([CURL, "-sS", "--cacert", certificate, "--resolve", "%s:%d:127.0.0.1" % (name, self.port),
                                   "--max-time", "30", "https://%s:%d/hello" % (name, self.port)], capture_output=True)
            self.assertEqual((done.returncode, done.stdout), (0, body), done.stderr)


class Protocols(Secure):
    def test_http2_is_spoken_when_the_handshake_agreed_it(self):
        self.start()
        connection = self.http2()
        response = connection.wait(connection.get(b"/hello"))
        self.assertEqual((response.status, response.body), (200, b"hello\n"))
        response = connection.wait(connection.get(b"/echo"))
        self.assertIn(["X-Forwarded-Proto", "https"], json.loads(response.body)["headers"])
        response = connection.wait(connection.get(b"/bytes/100000"))
        self.assertTrue(response.body == pattern(100000))
        body = pattern(50000)
        response = connection.wait(connection.post(b"/echo", body))
        self.assertEqual(json.loads(response.body)["body_sha256"], hashlib.sha256(body).hexdigest())

    def test_http2_that_was_agreed_has_to_come(self):
        self.start()
        stream = self.secure(alpn=(b"h2",))
        stream.sendall(HELLO)
        self.assertEqual((stream.recv(100), stream.ended), (b"", "notify"))

    def test_http2_is_not_spoken_unless_it_was_agreed(self):
        self.start()
        for alpn in ((), (b"http/1.1",)):
            with self.subTest(alpn=alpn):
                client, _ = self.http1(alpn=alpn)
                client.send(h2lib.PREFACE + h2lib.settings())
                self.assertRegex(client.everything(), rb"^HTTP/1\.1 (400|505) ")

    def test_a_listener_without_http2_agrees_only_to_http1(self):
        self.start(http2=False)
        stream = self.secure(alpn=(b"h2", b"http/1.1"))
        self.assertEqual(stream.client.encrypted_extensions[16], tlslib.u16(tlslib.u8(b"http/1.1")))
        self.hello(Client(self.port, sock=stream))
        client = self.raw()
        client.send_hello(extensions(shares=((0x1d, client.share),), alpn=(b"h2",)))
        self.assertEqual(client.expect_alert(), 120)

    def test_http2_is_picked_from_the_named_server(self):
        other_cert, other_key, other_pub = self.identity("h2.test", "h2vhost")
        self.start(http2=False, http="""
            server {
                listen 127.0.0.1:PORT ssl;
                server_name h2.test;
                http2 on;
                ssl_certificate %s;
                ssl_certificate_key %s;
                location = /hello { return 200 "h2\\n"; }
            }""" % (other_cert, other_key))
        # Default server has http2 off -> negotiates http/1.1.
        stream = self.secure(name=b"example.test", alpn=(b"h2", b"http/1.1"))
        self.assertEqual(stream.client.encrypted_extensions[16], tlslib.u16(tlslib.u8(b"http/1.1")))
        self.hello(Client(self.port, sock=stream))
        # Named server has http2 on -> negotiates h2.
        h2_stream = self.secure(name=b"h2.test", public=other_pub, alpn=(b"h2", b"http/1.1"))
        self.assertEqual(h2_stream.client.encrypted_extensions[16], tlslib.u16(tlslib.u8(b"h2")))
        connection = Connection(self.port, sock=h2_stream)
        self.addCleanup(connection.close)
        reply = connection.wait(connection.get(b"/hello", authority=b"h2.test"))
        self.assertEqual((reply.status, reply.body), (200, b"h2\n"))


class Handshakes(Secure):
    def test_a_hello_that_arrives_in_pieces(self):
        self.start()
        # Records of a few bytes, records cut across writes, and pauses
        # long enough for the proxy to go back to waiting between them.
        for pieces, cut, pause in ((1, 0, 0), (7, 0, 0.002), (100, 0, 0.2), (16384, 1, 0), (16384, 50, 0.15)):
            with self.subTest(pieces=pieces, cut=cut):
                client = self.raw()
                message = tlslib.client_hello(extensions(shares=((0x1d, client.share),)))
                client.transcript += message
                records = b"".join(tlslib.record(tlslib.HANDSHAKE, message[at:at + pieces], 0x0301)
                                   for at in range(0, len(message), pieces))
                cut = cut or len(records)
                for at in range(0, len(records), cut):
                    client.send(records[at:at + cut])
                    time.sleep(pause)
                self.assertTrue(client.read_server_hello())
                client.read_flight(self.public)
                client.send_finished(pieces=5)
                self.hello(Client(self.port, sock=tlslib.Stream(client)))

    def test_a_handshake_that_is_asked_to_start_again(self):
        self.start()
        client = self.raw()
        session = os.urandom(32)
        client.send_hello(extensions(shares=(), groups=(0x17, 0x1d)), session=session)
        self.assertFalse(client.read_server_hello())
        self.assertEqual(client.session_echo, session)
        client.send_hello(extensions(shares=((0x1d, client.share),), groups=(0x17, 0x1d)), session=session)
        self.assertTrue(client.read_server_hello())
        client.read_flight(self.public)
        client.send_finished()
        self.hello(Client(self.port, sock=tlslib.Stream(client)))
        # Once, and no more.
        client = self.raw()
        client.send_hello(extensions(shares=()))
        self.assertFalse(client.read_server_hello())
        client.send_hello(extensions(shares=()))
        self.assertEqual(client.expect_alert(), 47)

    def test_hellos_the_proxy_refuses(self):
        self.start()
        share = ((0x1d, bytes(range(32))),)
        cases = [
            ("no supported_versions", dict(found=extensions(shares=share, versions=None)), 70),
            ("compression", dict(found=extensions(shares=share), compression=b"\x01\x00"), 47),
            ("an extension twice", dict(found=extensions(shares=share, last=[(0, b"\x00\x00")])), 47),
            ("a share that gives no secret", dict(found=extensions(shares=((0x1d, bytes(32)),))), 47),
            ("a name with a NUL", dict(found=extensions(shares=share, name=b"a\x00b")), 47),
            ("no shares extension", dict(found=extensions(shares=None)), 109),
            ("no suite of ours", dict(found=extensions(shares=share), suites=(0x1301, 0x1302)), 40),
            ("no protocol of ours", dict(found=extensions(shares=share, alpn=(b"spdy/3", b"h3"))), 120),
            ("a session id of 33 bytes", dict(found=extensions(shares=share), session=bytes(33)), 50),
            ("another message type", dict(found=extensions(shares=share), kind=2), 10),
        ]
        for name, arguments, alert in cases:
            with self.subTest(name):
                client = self.raw()
                client.send_hello(**arguments)
                self.assertEqual(client.expect_alert(), alert)
                self.assertLess(self.closes(client.sock), 2)
        # What is not TLS at all, a request in the clear among it.
        for sent in (HELLO, b"\x16\x03\x01\x00\x00", b"\x17\x03\x03\x00\x05hello", bytes(600)):
            with self.subTest(sent=sent[:20]):
                client = self.raw()
                client.send(sent)
                self.assertEqual(client.expect_alert(), 10)
                self.assertLess(self.closes(client.sock), 2)
        client, _ = self.http1()
        self.hello(client)

    def test_a_finished_that_is_wrong(self):
        self.start()
        client = self.raw()
        client.send_hello()
        self.assertTrue(client.read_server_hello())
        client.read_flight(self.public)
        client.send_finished(verify=bytes(32))
        self.assertEqual(client.expect_alert(), 51)
        self.assertLess(self.closes(client.sock), 2)

    def test_a_handshake_that_stalls_is_closed_on_time(self):
        self.start(server="client_header_timeout 1s;")
        stalled = []
        # Nothing sent, half a hello, and everything but the Finished.
        stalled.append(self.raw())
        client = self.raw()
        message = tlslib.client_hello(extensions(shares=((0x1d, client.share),)))
        client.send(tlslib.record(tlslib.HANDSHAKE, message, 0x0301)[:70])
        stalled.append(client)
        client = self.raw()
        client.send_hello()
        self.assertTrue(client.read_server_hello())
        client.read_flight(self.public)
        stalled.append(client)
        started = time.monotonic()
        for client in stalled:
            self.closes(client.sock)
            self.assertTrue(0.6 < time.monotonic() - started < 4, time.monotonic() - started)
        # One that goes on a byte at a time is no better off: the time
        # runs from the connection, not from the last byte.
        client = self.raw()
        record = tlslib.record(tlslib.HANDSHAKE, message, 0x0301)
        started = time.monotonic()
        try:
            for at in range(len(record) - 1):
                client.send(record[at:at + 1])
                time.sleep(0.05)
        except OSError:
            pass
        self.closes(client.sock)
        self.assertLess(time.monotonic() - started, 4)

    def test_a_head_that_never_ends_is_answered_under_tls(self):
        self.start(server="client_header_timeout 1s;")
        client, stream = self.http1()
        client.send(b"GET /hello HTTP/1.1\r\nHost: exam")
        self.assertEqual(client.response().status, 408)
        self.assertEqual((client.everything(), stream.ended), (b"", "notify"))


class Open(Secure):
    def test_requests_in_records_of_every_size(self):
        self.start()
        body = pattern(3000)
        for pieces in (1, 2, 333, 16384):
            with self.subTest(pieces=pieces):
                client, _ = self.http1(pieces=pieces)
                for _ in range(2):
                    client.send(request("POST", "/echo", body=body))
                    self.assertEqual(json.loads(client.response().body)["body_sha256"], hashlib.sha256(body).hexdigest())

    def test_requests_that_fill_the_buffer_to_the_brim(self):
        # The buffer's worth in four records and one more request behind
        # them in the same write. The proxy has taken that request off the
        # socket before it has room for it, and nothing more will arrive
        # to remind it.
        self.start()
        short = len(request("GET", "/hello", headers=[("X-Pad", "")]))
        large = request("GET", "/hello", headers=[("X-Pad", "p" * (8192 - short))])
        head = request("POST", "/echo", headers=[("Content-Length", "00000")])
        body = pattern(32768 - len(head))
        upload = request("POST", "/echo", headers=[("Content-Length", "%05d" % len(body))]) + body
        for name, sent, answers in (("four requests", large * 4, 4), ("one request and its body", upload, 1)):
            with self.subTest(name):
                self.assertEqual(len(sent), 32768)
                client, stream = self.http1()
                keys = stream.client.write
                stream.client.send(b"".join(keys.seal(tlslib.DATA, sent[at:at + 8192]) for at in range(0, 32768, 8192))
                                   + keys.seal(tlslib.DATA, HELLO))
                for _ in range(answers):
                    self.assertEqual(client.response().status, 200)
                self.assertEqual(client.response().body, b"hello\n")

    def test_padding_and_empty_records_are_stepped_over(self):
        self.start()
        client, stream = self.http1()
        for at in range(0, len(HELLO), 5):
            for _ in range(32):
                stream.client.write_data(b"")
            stream.client.write_data(HELLO[at:at + 5], pad=at * 7)
        response = client.response()
        self.assertEqual(response.body, b"hello\n")
        # A run of empty records longer than that is a client wasting time.
        for _ in range(33):
            stream.client.write_data(b"")
        self.assertEqual((client.everything(), stream.ended), (b"", 10))

    def test_a_download_through_records(self):
        self.start()
        client, _ = self.http1()
        client.send(request("GET", "/bytes/200000"))
        self.assertTrue(client.response().body == pattern(200000))
        self.hello(client)

    def test_keys_change_in_both_directions(self):
        self.start()
        client, stream = self.http1()
        for round in range(6):
            stream.client.update(round % 2)
            self.hello(client)
        self.assertEqual(stream.updates, 3)
        # In the middle of a request, too.
        stream.client.write_data(HELLO[:10])
        stream.client.update(1)
        stream.client.write_data(HELLO[10:])
        self.assertEqual(client.response().body, b"hello\n")
        self.assertEqual(stream.updates, 4)

    def test_keys_are_not_changed_without_end(self):
        self.start()
        client, stream = self.http1()
        for _ in range(9):
            stream.client.update(0)
        self.assertEqual((client.everything(), stream.ended), (b"", 10))

    def test_records_the_proxy_must_refuse(self):
        self.start()
        cases = [
            ("a record that does not open", lambda c: c.send(c.write.seal(tlslib.DATA, b"x")[:-1] + b"\x00"), 20),
            ("a record in the clear", lambda c: c.send(tlslib.record(tlslib.DATA, b"GET / HTTP/1.1\r\n\r\n")), 20),
            # Its header is enough, and all that is sent: what the proxy
            # left unread could take the alert with it when it closes.
            ("a record that is too long", lambda c: c.send(struct.pack(">BHH", 23, 0x0303, 16641)), 22),
            ("a handshake message", lambda c: c.send_sealed(tlslib.HANDSHAKE, b"\x01\x00\x00\x00"), 10),
            ("a key update that asks for nonsense", lambda c: c.send_sealed(tlslib.HANDSHAKE, b"\x18\x00\x00\x01\x02"), 47),
            ("a record of no known kind", lambda c: c.send_sealed(99, b"x"), 10),
        ]
        for name, send, alert in cases:
            with self.subTest(name):
                client, stream = self.http1()
                self.hello(client)
                send(stream.client)
                self.assertEqual((client.everything(), stream.ended), (b"", alert))
        client, _ = self.http1()
        self.hello(client)

    def test_an_end_is_said_and_a_cut_is_not(self):
        self.start(server="keepalive_timeout 1s;")
        # A response that ends the connection.
        client, stream = self.http1()
        client.send(request("GET", "/hello", headers=[("Connection", "close")]))
        self.assertEqual(client.response().body, b"hello\n")
        self.assertEqual((client.everything(), stream.ended), (b"", "notify"))
        # A body that ends where the connection does: the goodbye is all
        # that tells its end from a cut.
        client, stream = self.http1()
        client.send(request("GET", "/close/5000", version="HTTP/1.0"))
        self.assertTrue(client.response().body == pattern(5000))
        self.assertEqual(stream.ended, "notify")
        # A connection that sat idle for too long.
        client, stream = self.http1()
        self.hello(client)
        self.assertEqual((client.everything(), stream.ended), (b"", "notify"))
        # A response the origin cut short is not passed off as a whole one.
        client, stream = self.http1()
        client.send(request("GET", "/cut-length/5000"))
        with self.assertRaises(Incomplete):
            client.response()
        self.assertEqual(stream.ended, "cut")
        client, stream = self.http1()
        client.send(request("GET", "/cut-length/5000", version="HTTP/1.0"))
        with self.assertRaises(Incomplete):
            client.response()
        self.assertEqual(stream.ended, "cut")

    def test_a_client_that_ends_its_side_is_still_answered(self):
        self.start()
        # With a goodbye and the socket's end, with the goodbye alone, and
        # with the socket's end alone.
        for goodbye, end in ((True, True), (True, False), (False, True)):
            with self.subTest(goodbye=goodbye, end=end):
                client, stream = self.http1()
                client.send(request("GET", "/slow/200"))
                if goodbye:
                    stream.client.send_sealed(tlslib.ALERT, b"\x01\x00")
                if end:
                    stream.client.sock.shutdown(socket.SHUT_WR)
                self.assertEqual(client.response().body, b"slow\n")
                self.assertEqual((client.everything(), stream.ended), (b"", "notify"))

    def test_an_alert_gives_the_connection_up(self):
        self.start()
        client, stream = self.http1()
        client.send(request("GET", "/slow/300"))
        stream.client.send_sealed(tlslib.ALERT, b"\x02\x5a")
        self.assertLess(self.closes(stream.client.sock), 2)


class Pressure(Secure):
    def busy(self):
        """The processor time the proxy has used, in ticks."""
        with open("/proc/%d/stat" % self.proxy.process.pid) as stat:
            fields = stat.read().rsplit(")", 1)[1].split()
        return int(fields[11]) + int(fields[12])

    def quiet(self, seconds=1.5):
        before = self.busy()
        time.sleep(seconds)
        self.assertLessEqual(self.busy() - before, 4, "the proxy is busy with clients that are only waiting")

    def test_clients_that_wait_cost_nothing(self):
        self.start(server="client_header_timeout 30s; send_timeout 30s; keepalive_timeout 30s;")
        # Nothing sent, half a hello, everything but the Finished.
        self.raw()
        client = self.raw()
        client.send(tlslib.record(tlslib.HANDSHAKE, tlslib.client_hello(extensions(shares=((0x1d, client.share),))), 0x0301)[:70])
        client = self.raw()
        client.send_hello()
        client.read_server_hello()
        client.read_flight(self.public)
        # Open and silent, part of a record, part of a head, and a
        # connection that has carried a request.
        self.secure()
        stream = self.secure()
        stream.client.send(stream.client.write.seal(tlslib.DATA, HELLO)[:20])
        stream = self.secure()
        stream.sendall(HELLO[:20])
        idle, _ = self.http1()
        self.hello(idle)
        # Downloads that nobody reads, in both versions.
        stream = self.secure()
        stream.sendall(request("GET", "/bytes/8000000"))
        connection = self.http2(own_settings=((4, 0x7fffffff),), credit=False)
        connection.send(h2lib.window_update(0, 0x7fff0000))
        connection.get(b"/bytes/8000000")
        # An upload that the client stops sending.
        stream = self.secure()
        stream.sendall(request("POST", "/echo", headers=[("Content-Length", "100000")]) + bytes(5000))
        time.sleep(1)
        self.quiet()
        self.hello(idle)

    def test_a_download_nobody_reads_ends_at_the_send_timeout(self):
        self.start(server="send_timeout 1s;")
        for version in (1, 2):
            with self.subTest(version=version):
                if version == 1:
                    stream = self.secure()
                    stream.sendall(request("GET", "/bytes/8000000"))
                    sock = stream.client.sock
                else:
                    connection = self.http2(own_settings=((4, 0x7fffffff),), credit=False)
                    connection.send(h2lib.window_update(0, 0x7fff0000))
                    connection.get(b"/bytes/8000000")
                    sock = connection.socket.client.sock
                time.sleep(3)
                # It is over by now. What the kernel still holds comes
                # out, and it is not all of the download.
                sock.settimeout(5)
                count = 0
                try:
                    while True:
                        data = sock.recv(1 << 20)
                        if not data:
                            break
                        count += len(data)
                except ConnectionError:
                    pass
                self.assertLess(count, 8000000)
        client, _ = self.http1()
        self.hello(client)

    def test_every_way_of_leaving_gives_the_state_back(self):
        # Sixteen slots are seven clients at a time, each with TLS state
        # from a pool of that size: a state that leaked would be missed.
        self.start(slots=16)
        rng = random.Random(7)
        for round in range(60):
            client = self.raw(timeout=5)
            way = round % 6
            try:
                if way == 1:
                    client.send(os.urandom(rng.randrange(1, 300)))
                elif way == 2:
                    client.send_hello()
                    client.read_server_hello()
                    client.read_flight(self.public)
                elif way == 3:
                    client.handshake(self.public)
                    client.write_data(request("GET", "/bytes/500000"))
                elif way == 4:
                    client.handshake(self.public)
                    client.write_data(request("GET", "/slow/2000"))
                elif way == 5:
                    client.send_hello(found=None)
                    client.expect_alert()
            except (OSError, tlslib.Ended, tlslib.Alerted):
                pass
            if round % 2:
                # A reset in place of an end.
                client.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            client.sock.close()
        held = [self.http1() for _ in range(7)]
        for client, _ in held:
            self.hello(client)
        for client, _ in held:
            self.hello(client)

    def test_keys_changed_while_nothing_is_read(self):
        # Each key update that asks for one in return is owed an answer,
        # and the proxy holds an answer until the client takes it. With
        # SEALED = 32896 and HTTP/2's STREAM_RESERVE = 4096, a stalled
        # HTTP/2 download holds at most 28716 bytes, leaving 4180 bytes of
        # room for all 16 answers, so the proxy must keep reading.
        # On HTTP/1.1, two coalesced full records (32812 bytes) leave 84
        # bytes: one answer fits and stops reading until the client drains.
        self.start(server="send_timeout 30s;")
        self.assertTrue(self.asked_and_not_read())
        client, stream = self.http1()
        client.send(request("GET", "/bytes/8000000"))
        time.sleep(0.5)
        stream.client.update(1)
        stream.client.update(1)
        time.sleep(0.2)
        response = client.response()
        self.assertEqual((response.status, response.body), (200, pattern(8000000)))
        self.hello(client)
        self.assertEqual(stream.updates, 2)

    # A connection's buffer for sealed records (SEALED in src/worker/secure.rt),
    # the room an answer may need (REPLY in crates/tls/src/server.rt), and a
    # KeyUpdate as a record.
    ROOM, SPARE, ANSWER = 32896, 64, 27

    def asked_and_not_read(self):
        """Stops the proxy in an HTTP/2 download, asks sixteen times for
        new keys and sends a request. Checks that the request went on when
        there was room for every answer in SEALED, and returns whether it
        went on."""
        connection = self.http2(own_settings=((4, 0x7fffffff),), credit=False)
        connection.send(h2lib.window_update(0, 0x7fff0000))
        connection.get(b"/bytes/8000000")
        time.sleep(1)
        stream = connection.socket
        sock = stream.client.sock
        sock.settimeout(0.2)
        raw = bytearray(stream.client.raw)
        # Enough records to be allowed that many updates: window updates
        # for the connection, a byte to a record.
        frames = h2lib.window_update(0, 1) * 700
        stream.pieces = 1
        stream.sendall(frames)
        for _ in range(16):
            stream.client.update(1)
        before = self.origin.requests
        stream.pieces = 16384
        connection.get(b"/echo")
        time.sleep(1)
        Pressure.quiet(self)
        went = self.origin.requests != before
        # Reading lets the proxy go on. The records are walked by their
        # headers, without opening them, as far as the answers.
        at, lengths, first = 0, [], None
        deadline = time.monotonic() + 30
        while first is None or self.origin.requests == before:
            self.assertLess(time.monotonic(), deadline, "the proxy never read on" if first is not None else "no answers came")
            try:
                more = sock.recv(1 << 20)
            except socket.timeout:
                continue
            if not more:
                self.fail("the proxy closed the connection")
            raw += more
            while len(raw) - at >= 5:
                lengths.append(5 + struct.unpack(">H", raw[at + 3:at + 5])[0])
                at += lengths[-1]
            if first is None:
                for number, length in enumerate(lengths):
                    if length == self.ANSWER and sum(1 for item in lengths[number:number + 24] if item == self.ANSWER) >= 8:
                        first = number
                        break
        sock.close()
        last = lengths[first - 1] if first >= 1 else 0
        pair = last + (lengths[first - 2] if first >= 2 else 0)
        if self.ROOM - pair - 16 * self.ANSWER >= self.SPARE:
            self.assertTrue(went, "stopped in records of %d bytes: the proxy waited with room to answer" % pair)
        return went


class Preflight(Secure):
    def check(self, certificate, key, options=("-t",), listen="ssl"):
        path = os.path.join(self.directory, "check.conf")
        with open(path, "w") as out:
            out.write("""worker_processes 2; events { worker_connections 16; }
                         http { server { listen 127.0.0.1:%d %s; ssl_certificate %s; ssl_certificate_key %s; } }"""
                      % (free_port(), listen, certificate, key))
        return subprocess.run([BINARY, *options, "-c", path], capture_output=True, timeout=20)

    def test_a_certificate_and_its_key_are_read_before_anything_is_served(self):
        certificate, key, _ = self.identity()
        _, other_key, _ = self.identity("other.test", "other")
        done = self.check(certificate, key)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn(b"configuration is valid", done.stderr)
        # Eight states for each of two workers.
        self.assertRegex(done.stderr, rb"tls_states=16 tls_bytes=[1-9][0-9]{5}\n")
        # A name is looked for beside the configuration.
        done = self.check("server.pem", "server.key")
        self.assertEqual(done.returncode, 0, done.stderr)
        for certificate, key, said in ((certificate, other_key, b"is not the key of the first certificate"),
                                       ("missing.pem", key, b"cannot read"), (certificate, "missing.key", b"cannot read"),
                                       (key, key, b"ssl_certificate"), (certificate, certificate, b"ssl_certificate_key")):
            for options in (("-t",), ()):
                with self.subTest(certificate=certificate, key=key, options=options):
                    done = self.check(certificate, key, options)
                    self.assertEqual(done.returncode, 1, done.stderr)
                    self.assertIn(said, done.stderr)
                    self.assertNotIn(b"configuration is valid", done.stderr)

    def test_quic_listeners_reserve_their_own_and_plain_ones_nothing(self):
        certificate, key, _ = self.identity()
        done = self.check(certificate, key, listen="quic")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn(b"configuration is valid", done.stderr)
        # Half of sixteen slots for each of two workers, and three
        # handshakes at once for each.
        self.assertRegex(done.stderr, rb"quic_connections=16 quic_handshakes=6 quic_bytes=[1-9][0-9]{5}\n")
        self.assertIn(b"tls_states=0 tls_bytes=0\n", done.stderr)
        # The longer the chain that is sent, the more each handshake keeps.
        first = int(re.search(rb"quic_bytes=([0-9]+)", done.stderr).group(1))
        # Pinned: the bytes the two workers keep for QUIC are a fixed part
        # and, for each of their eight handshake slots, the chain as its
        # Certificate message. Growing a slot, as making room for a larger
        # ServerHello in each would, shows here.
        import base64
        with open(certificate) as source:
            der = base64.b64decode(source.read().split("-----")[2])
        self.assertEqual(first - 8 * (8 + 3 + len(der) + 2), 996680)
        path = os.path.join(self.directory, "plain.conf")
        with open(path, "w") as out:
            out.write("http { server { listen 127.0.0.1:%d; } }" % free_port())
        done = subprocess.run([BINARY, "-t", "-c", path], capture_output=True, timeout=20)
        self.assertIn(b"tls_states=0 tls_bytes=0\n", done.stderr)
        self.assertIn(b"quic_connections=0 quic_handshakes=0 quic_bytes=0\n", done.stderr)
        self.assertGreater(first, 16 * 20000)


class Noise(Secure):
    def test_records_at_random_leave_the_proxy_as_it_was(self):
        self.start(slots=16)
        rng = random.Random(int(os.environ.get("TLSFUZZ_SEED", "43")))
        for index in range(int(os.environ.get("TLSFUZZ_ROUNDS", "120"))):
            client = self.raw(timeout=5)
            disturb(rng, client, self.public)
            client.sock.close()
            self.assertTrue(self.proxy.alive(), "round %d: %s" % (index, self.proxy.output()))
        held = [self.http1() for _ in range(7)]
        for client, _ in held:
            self.hello(client)


if __name__ == "__main__":
    unittest.main()
