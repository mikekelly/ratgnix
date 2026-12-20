"""The TLS 1.3 server core, one connection at a time: `tlscheck serve`
is handed a socket, and openssl or the client in tlslib is at the other
end. Nothing of the proxy is involved."""

import hashlib
import os
import random
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest

import tlslib
from harness import REQUIRE_PQ, TLSCHECK
from tlslib import Alerted, Client, Ended, extensions

OPENSSL = shutil.which("openssl")
SEC1 = bytes.fromhex("30310201010420"), bytes.fromhex("a00a06082a8648ce3d030107")
CONFIG = """[req]
distinguished_name = dn
prompt = no
x509_extensions = ext
[dn]
CN = %s
[ext]
subjectAltName = DNS:%s
basicConstraints = CA:TRUE
"""


def signed_as_expected(out):
    """Whether `openssl s_client` reports ECDSA over P-256 with SHA-256,
    in the words of OpenSSL 3.5 or in those of 3.0."""
    return ("Peer signature type: ecdsa_secp256r1_sha256" in out
            or ("Peer signature type: ECDSA" in out and "Peer signing digest: SHA256" in out))


def pem(label, der):
    import base64
    text = base64.encodebytes(der).decode()
    return "-----BEGIN %s-----\n%s-----END %s-----\n" % (label, text, label)


def make_identity(directory, name="example.test", private=None, stem="server"):
    """Writes a P-256 key this test knows the number of and a certificate
    for it that signs itself. Returns their paths and the public point."""
    private = private or int.from_bytes(os.urandom(32), "big") % (tlslib.N256 - 1) + 1
    key = os.path.join(directory, stem + ".key")
    certificate = os.path.join(directory, stem + ".pem")
    config = os.path.join(directory, stem + ".cnf")
    with open(key, "w") as out:
        out.write(pem("EC PRIVATE KEY", SEC1[0] + private.to_bytes(32, "big") + SEC1[1]))
    with open(config, "w") as out:
        out.write(CONFIG % (name, name))
    done = subprocess.run([OPENSSL, "req", "-x509", "-new", "-config", config, "-key", key, "-out", certificate,
                           "-days", "2", "-sha256"], capture_output=True)
    assert done.returncode == 0, done.stderr
    return certificate, key, tlslib.p256_multiply(private)


@unittest.skipUnless(OPENSSL, "openssl is not installed")
class Served(unittest.TestCase):
    """Starts `tlscheck serve` for each connection made to `self.port`."""

    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.mkdtemp(prefix="ratgnix-tls.")
        cls.certificate, cls.key, cls.public = make_identity(cls.directory)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.directory, ignore_errors=True)

    def setUp(self):
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(16)
        self.port = self.listener.getsockname()[1]
        self.served = []
        self.arguments = [self.certificate, self.key, "h2"]
        self.accepting = threading.Thread(target=self.accept, daemon=True)
        self.accepting.start()

    def accept(self):
        while True:
            try:
                connection, _ = self.listener.accept()
            except OSError:
                return
            process = subprocess.Popen([TLSCHECK, "serve", *self.arguments], stdin=connection, stdout=connection,
                                       stderr=subprocess.PIPE)
            connection.close()
            self.served.append(process)

    def tearDown(self):
        self.listener.close()
        for process in self.served:
            if process.poll() is None:
                process.kill()
            process.wait()
            process.stderr.close()

    def result(self, index=-1, timeout=10):
        """How a server process ended: its exit code and what it said."""
        deadline = time.time() + timeout
        while len(self.served) < (index + 1 if index >= 0 else -index):
            self.assertLess(time.time(), deadline, "no connection was served")
            time.sleep(0.01)
        process = self.served[index]
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            process.kill()
            self.fail("the server did not end")
        return process.returncode, process.stderr.read().decode()

    def client(self, **more):
        sock = socket.create_connection(("127.0.0.1", self.port))
        self.addCleanup(sock.close)
        return Client(sock, **more)

    def refused(self, alert, client):
        """The server answers with this alert and ends as having refused."""
        self.assertEqual(client.expect_alert(), alert)
        code, said = self.result()
        self.assertEqual(code, 4, said)
        self.assertIn("refused alert=%d" % alert, said)

    def openssl(self, lines, *arguments, wait=0.3):
        process = subprocess.Popen([OPENSSL, "s_client", "-connect", "127.0.0.1:%d" % self.port, "-CAfile", self.certificate,
                                    "-ign_eof", *arguments], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE)
        try:
            for line in lines:
                time.sleep(wait)
                process.stdin.write(line)
                process.stdin.flush()
            out, err = process.communicate(timeout=20)
        except BrokenPipeError:
            out, err = process.communicate(timeout=20)
        except subprocess.TimeoutExpired:
            process.kill()
            out, err = process.communicate()
        return process.returncode, out.decode(errors="replace"), err.decode(errors="replace")


class OpenSSL(Served):
    def test_a_handshake_that_openssl_verifies(self):
        code, out, err = self.openssl([b"hello over tls\n", b"close\n"], "-tls1_3", "-servername", "example.test",
                                      "-alpn", "h2,http/1.1", "-verify_return_error")
        self.assertEqual(code, 0, err)
        for expected in ("Verification: OK", "TLSv1.3, Cipher is TLS_CHACHA20_POLY1305_SHA256", "ALPN protocol: h2",
                         "hello over tls"):
            self.assertIn(expected, out)
        self.assertTrue(signed_as_expected(out), out)
        self.assertEqual(self.result(), (0, "hello name=example.test early=0\nopen protocol=2\nclosing\n"))

    def test_protocols_are_agreed_only_from_what_both_have(self):
        code, out, err = self.openssl([b"close\n"], "-tls1_3", "-alpn", "http/1.1")
        self.assertIn("ALPN protocol: http/1.1", out)
        self.assertIn("open protocol=1", self.result()[1])
        self.arguments = [self.certificate, self.key]
        code, out, err = self.openssl([b"close\n"], "-tls1_3", "-alpn", "h2,http/1.1")
        self.assertIn("ALPN protocol: http/1.1", out)
        code, out, err = self.openssl([b"close\n"], "-tls1_3")
        self.assertIn("No ALPN negotiated", out)
        self.assertIn("open protocol=0", self.result()[1])
        code, out, err = self.openssl([], "-tls1_3", "-alpn", "spdy/3,h2")
        self.assertNotEqual(code, 0)
        self.assertIn("alert number 120", err)

    def test_a_client_that_starts_with_another_group_is_asked_to_retry(self):
        code, out, err = self.openssl([b"after retry\n", b"close\n"], "-tls1_3", "-groups", "P-256:X25519")
        self.assertEqual(code, 0, err)
        self.assertIn("Verification: OK", out)
        self.assertIn("after retry", out)

    def test_clients_this_server_shares_nothing_with(self):
        for arguments, alert in ((["-tls1_2"], 70), (["-tls1_3", "-ciphersuites", "TLS_AES_128_GCM_SHA256"], 40),
                                 (["-tls1_3", "-groups", "P-256:P-384"], 40),
                                 (["-tls1_3", "-sigalgs", "rsa_pss_rsae_sha256:ed25519"], 40)):
            with self.subTest(arguments=arguments):
                code, out, err = self.openssl([], *arguments)
                self.assertNotEqual(code, 0)
                self.assertIn("alert number %d" % alert, err)
                self.assertEqual(self.result()[0], 4)

    def test_a_megabyte_each_way(self):
        data = os.urandom(300000).hex().encode() + b"\n"
        process = subprocess.Popen([OPENSSL, "s_client", "-connect", "127.0.0.1:%d" % self.port, "-CAfile", self.certificate,
                                    "-tls1_3", "-quiet", "-ign_eof"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL)
        received = bytearray()

        def reader():
            while len(received) < len(data):
                more = process.stdout.read1(65536)
                if not more:
                    return
                received.extend(more)

        thread = threading.Thread(target=reader, daemon=True)
        thread.start()
        process.stdin.write(data)
        process.stdin.flush()
        thread.join(timeout=60)
        process.kill()
        process.wait()
        process.stdin.close()
        process.stdout.close()
        self.assertEqual(len(received), len(data))
        self.assertEqual(hashlib.sha256(received).digest(), hashlib.sha256(data).digest())


class Handshake(Served):
    def test_every_part_of_the_flight_checks_out(self):
        client = self.client()
        session = bytes(range(100, 132))
        hello = client.send_hello(extensions(shares=((0x1d, client.share),), alpn=(b"h2", b"http/1.1")), session=session,
                                  random=os.urandom(32))
        self.assertTrue(client.read_server_hello())
        self.assertEqual(client.session_echo, session)
        self.assertEqual(set(client.server_extensions), {43, 51})
        client.read_flight(self.public)
        self.assertEqual(client.changes, 1)
        self.assertEqual(client.encrypted_extensions, {16: b"\x00\x03\x02h2", 0: b""})
        with open(self.certificate) as source:
            import base64
            text = source.read().split("-----")[2]
        self.assertEqual(client.certificates, [base64.b64decode(text)])
        client.send_finished()
        client.write_data(b"ping")
        self.assertEqual(client.read_data(4), b"ping")
        self.assertTrue(client.close())
        self.assertEqual(self.result(), (0, "hello name=example.test early=0\nopen protocol=2\nend\n"))

    def test_server_randoms_and_key_shares_are_fresh(self):
        seen = set()
        for _ in range(3):
            client = self.client()
            client.send_hello()
            client.read_server_hello()
            seen.add((client.server_random, client.server_extensions[51]))
        self.assertEqual(len(seen), 3)
        self.assertEqual(len({random for random, _ in seen}), 3)

    def test_a_hello_cut_into_records_of_any_size(self):
        for pieces in (1, 2, 5, 37, 100):
            with self.subTest(pieces=pieces):
                client = self.client()
                client.handshake(self.public, pieces=pieces)
                client.write_data(b"cut")
                self.assertEqual(client.read_data(3), b"cut")

    def test_a_hello_with_everything_a_browser_adds(self):
        # A browser's X25519MLKEM768 share is a real one, and is the one
        # this server takes. Without OpenSSL 3.5 to make one, the hello
        # offers X25519 alone, as before.
        hybrid = tlslib.Hybrid.available() or REQUIRE_PQ
        client = self.client(hybrid=hybrid)
        grease = [(0x0a0a, b""), (0x1a1a, b"\x00")]
        first = grease[:1] + [(23, b""), (65281, b"\x00"), (11, b"\x01\x00"), (35, b""), (5, b"\x01\x00\x00\x00\x00"),
                              (18, b""), (27, b"\x02\x00\x02"), (17513, b"\x00\x03\x02h2"), (45, b"\x01\x01"),
                              (65037, os.urandom(250))]
        shares = ((0x0a0a, b"\x00"),) + (((0x11ec, client.hybrid.share),) if hybrid else ()) + ((0x1d, client.share),)
        groups = (0x0a0a,) + ((0x11ec,) if hybrid else ()) + (0x1d, 0x17, 0x18)
        found = extensions(shares=shares, groups=groups, versions=(0x0a0a, 0x0304, 0x0303),
                           schemes=(0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601),
                           alpn=(b"h2", b"http/1.1"), first=first, last=grease[1:] + [(21, bytes(300))])
        client.handshake(self.public, found, suites=(0x0a0a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f), session=os.urandom(32))
        self.assertEqual(client.group, 0x11ec if hybrid else 0x1d)
        client.write_data(b"browser")
        self.assertEqual(client.read_data(7), b"browser")

    def test_the_largest_hello(self):
        client = self.client()
        found = extensions(shares=((0x1d, client.share),))
        room = 16384 - len(tlslib.client_hello(found)) - 4
        client.handshake(self.public, found + [(21, bytes(room))])
        # One byte more does not fit a record, and is refused in two.
        client = self.client()
        client.send_hello(found + [(21, bytes(room + 1))])
        self.refused(22, client)
        client = self.client()
        client.send_hello(found + [(21, bytes(room + 1))], pieces=9000)
        self.refused(50, client)

    def test_a_retry_carries_the_session_and_ends_in_a_handshake(self):
        client = self.client()
        session = os.urandom(32)
        client.send_hello(extensions(shares=(), groups=(0x17, 0x1d)), session=session)
        self.assertFalse(client.read_server_hello())
        self.assertEqual(client.session_echo, session)
        self.assertEqual(client.server_extensions, {43: b"\x03\x04", 51: b"\x00\x1d"})
        client.send_hello(extensions(shares=((0x1d, client.share),), groups=(0x17, 0x1d)), session=session)
        self.assertTrue(client.read_server_hello())
        client.read_flight(self.public)
        self.assertEqual(client.changes, 1)
        client.send_finished()
        client.write_data(b"second try")
        self.assertEqual(client.read_data(10), b"second try")

    def test_only_one_retry(self):
        client = self.client()
        client.send_hello(extensions(shares=()))
        self.assertFalse(client.read_server_hello())
        client.send_hello(extensions(shares=()))
        self.refused(47, client)

    def test_hellos_this_server_must_refuse(self):
        share = ((0x1d, bytes(range(32))),)
        cases = [
            ("no supported_versions", dict(found=extensions(shares=share, versions=None)), 70),
            ("only older versions", dict(found=extensions(shares=share, versions=(0x0303, 0x0302))), 70),
            ("no extensions at all", dict(found=None), 70),
            ("compression", dict(found=extensions(shares=share), compression=b"\x01\x00"), 47),
            ("only compression", dict(found=extensions(shares=share), compression=b"\x01"), 47),
            ("an extension twice", dict(found=extensions(shares=share, last=[(0, b"\x00\x00")])), 47),
            ("an unknown extension twice", dict(found=extensions(shares=share, first=[(999, b"")], last=[(999, b"")])), 47),
            ("a pre-shared key that is not last", dict(found=extensions(shares=share, first=[(41, b"\x00")])), 47),
            ("a share of the wrong size", dict(found=extensions(shares=((0x1d, bytes(31)),))), 47),
            ("two shares for one group", dict(found=extensions(shares=share + share)), 47),
            ("a share that gives no secret", dict(found=extensions(shares=((0x1d, bytes(32)),))), 47),
            ("a name with a space", dict(found=extensions(shares=share, name=b"exa mple")), 47),
            ("a name with a NUL", dict(found=extensions(shares=share, name=b"a\x00b")), 47),
            ("two names", dict(found=extensions(shares=share, name=None, first=[(0, tlslib.u16(b"\x00\x00\x01a\x00\x00\x01b"))])), 47),
            ("no signature algorithms", dict(found=extensions(shares=share, schemes=None)), 109),
            ("no groups", dict(found=extensions(shares=share, groups=None)), 109),
            ("no shares extension", dict(found=extensions(shares=None)), 109),
            ("no suite of ours", dict(found=extensions(shares=share), suites=(0x1301, 0x1302)), 40),
            ("no scheme of ours", dict(found=extensions(shares=share, schemes=(0x0804, 0x0401))), 40),
            ("no group of ours", dict(found=extensions(shares=((0x17, bytes(65)),), groups=(0x17,))), 40),
            ("no protocol of ours", dict(found=extensions(shares=share, alpn=(b"spdy/3", b"h3"))), 120),
            ("65 extensions", dict(found=extensions(shares=share, first=[(1000 + i, b"") for i in range(60)])), 40),
            ("an empty list of suites", dict(found=extensions(shares=share), suites=()), 50),
            ("an odd list of groups", dict(found=extensions(shares=share, groups=None, first=[(10, b"\x00\x03\x00\x1d\x00")])), 50),
            ("an empty protocol name", dict(found=extensions(shares=share, first=[(16, b"\x00\x01\x00")])), 50),
            ("early data with a body", dict(found=extensions(shares=share, first=[(42, b"\x00")])), 50),
            ("a session id of 33 bytes", dict(found=extensions(shares=share), session=bytes(33)), 50),
            ("a name list that overruns", dict(found=extensions(shares=share, name=None, first=[(0, b"\x00\x09\x00\x00\x01a")])), 50),
            ("another message type", dict(found=extensions(shares=share), kind=2), 10),
            ("QUIC's parameters outside QUIC", dict(found=extensions(shares=share, last=[(57, b"\x0f\x00")])), 110),
        ]
        for name, arguments, alert in cases:
            with self.subTest(name):
                client = self.client()
                client.send_hello(**arguments)
                self.refused(alert, client)

    def test_hellos_whose_lengths_do_not_add_up(self):
        good = tlslib.client_hello(extensions(shares=((0x1d, bytes(range(32))),)))
        cases = [good[:-1], good + b"\x00", good[:4] + good[5:], good[:3] + bytes([good[3] - 1]) + good[4:]]
        cases.append(good[:1] + tlslib.u24(good[4:] + b"\x00"))
        cases.append(good[:1] + tlslib.u24(good[4:-1]))
        for index, message in enumerate(cases):
            with self.subTest(index):
                client = self.client()
                client.send(tlslib.record(tlslib.HANDSHAKE, message))
                if index in (0, 2):
                    # Short of what its header says: the server waits.
                    client.sock.settimeout(0.5)
                    self.assertIsNone(client.expect_alert())
                    continue
                alert = client.expect_alert()
                self.assertIn(alert, (10, 50), message.hex())
                self.assertEqual(self.result()[0], 4)

    def test_records_that_are_not_tls(self):
        cases = [
            (b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n", 10),
            (b"\x16\x02\x00\x00\x01\x01", 10),
            (b"\x18\x03\x03\x00\x01\x01", 10),
            (b"\x13\x03\x03\x00\x01\x01", 10),
            (b"\x16\x03\x01\x00\x00", 10),
            (b"\x16\x03\x01\x40\x01", 22),
            (b"\x14\x03\x03\x00\x01\x01", 10),
            (b"\x17\x03\x03\x00\x11" + bytes(17), 10),
            (b"\x17\x03\x03\x41\x01", 22),
            (b"\x80\x2e\x01\x00\x02", 10),
        ]
        for data, alert in cases:
            with self.subTest(data=data[:8]):
                client = self.client()
                client.send(data)
                self.refused(alert, client)

    def test_an_alert_in_place_of_a_hello_ends_it_quietly(self):
        client = self.client()
        client.send(tlslib.record(tlslib.ALERT, b"\x02\x28"))
        self.assertIsNone(client.expect_alert())
        self.assertEqual(self.result()[0], 0)


class Finishing(Served):
    def ready(self, **more):
        client = self.client()
        client.send_hello(**more)
        client.read_server_hello()
        client.read_flight(self.public)
        return client

    def test_a_wrong_finished_is_refused(self):
        client = self.ready()
        wrong = bytearray(client.finished(client.client_secret))
        wrong[31] ^= 1
        client.send_finished(verify=bytes(wrong))
        self.refused(51, client)

    def test_a_finished_in_pieces_or_without_the_compatibility_record(self):
        for pieces, change in ((1, True), (35, True), (None, False)):
            with self.subTest(pieces=pieces, change=change):
                client = self.ready()
                client.send_finished(change=change, pieces=pieces)
                client.write_data(b"fine")
                self.assertEqual(client.read_data(4), b"fine")

    def test_anything_else_before_the_finished(self):
        cases = [
            ("data", lambda c: c.send_sealed(tlslib.DATA, b"too soon"), 10),
            ("an empty handshake record", lambda c: c.send_sealed(tlslib.HANDSHAKE, b""), 10),
            ("a longer message", lambda c: c.send_sealed(tlslib.HANDSHAKE, b"\x14\x00\x00\x21" + bytes(33)), 10),
            ("another message", lambda c: c.send_sealed(tlslib.HANDSHAKE, b"\x0b\x00\x00\x20" + bytes(32)), 10),
            ("a key update", lambda c: c.send_sealed(tlslib.HANDSHAKE, b"\x18\x00\x00\x01\x00"), 10),
            ("an unprotected handshake record", lambda c: c.send_message(b"\x14\x00\x00\x20" + bytes(32)), 10),
            ("a record of padding alone", lambda c: c.send_sealed(0, b"", pad=20), 10),
            ("a record that does not open", lambda c: c.send(b"\x17\x03\x03\x00\x35" + bytes(53)), 20),
            ("a record too short to hold a tag", lambda c: c.send(b"\x17\x03\x03\x00\x10" + bytes(16)), 20),
            ("five compatibility records", lambda c: c.send(tlslib.record(tlslib.CHANGE, b"\x01") * 5), 10),
            ("a compatibility record that says 2", lambda c: c.send(tlslib.record(tlslib.CHANGE, b"\x02")), 10),
            ("a compatibility record of two bytes", lambda c: c.send(tlslib.record(tlslib.CHANGE, b"\x01\x01")), 10),
        ]
        for name, action, alert in cases:
            with self.subTest(name):
                client = self.ready()
                action(client)
                self.refused(alert, client)

    def test_a_record_from_the_wrong_point_in_the_sequence(self):
        client = self.ready()
        client.write.sequence = 1
        client.send_finished()
        self.refused(20, client)

    def test_an_alert_before_the_finished_ends_it_quietly(self):
        for protected in (True, False):
            with self.subTest(protected=protected):
                client = self.ready()
                if protected:
                    client.send_sealed(tlslib.ALERT, b"\x02\x30")
                else:
                    client.send(tlslib.record(tlslib.ALERT, b"\x02\x30"))
                self.assertIsNone(client.expect_alert())
                self.assertEqual(self.result()[0], 0)

    def test_early_data_that_was_not_agreed_is_stepped_over(self):
        client = self.client()
        client.send_hello(extensions(shares=((0x1d, client.share),), early=True))
        client.read_server_hello()
        client.read_flight(self.public)
        for size in (17, 100, 5000, 11000):
            client.send(tlslib.record(tlslib.DATA, os.urandom(size)))
        client.send_finished()
        client.write_data(b"after early data")
        self.assertEqual(client.read_data(16), b"after early data")
        self.assertTrue(client.close())
        self.assertIn("early=1", self.result()[1])

    def test_early_data_has_a_limit_and_needs_the_extension(self):
        client = self.client()
        client.send_hello(extensions(shares=((0x1d, client.share),), early=True))
        client.read_server_hello()
        client.read_flight(self.public)
        client.send(tlslib.record(tlslib.DATA, os.urandom(16000)))
        client.send(tlslib.record(tlslib.DATA, os.urandom(500)))
        self.refused(20, client)
        client = self.ready()
        client.send(tlslib.record(tlslib.DATA, os.urandom(100)))
        self.refused(20, client)

    def test_early_data_before_a_second_hello(self):
        client = self.client()
        client.send_hello(extensions(shares=(), early=True))
        client.send(tlslib.record(tlslib.DATA, os.urandom(300)))
        self.assertFalse(client.read_server_hello())
        client.send(tlslib.record(tlslib.CHANGE, b"\x01"))
        client.send(tlslib.record(tlslib.DATA, os.urandom(300)))
        client.send_hello(extensions(shares=((0x1d, client.share),)))
        self.assertTrue(client.read_server_hello())
        client.read_flight(self.public)
        # After a retry nothing unreadable is excused.
        client.send(tlslib.record(tlslib.DATA, os.urandom(100)))
        self.refused(20, client)


class Open(Served):
    def open(self):
        return self.client().handshake(self.public)

    def test_data_of_every_size_comes_back(self):
        client = self.open()
        rng = random.Random(31)
        for size in (1, 2, 100, 1000, 16383, 16384):
            data = rng.randbytes(size)
            client.write_data(data)
            self.assertEqual(client.read_data(size), data)

    def test_padding_is_taken_off(self):
        client = self.open()
        client.write_data(b"padded", pad=1)
        client.write_data(b"more", pad=200)
        # A protected record holds at most 2^14 + 256 bytes, tag included.
        client.write_data(b"x" * 16384, pad=239)
        self.assertEqual(client.read_data(10 + 16384), b"paddedmore" + b"x" * 16384)

    def test_records_past_the_limits(self):
        # A record that is refused by its length is refused from its header,
        # so only the header is sent: the rest would be left unread, and
        # closing a socket with bytes unread can take the alert with it.
        cases = [
            ("plaintext over 2^14", lambda c: c.write_data(b"x" * 16385), 22),
            ("a record over 2^14 + 256", lambda c: c.send(b"\x17\x03\x03\x41\x01"), 22),
            ("padding past what a record holds", lambda c: c.send(c.write.seal(tlslib.DATA, b"x" * 16384, 240)[:5]), 22),
            ("padding alone", lambda c: c.send_sealed(0, b"", pad=40), 10),
            ("an unknown kind inside", lambda c: c.send_sealed(24, b"heartbeat"), 10),
            ("a compatibility record", lambda c: c.send(tlslib.record(tlslib.CHANGE, b"\x01")), 10),
            ("an unprotected alert", lambda c: c.send(tlslib.record(tlslib.ALERT, b"\x01\x00")), 10),
            ("an unprotected handshake record", lambda c: c.send_message(tlslib.client_hello(extensions())), 10),
            ("a second hello under protection", lambda c: c.send_sealed(tlslib.HANDSHAKE, tlslib.client_hello(extensions())), 10),
            ("a ticket", lambda c: c.send_sealed(tlslib.HANDSHAKE, b"\x04\x00\x00\x01\x00"), 10),
            ("a key update in two records", lambda c: (c.send_sealed(tlslib.HANDSHAKE, b"\x18\x00"),
                                                       c.send_sealed(tlslib.HANDSHAKE, b"\x00\x01\x00")), 10),
            ("two key updates in one record", lambda c: c.send_sealed(tlslib.HANDSHAKE, b"\x18\x00\x00\x01\x00" * 2), 10),
            ("a key update that asks for 2", lambda c: c.send_sealed(tlslib.HANDSHAKE, b"\x18\x00\x00\x01\x02"), 47),
            ("an alert of one byte", lambda c: c.send_sealed(tlslib.ALERT, b"\x01"), 50),
            ("a bit flipped", lambda c: c.send(bytes([a ^ (i == 20) for i, a in enumerate(c.write.seal(tlslib.DATA, b"x" * 40))])), 20),
            ("a record sent twice", lambda c: c.send(c.write.seal(tlslib.DATA, b"again") * 2), 20),
            ("a tag cut off", lambda c: c.send(b"\x17\x03\x03\x00\x10" + bytes(16)), 20),
        ]
        for name, action, alert in cases:
            with self.subTest(name):
                client = self.open()
                action(client)
                self.refused(alert, client)

    def test_empty_records_are_taken_up_to_a_run_of_32(self):
        client = self.open()
        for _ in range(3):
            for _ in range(32):
                client.write_data(b"")
            client.write_data(b"still here")
            self.assertEqual(client.read_data(10), b"still here")
        for _ in range(33):
            client.write_data(b"", pad=3)
        self.refused(10, client)

    def test_the_client_changes_its_keys(self):
        client = self.open()
        for _ in range(3):
            client.update(0)
            client.write_data(b"new keys")
            self.assertEqual(client.read_data(8), b"new keys")
        self.assertFalse(getattr(client, "updated", False))

    def test_the_server_changes_its_keys_when_asked(self):
        client = self.open()
        client.write_data(b"before")
        client.update(1)
        client.write_data(b"after")
        self.assertEqual(client.read_data(11), b"beforeafter")
        self.assertTrue(client.updated)
        client.write_data(b"and on")
        self.assertEqual(client.read_data(6), b"and on")

    def test_keys_are_not_changed_without_end(self):
        client = self.open()
        for _ in range(8):
            client.update(1)
        client.write_data(b"eight is fine")
        self.assertEqual(client.read_data(13), b"eight is fine")
        client.update(0)
        self.refused(10, client)

    def test_goodbyes(self):
        client = self.open()
        self.assertTrue(client.close())
        self.assertEqual(self.result()[0], 0)
        client = self.open()
        client.write_data(b"close\n")
        self.assertEqual(client.expect_alert(), 0)
        self.assertEqual(self.result()[0], 0)

    def test_any_other_alert_ends_it_quietly(self):
        client = self.open()
        client.send_sealed(tlslib.ALERT, b"\x02\x50")
        self.assertIsNone(client.expect_alert())
        self.assertEqual(self.result()[0], 0)


class Identities(Served):
    def failed(self, certificate, key, expected):
        done = subprocess.run([TLSCHECK, "serve", certificate, key], stdin=subprocess.DEVNULL, capture_output=True)
        self.assertEqual(done.returncode, 3, done.stderr)
        self.assertIn(expected, done.stderr.decode())

    def write(self, name, text):
        path = os.path.join(self.directory, name)
        with open(path, "w") as out:
            out.write(text)
        return path

    def convert(self, *arguments):
        done = subprocess.run([OPENSSL, *arguments], capture_output=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout.decode()

    def test_a_key_in_pkcs8_and_with_its_parameters_written_first(self):
        text = self.convert("pkcs8", "-topk8", "-nocrypt", "-in", self.key)
        self.assertIn("BEGIN PRIVATE KEY", text)
        with open(self.key) as source:
            parameters = self.convert("ecparam", "-name", "prime256v1") + source.read()
        for name, key in (("pkcs8.key", text), ("parameters.key", parameters), ("crlf.key", text.replace("\n", "\r\n"))):
            with self.subTest(name):
                self.arguments = [self.certificate, self.write(name, key)]
                client = self.client().handshake(self.public)
                client.write_data(b"ok")
                self.assertEqual(client.read_data(2), b"ok")

    def test_a_chain_is_sent_whole_and_in_order(self):
        other, _, _ = make_identity(self.directory, "issuer.test", stem="issuer")
        with open(self.certificate) as first, open(other) as second:
            texts = [first.read(), second.read()]
        self.arguments = [self.write("chain.pem", "".join(texts)), self.key]
        client = self.client().handshake(self.public)
        import base64
        self.assertEqual(client.certificates, [base64.b64decode(text.split("-----")[2]) for text in texts])

    def test_keys_and_certificates_that_cannot_be_used(self):
        other, other_key, _ = make_identity(self.directory, "other.test", stem="other")
        self.failed(self.certificate, other_key, "is not the key of the first certificate")
        self.failed(other, self.key, "is not the key of the first certificate")
        with open(self.certificate) as first, open(other) as second:
            swapped = self.write("swapped.pem", second.read() + first.read())
        self.failed(swapped, self.key, "is not the key of the first certificate")
        self.failed(self.key, self.key, "does not hold PEM certificates")
        self.failed(self.certificate, self.certificate, "not a private key")
        self.failed(self.write("empty.pem", ""), self.key, "does not hold PEM certificates")
        self.failed(self.certificate, self.write("empty.key", ""), "not a private key")
        self.failed(self.certificate, os.path.join(self.directory, "missing"), "cannot read")
        with open(self.certificate) as source:
            text = source.read()
        self.failed(self.write("long.pem", text * 45), self.key, "over 15 KiB")
        self.failed(self.write("broken.pem", text.replace("A", "!", 1)), self.key, "does not hold PEM certificates")
        self.failed(self.write("cut.pem", text[:len(text) // 2]), self.key, "does not hold PEM certificates")
        self.failed(self.write("trailing.pem", text + "-----BEGIN CERTIFICATE-----\nAAAA"), self.key, "does not hold PEM certificates")

    def test_keys_of_other_kinds(self):
        p384 = self.write("p384.key", self.convert("ecparam", "-name", "secp384r1", "-genkey", "-noout"))
        self.failed(self.certificate, p384, "P-256")
        self.failed(self.certificate, self.write("p384-pkcs8.key", self.convert("pkcs8", "-topk8", "-nocrypt", "-in", p384)), "P-256")
        rsa = self.write("rsa.key", self.convert("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"))
        self.failed(self.certificate, rsa, "P-256")
        self.failed(self.certificate, self.write("rsa-old.key", self.convert("rsa", "-in", rsa, "-traditional")), "P-256")
        ed = self.write("ed25519.key", self.convert("genpkey", "-algorithm", "ED25519"))
        self.failed(self.certificate, ed, "P-256")
        encrypted = self.convert("pkcs8", "-topk8", "-in", self.key, "-passout", "pass:secret")
        self.failed(self.certificate, self.write("encrypted.key", encrypted), "encrypted")
        for number in (0, tlslib.N256, 2 ** 256 - 1):
            text = pem("EC PRIVATE KEY", SEC1[0] + number.to_bytes(32, "big") + SEC1[1])
            self.failed(self.certificate, self.write("number.key", text), "not a private key")


def pack(*parts):
    return b"".join(struct.pack("<I", len(part)) + part for part in parts)


def read_hellos(messages):
    done = subprocess.run([TLSCHECK, "hello"], input=pack(*messages), capture_output=True)
    assert done.returncode == 0, (done.returncode, done.stderr[:200])
    lines = done.stdout.decode(errors="replace").split("\n")[:-1]
    found, at = [], 0
    while at < len(lines):
        if lines[at].startswith("alert="):
            found.append(int(lines[at][6:]))
            at += 1
        else:
            found.append((lines[at], lines[at + 1]))
            at += 2
    assert len(found) == len(messages), (len(found), len(messages))
    return found


def random_hello(rng):
    """A ClientHello this server accepts, and what it should find in it."""
    name = bytes(rng.choice(b"abcxyz019.-_") for _ in range(rng.randrange(1, 60))) if rng.random() < 0.8 else None
    share = rng.randbytes(32) if rng.random() < 0.8 else None
    protocols = rng.sample([b"h2", b"http/1.1", b"h3", b"spdy/3.1", b"x"], rng.randrange(0, 5))
    session = rng.randbytes(rng.choice([0, 1, 16, 32]))
    early = rng.random() < 0.2
    # An X25519MLKEM768 share has to be of its group's size (RFC 10024
    # section 4.2), but what is in it is only read once the hello is
    # answered.
    shares = [(0x11ec, rng.randbytes(1216))] if rng.random() < 0.5 else []
    if share is not None:
        shares.insert(rng.randrange(len(shares) + 1), (0x1d, share))
    noise = [(rng.choice([21, 23, 27, 35, 45, 65281, 0x3a3a, 0x7a7a, 5, 18]), rng.randbytes(rng.randrange(0, 40)))
             for _ in range(rng.randrange(0, 6))]
    noise = list({kind: (kind, body) for kind, body in noise}.values())
    quic = rng.randbytes(rng.randrange(0, 80)) if rng.random() < 0.3 else None
    if quic is not None:
        noise.append((57, quic))
    found = extensions(name=name, versions=rng.sample([0x0304, 0x0303, 0x7a7a], rng.randrange(1, 4)) + [0x0304],
                       groups=rng.sample([0x17, 0x18, 0x11ec, 0x2a2a], rng.randrange(0, 4)) + [0x1d],
                       schemes=rng.sample([0x0804, 0x0401, 0x0503, 0x0807], rng.randrange(0, 4)) + [0x0403],
                       shares=shares, alpn=protocols, early=False, first=noise[:len(noise) // 2], last=noise[len(noise) // 2:])
    if early:
        found.append((42, b""))
    rng.shuffle(found)
    if early:
        found.append((41, b""))
    message = tlslib.client_hello(found, random=rng.randbytes(32), session=session,
                                  suites=rng.sample([0x1301, 0x1302, 0xc02b, 0x5a5a], rng.randrange(0, 4)) + [0x1303])
    expected = ("name=%s alpn=%s h2=%s http1=%s h3=%s early=%s quic=%s session=%s" % (
        (name or b"").decode(), str(bool(protocols)).lower(), str(b"h2" in protocols).lower(),
        str(b"http/1.1" in protocols).lower(), str(b"h3" in protocols).lower(), str(early).lower(),
        "none" if quic is None else quic.hex(), session.hex()), share.hex() if share else "no share")
    return message, expected


class Generated(unittest.TestCase):
    def test_hellos_built_at_random_are_read_as_they_were_written(self):
        rng = random.Random(41)
        cases = [random_hello(rng) for _ in range(2000)]
        self.assertEqual(read_hellos([message for message, _ in cases]), [expected for _, expected in cases])

    def test_hellos_damaged_at_random_are_refused_or_read_and_never_more(self):
        # The harness would die of any panic. It must answer every one.
        rng = random.Random(42)
        messages = []
        for _ in range(int(os.environ.get("TLSFUZZ_HELLOS", "30000"))):
            message = bytearray(random_hello(rng)[0])
            for _ in range(rng.randrange(1, 4)):
                if not message:
                    break
                choice = rng.randrange(6)
                at = rng.randrange(len(message))
                if choice == 0:
                    message[at] ^= 1 << rng.randrange(8)
                elif choice == 1:
                    message[at] = rng.choice([0, 1, 0x7f, 0x80, 0xff])
                elif choice == 2:
                    del message[at:at + rng.randrange(1, 40)]
                elif choice == 3:
                    message[at:at] = rng.randbytes(rng.randrange(1, 40))
                elif choice == 4:
                    del message[at:]
                else:
                    left = len(message) - at
                    message[at:at + 2] = struct.pack(">H", rng.choice([0, 1, 2, 3, 0xffff, 0x4000, left, max(left - 2, 0)]) & 0xffff)
            if rng.random() < 0.3 and len(message) >= 4:
                message[1:4] = struct.pack(">I", len(message) - 4)[1:]
            messages.append(bytes(message))
        found = read_hellos(messages)
        alerts = {answer for answer in found if isinstance(answer, int)}
        self.assertLessEqual(alerts, {40, 47, 50, 70, 109})
        self.assertGreater(len(alerts), 3)
        self.assertGreater(sum(1 for answer in found if not isinstance(answer, int)), 100)


def disturb(rng, client, public):
    """One connection's worth of trouble: a damaged hello or a handshake
    carried some way, then records at random. What the server does in
    answer is the caller's to judge."""
    stage = rng.randrange(3)
    try:
        if stage == 0:
            message = bytearray(random_hello(rng)[0])
            for _ in range(rng.randrange(0, 3)):
                message[rng.randrange(len(message))] ^= 1 << rng.randrange(8)
            client.send_message(bytes(message), rng.choice([None, 1, 7, 300]))
        else:
            client.send_hello()
            client.read_server_hello()
            client.read_flight(public)
            if stage == 2:
                client.send_finished(change=rng.random() < 0.5)
        for _ in range(rng.randrange(0, 12)):
            choice = rng.randrange(8)
            if choice == 0:
                client.send(rng.randbytes(rng.randrange(1, 60)))
            elif choice == 1:
                client.send(tlslib.record(rng.randrange(18, 26), rng.randbytes(rng.randrange(0, 80))))
            elif choice == 2 and client.write is not None:
                client.send_sealed(rng.randrange(19, 26), rng.randbytes(rng.randrange(0, 300)), pad=rng.randrange(0, 20))
            elif choice == 3 and client.write is not None:
                sealed = bytearray(client.write.seal(tlslib.DATA, rng.randbytes(rng.randrange(0, 200))))
                sealed[rng.randrange(len(sealed))] ^= 1 << rng.randrange(8)
                client.send(bytes(sealed))
            elif choice == 4 and client.write is not None:
                client.update(rng.randrange(0, 3))
            elif choice == 5 and client.write is not None:
                client.write_data(rng.randbytes(rng.randrange(0, 2000)))
            elif choice == 6:
                client.send(tlslib.record(tlslib.CHANGE, bytes([rng.randrange(0, 3)])))
            else:
                client.send(struct.pack(">BHH", rng.randrange(20, 24), 0x0303, rng.choice([0, 1, 16384, 16385, 16640, 16641, 65535])))
        if rng.random() < 0.5:
            client.sock.shutdown(socket.SHUT_WR)
    except (OSError, AssertionError, Ended, Alerted):
        pass


class Noise(Served):
    def test_records_at_random_never_take_the_server_down(self):
        rng = random.Random(int(os.environ.get("TLSFUZZ_SEED", "43")))
        rounds = int(os.environ.get("TLSFUZZ_ROUNDS", "120"))
        for index in range(rounds):
            client = self.client(timeout=5)
            disturb(rng, client, self.public)
            client.sock.close()
            code, said = self.result(index)
            self.assertIn(code, (0, 1, 4), "round %d: %s" % (index, said))


if __name__ == "__main__":
    unittest.main()
