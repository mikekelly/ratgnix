"""Post-quantum TLS over QUIC: the hybrids X25519MLKEM768 and
SecP384r1MLKEM1024 (RFC 10024) and ML-DSA certificates, carried in CRYPTO
frames. A post-quantum ClientHello takes two Initial datagrams, and an
ML-DSA flight is more than three times what one datagram lets a server send
before the client's address is validated (RFC 9000 section 8.1). So the
server sends what that allows, and the rest when the client's next packets
come. These tests count both, against `quiccheck serve`, whose clock moves
only when a test lets it, and then fetch over HTTP/3 from the proxy and ask
OpenSSL's own QUIC client."""

import os
import shutil
import subprocess
import tempfile
import unittest

import h3lib
import quiclib
import tlslib
from harness import REQUIRE_PQ, Proxy, free_port
from quiclib import HANDSHAKE, INITIAL, ONE, RETRY, Connection, crypto, initial_keys, parameters
from test_pq_tls import make_mldsa_pki, supports_mldsa
from test_quic import Serving
from test_tls_server import OPENSSL

SCHEMES = (0x0403, tlslib.MLDSA65, tlslib.MLDSA87)


def mldsa_hello(client, group=tlslib.X25519MLKEM768, own=None, name=b"localhost"):
    """A ClientHello that offers `group` with a share, and X25519 with one,
    and every scheme. With `group` None, X25519 alone."""
    own = own or Serving.own(client)
    if group is None:
        shares, groups = ((0x1d, client.tls.share),), (0x1d,)
    else:
        client.tls.hybrid = tlslib.Hybrid(group)
        shares, groups = ((group, client.tls.hybrid.share), (0x1d, client.tls.share)), (group, 0x1d)
    found = tlslib.extensions(name=name, shares=shares, groups=groups, schemes=SCHEMES, alpn=(b"h3",),
                              last=[(0x39, parameters(own))])
    return client.hello(found=found)


def send_hello(client, message, piece=1100):
    """Sends a hello as a client does: in as many Initial datagrams as it
    takes, each padded to 1,200 bytes, after what the client's Initial
    CRYPTO stream already carried."""
    base = client.crypto_sent[INITIAL]
    for at in range(0, len(message), piece):
        client.send(INITIAL, crypto(base + at, message[at:at + piece]))
    client.crypto_sent[INITIAL] = base + len(message)


def messages(held):
    """How many whole handshake messages `held` begins with."""
    count, at = 0, 0
    while len(held) - at >= 4 and len(held) - at >= 4 + int.from_bytes(held[at + 1:at + 4], "big"):
        at += 4 + int.from_bytes(held[at + 1:at + 4], "big")
        count += 1
    return count


@unittest.skipUnless(supports_mldsa() or REQUIRE_PQ, "ML-DSA and the hybrid groups need OpenSSL 3.5 or later")
class Amplification(Serving, unittest.TestCase):
    """The handshake one round trip at a time, counting bytes."""

    ALGORITHM = "ML-DSA-65"

    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.mkdtemp(prefix="ratgnix-quic-pq.")
        try:
            cls.pki = make_mldsa_pki(cls.directory, cls.ALGORITHM)
        except BaseException:
            shutil.rmtree(cls.directory, ignore_errors=True)
            raise
        cls.certificate, cls.key, cls.public = cls.pki["leaf.crt"], cls.pki["leaf.key"], None

    def run_handshake(self, pipe, client, hello, retried=False):
        """Sends the hello and then answers each of the server's flights at
        once, letting time pass only when nothing else would happen.
        Returns how many times the client had to answer before the
        server's flight was whole: the round trips beyond the first."""
        client.auto_ack = False
        send_hello(client, hello)
        rounds, validated, read_hello = 0, retried, False
        for _ in range(40):
            # Take what has come, without letting time pass.
            while pipe.queue:
                client.receive()
            if not validated:
                # RFC 9000 section 8.1: at most three times what came.
                self.assertLessEqual(sum(pipe.sizes), 3 * client.bytes_out, (pipe.sizes, client.bytes_out))
            if not read_hello and messages(client.crypto[INITIAL]) >= 1:
                self.assertTrue(client.tls.read_server_hello())
                client.read[HANDSHAKE] = quiclib.Protection(client.tls.server_secret)
                client.write[HANDSHAKE] = quiclib.Protection(client.tls.client_secret)
                client.tls.level = HANDSHAKE
                client.retake()
                read_hello = True
            if read_hello and messages(client.crypto[HANDSHAKE]) >= 4:
                break
            if any(client.unacknowledged[:2]):
                # Answer: an Initial acknowledgment, padded to 1,200 bytes,
                # and then a Handshake one, which shows the server the
                # client is where it says.
                rounds += 1
                client.acknowledge(INITIAL)
                if not validated:
                    self.assertLessEqual(sum(pipe.sizes), 3 * client.bytes_out)
                if HANDSHAKE in client.write and client.unacknowledged[1]:
                    if not validated:
                        # What each side had sent while the address was
                        # unproved.
                        self.unproved = (client.bytes_out, sum(pipe.sizes))
                    client.acknowledge(HANDSHAKE)
                    validated = True
            elif pipe.due and pipe.due <= pipe.now + 1000:
                # The server has something to do soon: let it.
                pipe.wake()
            else:
                # Nothing to acknowledge and the server waits: it may be
                # held by the limit with something lost. RFC 9002 section
                # 6.2.2.1 has the client send a probe then, after its own
                # probe timeout, and that probe, padded as an Initial must
                # be, lets the server send three times as much again.
                rounds += 1
                pipe.wait(1000)
                client.send(INITIAL, quiclib.PING)
        else:
            self.fail("the server's flight never came whole")
        return rounds

    def complete(self, pipe, client):
        """Reads the flight, checks its signature with OpenSSL, sends the
        client's Finished and sees the connection open."""
        tls = client.tls
        tls.read_flight()
        self.assertEqual(tls.scheme, tlslib.MLDSA65 if self.ALGORITHM == "ML-DSA-65" else tlslib.MLDSA87)
        signed = os.path.join(self.directory, "signed")
        signature = os.path.join(self.directory, "signature")
        with open(signed, "wb") as out:
            out.write(tls.signed)
        with open(signature, "wb") as out:
            out.write(tls.signature)
        done = subprocess.run([OPENSSL, "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", self.pki["public"], "-in", signed,
                               "-sigfile", signature], capture_output=True)
        self.assertIn(b"Signature Verified Successfully", done.stdout, done.stderr)
        client.read[ONE] = quiclib.Protection(tls.server_application)
        client.write[ONE] = quiclib.Protection(tls.client_application)
        client.next_read = client.read[ONE].next()
        client.retake()
        client.auto_ack = True
        client.send_crypto(HANDSHAKE, b"\x14" + tlslib.u24(tls.finished(tls.client_secret)))
        tls.level = ONE
        client.until(lambda: client.done)
        client.stream_send(0, b"after a post-quantum handshake")
        client.until(lambda: client.complete(0))
        self.assertEqual(client.streams[0], b"after a post-quantum handshake")

    def measured(self, group, chain=None, lose=None):
        if chain:
            self.certificate = self.pki[chain]
        pipe, client = self.serve(lose=lose)
        hello = mldsa_hello(client, group)
        rounds = self.run_handshake(pipe, client, hello)
        self.complete(pipe, client)
        if group is not None:
            self.assertEqual(client.tls.group, group)
        return rounds, client, pipe

    def test_one_more_round_trip_after_a_hybrid_hello(self):
        for group in (tlslib.X25519MLKEM768, tlslib.SECP384R1MLKEM1024):
            with self.subTest(group=group):
                rounds, client, pipe = self.measured(group)
                self.assertEqual(rounds, 1, pipe.sizes)
                # The hello took two datagrams, which let the server send
                # up to six of its own before the client answered.
                self.assertEqual(client.datagrams_out >= 2, True)

    def test_one_more_round_trip_after_an_x25519_hello(self):
        # The smaller budget: one datagram of hello, three of answer.
        rounds, client, pipe = self.measured(None)
        self.assertEqual(rounds, 1, pipe.sizes)
        self.assertEqual(client.tls.group, 0x1d)

    def test_a_chain_of_two_certificates(self):
        # The leaf and its CA: what the measurements in the README report.
        rounds, client, pipe = self.measured(tlslib.X25519MLKEM768, chain="chain")
        self.assertLessEqual(rounds, 2, pipe.sizes)
        self.assertEqual(len(client.tls.certificates), 2)

    def test_no_wait_after_a_retry(self):
        # A Retry's token shows the client is where it says, so the whole
        # flight may go at once, as far as the congestion window lets it.
        pipe, client = self.serve("retry")
        pipe.address(b"\x7f\x00\x00\x01\x12\x34")
        hello = mldsa_hello(client)
        send_hello(client, hello)
        (packet,) = client.receive()
        self.assertEqual(packet.level, RETRY)
        client.destination, client.token, client.retry_source = packet.source, packet.token, packet.source
        client.write[INITIAL], client.read[INITIAL] = initial_keys(client.destination)
        client.crypto_sent[INITIAL] = 0
        sent_before = sum(pipe.sizes)
        rounds = self.run_handshake(pipe, client, hello, retried=True)
        self.assertEqual(rounds, 0, pipe.sizes)
        self.assertGreater(sum(pipe.sizes) - sent_before, 3 * 2400)
        self.complete(pipe, client)

    def test_a_datagram_of_the_flight_lost(self):
        # One of the server's datagrams never comes: the third, which ends
        # the ServerHello, before the address is proved, or the eighth,
        # after it. What is missing is sent again, and nothing passes the
        # limit while the address is unproved.
        for lost in (3, 8):
            with self.subTest(lost=lost):
                count = [0]

                def lose(way, data):
                    if way == "out":
                        count[0] += 1
                        return count[0] == lost
                    return False

                rounds, client, pipe = self.measured(tlslib.X25519MLKEM768, lose=lose)
                self.assertGreaterEqual(rounds, 1)
                self.doCleanups()

    def test_a_retry_request_for_the_hybrid(self):
        # A client that lists X25519MLKEM768 with no share is asked for one
        # in a HelloRetryRequest, and its second hello takes two datagrams.
        pipe, client = self.serve()
        client.tls.hybrid = tlslib.Hybrid()
        own = Serving.own(client)

        def hello(shares):
            return client.hello(found=tlslib.extensions(name=b"localhost", shares=shares, groups=(0x11ec, 0x1d),
                                                        schemes=SCHEMES, alpn=(b"h3",), last=[(0x39, parameters(own))]))

        send_hello(client, hello(()))
        client.until(lambda: messages(client.crypto[INITIAL]) >= 1)
        self.assertFalse(client.tls.read_server_hello())
        self.assertEqual(client.tls.server_extensions[51], b"\x11\xec")
        rounds = self.run_handshake(pipe, client, hello(((0x11ec, client.tls.hybrid.share),)))
        # The retry's own round trip brought more of the client's bytes, so
        # the flight needs at most one more.
        self.assertLessEqual(rounds, 1, pipe.sizes)
        self.complete(pipe, client)
        self.assertEqual(client.tls.group, 0x11ec)


@unittest.skipUnless(supports_mldsa() or REQUIRE_PQ, "ML-DSA and the hybrid groups need OpenSSL 3.5 or later")
class Amplification87(Amplification):
    ALGORITHM = "ML-DSA-87"


@unittest.skipUnless(supports_mldsa() or REQUIRE_PQ, "ML-DSA and the hybrid groups need OpenSSL 3.5 or later")
class OverUdp(unittest.TestCase):
    """The proxy on a `quic` listener: an HTTP/3 request from this suite's
    client, and OpenSSL's QUIC client."""

    ALGORITHM = "ML-DSA-65"

    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.mkdtemp(prefix="ratgnix-quic-pq.")
        try:
            cls.pki = make_mldsa_pki(cls.directory, cls.ALGORITHM)
        except BaseException:
            shutil.rmtree(cls.directory, ignore_errors=True)
            raise

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.directory, ignore_errors=True)

    def setUp(self):
        self.port = free_port()
        self.proxy = Proxy("""
            events { worker_connections 32; }
            worker_shutdown_timeout 2s;
            http {
                server {
                    listen 127.0.0.1:%d ssl;
                    listen 127.0.0.1:%d quic;
                    server_name localhost example.test;
                    ssl_certificate %s;
                    ssl_certificate_key %s;
                    location = /hello { return 200 "hello over h3\\n"; }
                }
            }
        """ % (self.port, self.port, self.pki["chain"], self.pki["leaf.key"]), self.port)
        self.addCleanup(self.stop)

    def stop(self):
        said = self.proxy.output()
        self.assertEqual(self.proxy.stop(), 0, said)

    def test_an_http3_request(self):
        for group in (tlslib.X25519MLKEM768, tlslib.SECP384R1MLKEM1024, None):
            with self.subTest(group=group):
                connection = Connection(self.port)
                self.addCleanup(connection.close)
                hello = mldsa_hello(connection, group)
                send_hello(connection, hello)
                connection.finish()
                self.assertEqual(connection.tls.group, group or 0x1d)
                self.assertEqual(connection.tls.scheme, tlslib.MLDSA65 if self.ALGORITHM == "ML-DSA-65" else tlslib.MLDSA87)
                client = h3lib.Client(connection)
                response = client.response(client.get(b"/hello"))
                self.assertEqual((response.status, response.content), (200, b"hello over h3\n"))

    def test_openssl_quic_client(self):
        name = "mldsa65" if self.ALGORITHM == "ML-DSA-65" else "mldsa87"
        for group, length, named in (("X25519MLKEM768", 1124, "X25519MLKEM768 (4588)"),
                                     ("SecP384r1MLKEM1024", 1669, "SecP384r1MLKEM1024 (4589)"),
                                     ("X25519", 36, "ecdh_x25519 (29)")):
            with self.subTest(group=group):
                done = subprocess.run([OPENSSL, "s_client", "-quic", "-alpn", "h3", "-groups", group, "-CAfile", self.pki["ca.crt"],
                                       "-connect", "127.0.0.1:%d" % self.port, "-servername", "localhost", "-trace"],
                                      input=b"", capture_output=True, timeout=60)
                out = done.stdout.decode(errors="replace")
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertIn("Protocol: QUICv1", out)
                self.assertIn("ALPN protocol: h3", out)
                self.assertIn("Peer signature type: " + name, out)
                self.assertIn("Verification: OK", out)
                # s_client says nothing of the group over QUIC, but its
                # trace shows the ServerHello's key_share.
                self.assertIn("key_share(51), length=%d\n            NamedGroup: %s" % (length, named), out)


@unittest.skipUnless(supports_mldsa() or REQUIRE_PQ, "ML-DSA and the hybrid groups need OpenSSL 3.5 or later")
class OverUdp87(OverUdp):
    ALGORITHM = "ML-DSA-87"


if __name__ == "__main__":
    unittest.main()
