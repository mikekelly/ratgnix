"""Post-quantum TLS on a TCP listener: the hybrid key exchange
X25519MLKEM768 (RFC 10024) and ML-DSA-65 certificates (FIPS 204,
draft-ietf-tls-mldsa), as curl and openssl s_client on OpenSSL 3.5 see them,
and as the client in tlslib sees them, with the fallbacks to X25519 and to
ECDSA P-256 still in place. QUIC keeps X25519 and ECDSA."""

import base64
import os
import re
import shutil
import socket
import subprocess
import tempfile
import unittest

import tlslib
from harness import BINARY, REQUIRE_PQ, Proxy, free_port
from test_tls_server import OPENSSL, make_identity
from tlslib import extensions

CURL = shutil.which("curl")
# A test skipped for want of OpenSSL 3.5 or curl runs anyway, and fails,
# under RATGNIX_REQUIRE_PQ=1.
HAS_CURL = bool(CURL) or REQUIRE_PQ
PROBE = "%s:%d:127.0.0.1"


def supports_mldsa():
    if not OPENSSL:
        return False
    done = subprocess.run([OPENSSL, "list", "-signature-algorithms"], capture_output=True)
    return b"ML-DSA-65" in done.stdout and tlslib.Hybrid.available()


def run(*arguments, **more):
    done = subprocess.run([OPENSSL, *arguments], capture_output=True, **more)
    assert done.returncode == 0, done.stderr
    return done.stdout


def make_mldsa_pki(directory, algorithm="ML-DSA-65"):
    """An ML-DSA CA, a leaf it signs for localhost, example.test and
    127.0.0.1, and another CA. Returns a dict of their files."""
    path = lambda name: os.path.join(directory, name)
    run("req", "-x509", "-newkey", algorithm, "-keyout", path("ca.key"), "-out", path("ca.crt"), "-nodes",
        "-subj", "/CN=ratgnix test CA", "-days", "2", "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign")
    run("req", "-new", "-newkey", algorithm, "-keyout", path("leaf.key"), "-out", path("leaf.csr"), "-nodes",
        "-subj", "/CN=localhost")
    with open(path("leaf.ext"), "w") as out:
        out.write("subjectAltName=DNS:localhost,DNS:example.test,IP:127.0.0.1\nbasicConstraints=CA:FALSE\n"
                  "keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n")
    run("x509", "-req", "-in", path("leaf.csr"), "-CA", path("ca.crt"), "-CAkey", path("ca.key"), "-CAcreateserial",
        "-out", path("leaf.crt"), "-days", "2", "-extfile", path("leaf.ext"))
    run("req", "-x509", "-newkey", algorithm, "-keyout", path("other.key"), "-out", path("other.crt"), "-nodes",
        "-subj", "/CN=another CA", "-days", "2")
    files = {name: path(name) for name in ("ca.crt", "leaf.crt", "leaf.key", "other.key", "other.crt")}
    # The three forms of RFC 9881's private key that OpenSSL writes.
    for form, option in (("seed", "seed-only"), ("expanded", "priv-only")):
        files[form] = path("leaf-%s.key" % form)
        run("pkey", "-in", path("leaf.key"), "-provparam", "ml-dsa.output_formats=" + option, "-out", files[form])
    with open(path("leaf.crt")) as leaf, open(path("ca.crt")) as ca, open(path("other.crt")) as other:
        texts = leaf.read(), ca.read(), other.read()
    files["chain"] = path("chain.pem")
    with open(files["chain"], "w") as out:
        out.write(texts[0] + texts[1])
    # Three certificates of ML-DSA-65 make a Certificate message longer
    # than one record holds. Two of ML-DSA-87 do.
    files["long"] = path("long.pem")
    with open(files["long"], "w") as out:
        out.write("".join(texts))
    files["der"] = [base64.b64decode(text.split("-----")[2]) for text in texts]
    files["public"] = path("leaf.pub")
    run("x509", "-in", path("leaf.crt"), "-noout", "-pubkey", "-out", files["public"])
    files["other.pub"] = path("other.pub")
    run("x509", "-in", path("other.crt"), "-noout", "-pubkey", "-out", files["other.pub"])
    return files


def read_pem(path):
    """The DER of the first PEM block in a file."""
    with open(path) as source:
        return base64.b64decode("".join(source.read().split("-----")[2].split()))


def der_length(length):
    if length < 0x80:
        return bytes([length])
    if length < 0x100:
        return bytes([0x81, length])
    return bytes([0x82, length >> 8, length & 0xff])


def pem(label, der):
    return "-----BEGIN %s-----\n%s-----END %s-----\n" % (label, base64.encodebytes(der).decode(), label)


@unittest.skipUnless(supports_mldsa() or REQUIRE_PQ, "ML-DSA-65 and X25519MLKEM768 need OpenSSL 3.5 or later")
class PostQuantum(unittest.TestCase):
    ALGORITHM, SCHEME, NAME = "ML-DSA-65", tlslib.MLDSA65, "mldsa65"
    # The expanded key's OCTET STRING header in RFC 9881's "both" form.
    EXPANDED = b"\x04\x82\x0f\xc0"

    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.mkdtemp(prefix="ratgnix-pq.")
        try:
            cls.pki = make_mldsa_pki(cls.directory, cls.ALGORITHM)
        except BaseException:
            shutil.rmtree(cls.directory, ignore_errors=True)
            raise

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.directory, ignore_errors=True)

    def start(self, certificate=None, key=None, http2=True):
        self.port = free_port()
        self.proxy = Proxy("""
            events { worker_connections 32; }
            worker_shutdown_timeout 2s;
            http {
                server {
                    listen 127.0.0.1:%d ssl;
                    server_name localhost example.test;
                    ssl_certificate %s;
                    ssl_certificate_key %s;
                    %s
                    location = / { return 200 "hello\\n"; }
                }
            }
        """ % (self.port, certificate or self.pki["chain"], key or self.pki["leaf.key"], "http2 on;" if http2 else ""),
                           self.port)
        self.addCleanup(self.stop)

    def stop(self):
        said = self.proxy.output()
        self.assertEqual(self.proxy.stop(), 0, said)

    def curl(self, *arguments, certificate=None):
        return subprocess.run([CURL, "-sS", "--cacert", certificate or self.pki["ca.crt"], "--resolve",
                               PROBE % ("localhost", self.port), "--max-time", "30", "-w", " %{http_code} %{http_version}",
                               *arguments, "https://localhost:%d/" % self.port], capture_output=True, timeout=60)

    def s_client(self, *arguments, certificate=None):
        done = subprocess.run([OPENSSL, "s_client", "-connect", "127.0.0.1:%d" % self.port, "-servername", "localhost",
                               "-verify_hostname", "localhost", "-CAfile", certificate or self.pki["ca.crt"], *arguments],
                              input=b"", capture_output=True, timeout=60)
        return done.returncode, done.stdout.decode(errors="replace"), done.stderr.decode(errors="replace")

    def raw(self, **more):
        sock = socket.create_connection(("127.0.0.1", self.port))
        self.addCleanup(sock.close)
        return tlslib.Client(sock, **more)

    def check(self, certificate, key, listen="ssl"):
        """What `ratgnix -t` says of a configuration with this identity."""
        path = os.path.join(self.directory, "check.conf")
        with open(path, "w") as out:
            out.write("http { server { listen 127.0.0.1:%d %s; ssl_certificate %s; ssl_certificate_key %s; } }"
                      % (free_port(), listen, certificate, key))
        return subprocess.run([BINARY, "-t", "-c", path], capture_output=True, timeout=30)

    def verifies(self, client):
        """The ML-DSA CertificateVerify that `client` read checks out
        against the leaf's public key, by OpenSSL."""
        self.assertEqual(client.scheme, self.SCHEME)
        signed = os.path.join(self.directory, "signed")
        signature = os.path.join(self.directory, "signature")
        with open(signed, "wb") as out:
            out.write(client.signed)
        with open(signature, "wb") as out:
            out.write(client.signature)
        done = subprocess.run([OPENSSL, "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", self.pki["public"], "-in", signed,
                               "-sigfile", signature], capture_output=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn(b"Signature Verified Successfully", done.stdout)

    @unittest.skipUnless(HAS_CURL, "curl is not installed")
    def test_curl_gets_its_answer_over_x25519mlkem768_and_mldsa65(self):
        self.start()
        for arguments, version in ((("--curves", "X25519MLKEM768"), "2"), (("--curves", "X25519MLKEM768", "--http1.1"), "1.1"),
                                   ((), "2")):
            with self.subTest(arguments=arguments):
                done = self.curl(*arguments)
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertEqual(done.stdout.decode(), "hello\n 200 %s" % version)

    def test_s_client_negotiates_the_hybrid_verifies_the_chain_and_reads_the_signature(self):
        self.start()
        for arguments in (("-groups", "X25519MLKEM768"), ()):
            with self.subTest(arguments=arguments):
                code, out, err = self.s_client(*arguments)
                self.assertEqual(code, 0, err)
                self.assertIn("Negotiated TLS1.3 group: X25519MLKEM768", out)
                self.assertIn("Peer signature type: " + self.NAME, out)
                self.assertIn("Verification: OK", out)
                self.assertIn("Cipher is TLS_CHACHA20_POLY1305_SHA256", out)

    @unittest.skipUnless(HAS_CURL, "curl is not installed")
    def test_a_client_with_only_x25519_still_connects(self):
        self.start()
        code, out, err = self.s_client("-groups", "X25519")
        self.assertEqual(code, 0, err)
        self.assertIn("Peer Temp Key: X25519", out)
        self.assertNotIn("X25519MLKEM768", out)
        self.assertIn("Peer signature type: " + self.NAME, out)
        self.assertIn("Verification: OK", out)
        done = self.curl("--curves", "X25519")
        self.assertEqual((done.returncode, done.stdout.decode()), (0, "hello\n 200 2"), done.stderr)

    def test_a_client_that_lists_the_hybrid_without_a_share_is_asked_for_one(self):
        self.start()
        code, out, err = self.s_client("-groups", "P-256:X25519MLKEM768")
        self.assertEqual(code, 0, err)
        self.assertIn("Negotiated TLS1.3 group: X25519MLKEM768", out)
        self.assertIn("Verification: OK", out)
        # The same, step by step: the retry asks for X25519MLKEM768 over
        # X25519, which was listed too, and takes the share it asked for.
        client = self.raw(hybrid=True)
        groups = (0x17, 0x11ec, 0x1d)
        client.send_hello(extensions(name=b"localhost", shares=(), groups=groups, schemes=(self.SCHEME,)))
        self.assertFalse(client.read_server_hello())
        self.assertEqual(client.server_extensions[51], b"\x11\xec")
        client.send_hello(extensions(name=b"localhost", shares=((0x11ec, client.hybrid.share),), groups=groups,
                                     schemes=(self.SCHEME,)))
        self.assertTrue(client.read_server_hello())
        self.assertEqual(client.group, 0x11ec)
        client.read_flight()
        self.verifies(client)
        client.send_finished()
        client.write_data(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        kind, body = client.read_record()
        self.assertTrue(body.startswith(b"HTTP/1.1 200"), body)

    def test_the_flight_the_hybrid_and_the_signature_check_out(self):
        self.start()
        client = self.raw(hybrid=True)
        client.handshake(found=extensions(name=b"localhost", shares=((0x11ec, client.hybrid.share), (0x1d, client.share)),
                                          groups=(0x11ec, 0x1d), schemes=(0x0403, self.SCHEME)))
        self.assertEqual(client.group, 0x11ec)
        self.assertEqual(client.certificates, self.pki["der"][:2])
        self.verifies(client)
        # Only X25519 offered: the same certificate, signed the same way.
        client = self.raw()
        client.handshake(found=extensions(name=b"localhost", shares=((0x1d, client.share),), groups=(0x11ec, 0x1d),
                                          schemes=(self.SCHEME,)))
        self.assertEqual(client.group, 0x1d)
        self.verifies(client)

    def test_a_chain_longer_than_a_record_comes_in_several(self):
        self.start(certificate=self.pki["long"])
        client = self.raw(hybrid=True)
        client.handshake(found=extensions(name=b"localhost", shares=((0x11ec, client.hybrid.share),), groups=(0x11ec,),
                                          schemes=(self.SCHEME,)))
        self.assertEqual(client.certificates, self.pki["der"])
        self.verifies(client)
        # The ServerHello and the change record in the clear, then the rest
        # protected, in records that each hold at most 2^14 bytes.
        protected = [length for kind, length in client.records[2:] if kind == 23]
        self.assertGreaterEqual(len(protected), 2)
        self.assertTrue(all(length <= 16384 + 17 for length in protected), protected)
        code, out, err = self.s_client("-groups", "X25519MLKEM768")
        self.assertEqual(code, 0, err)
        self.assertIn("Verification: OK", out)

    def test_every_form_of_the_key_that_openssl_writes(self):
        for form in ("leaf.key", "seed", "expanded"):
            with self.subTest(form=form):
                self.start(key=self.pki[form])
                code, out, err = self.s_client("-groups", "X25519MLKEM768")
                self.assertEqual(code, 0, err)
                self.assertIn("Peer signature type: " + self.NAME, out)
                self.assertIn("Verification: OK", out)
                # Stops this proxy before the next starts.
                self.doCleanups()

    def test_keys_that_do_not_belong_or_cannot_be_read(self):
        der, other, seed = (read_pem(self.pki[name]) for name in ("leaf.key", "other.key", "seed"))
        mixed = os.path.join(self.directory, "mixed.key")
        # The leaf's seed with the other key's expanded key. In OpenSSL's
        # "both" form the seed's OCTET STRING starts at 28 and the expanded
        # key's at 62.
        self.assertEqual((der[28:30], der[62:66], other[62:66]), (b"\x04\x20", self.EXPANDED, self.EXPANDED))
        with open(mixed, "w") as out:
            out.write(pem("PRIVATE KEY", der[:62] + other[62:]))
        # A seed of 31 bytes: the seed-only form is 54 bytes, the seed last.
        self.assertEqual((len(seed), seed[20:22]), (54, b"\x80\x20"))
        short = os.path.join(self.directory, "short.key")
        with open(short, "w") as out:
            out.write(pem("PRIVATE KEY", b"\x30\x33" + seed[2:18] + b"\x04\x21\x80\x1f" + seed[22:53]))
        for certificate, key, said in ((self.pki["chain"], self.pki["other.key"], b"is not the key of the first certificate"),
                                       (self.pki["other.crt"], self.pki["seed"], b"is not the key of the first certificate"),
                                       (self.pki["other.crt"], self.pki["expanded"], b"is not the key of the first certificate"),
                                       (self.pki["chain"], mixed, b"do not belong together"),
                                       (self.pki["chain"], short, self.ALGORITHM.encode() + b" key in a form this server cannot read")):
            with self.subTest(key=key):
                done = self.check(certificate, key)
                self.assertEqual(done.returncode, 1, done.stderr)
                self.assertIn(said, done.stderr)
        done = self.check(self.pki["chain"], self.pki["leaf.key"])
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_groups_are_taken_only_if_listed(self):
        # RFC 8446 section 4.2.8: a share for a group the client did not
        # list does not choose that group. Listing only a hybrid, with a
        # share for X25519 alone, gets a retry that asks for the hybrid.
        self.start()
        for listed, wanted in ((0x11ec,), b"\x11\xec"), ((0x11ed,), b"\x11\xed"), ((0x11ed, 0x11ec), b"\x11\xec"):
            with self.subTest(listed=listed):
                client = self.raw()
                client.send_hello(extensions(name=b"localhost", shares=((0x1d, client.share),), groups=listed,
                                             schemes=(self.SCHEME,)))
                self.assertFalse(client.read_server_hello())
                self.assertEqual(client.server_extensions[51], wanted)
        # A hybrid share whose group is not listed is not taken either.
        client = self.raw(hybrid=True)
        client.handshake(found=extensions(name=b"localhost", shares=((0x11ec, client.hybrid.share), (0x1d, client.share)),
                                          groups=(0x1d,), schemes=(self.SCHEME,)))
        self.assertEqual(client.group, 0x1d)
        # Nothing of ours listed at all, whatever the shares.
        client = self.raw(hybrid=True)
        client.send_hello(extensions(name=b"localhost", shares=((0x11ec, client.hybrid.share), (0x1d, client.share)),
                                     groups=(0x17,), schemes=(self.SCHEME,)))
        self.assertEqual(client.expect_alert(), 40)

    def test_a_second_hello_must_be_the_first_again(self):
        # After a HelloRetryRequest the client sends the same hello with one
        # share, of the group asked for (RFC 8446 section 4.1.2). Keeping
        # to that is the client's obligation; this server checks it.
        self.start()
        groups = (0x17, 0x11ec, 0x1d)

        def first(client, **more):
            client.send_hello(extensions(name=b"localhost", shares=(), groups=groups, schemes=(0x0403, self.SCHEME),
                                         alpn=(b"h2",)), session=bytes(32), **more)
            self.assertFalse(client.read_server_hello())
            self.assertEqual(client.server_extensions[51], b"\x11\xec")

        def second(client, share, **changes):
            found = dict(name=b"localhost", shares=((0x11ec, share),), groups=groups, schemes=(0x0403, self.SCHEME),
                         alpn=(b"h2",))
            hello = dict(session=bytes(32))
            for key, value in changes.items():
                (hello if key in ("session", "random", "suites") else found)[key] = value
            client.send_hello(extensions(**found), **hello)

        cases = [("two shares", dict(shares=None)), ("a share of another group", dict(shares=((0x1d, None),))),
                 ("another random", dict(random=bytes(31) + b"\x01")), ("another session", dict(session=bytes(31) + b"\x01")),
                 ("another name", dict(name=b"example.test")), ("other suites", dict(suites=(0x1301, 0x1303))),
                 ("other groups", dict(groups=(0x11ec, 0x1d))), ("other schemes", dict(schemes=(self.SCHEME,))),
                 ("another protocol list", dict(alpn=(b"h2", b"http/1.1"))),
                 ("an extension added", dict(last=[(0x7a7a, b"")]))]
        for name, changes in cases:
            with self.subTest(name):
                client = self.raw(hybrid=True)
                first(client)
                if "shares" in changes:
                    if changes["shares"] is None:
                        changes = dict(shares=((0x11ec, client.hybrid.share), (0x1d, client.share)))
                    else:
                        changes = dict(shares=((0x1d, client.share),))
                second(client, client.hybrid.share, **changes)
                self.assertEqual(client.expect_alert(), 47)
        # Padding may change, and the same hello again is taken.
        for last in ([], [(21, bytes(100))]):
            with self.subTest(last=last):
                client = self.raw(hybrid=True)
                first(client)
                second(client, client.hybrid.share, last=last)
                self.assertTrue(client.read_server_hello())
                self.assertEqual(client.group, 0x11ec)

    def test_a_key_with_its_public_key_as_rfc_5958_v2_has_it(self):
        # OneAsymmetricKey v2 adds publicKey [1] IMPLICIT BIT STRING, which
        # RFC 9881 section 6 allows: taken if it is the certificate's key.
        seed = read_pem(self.pki["seed"])
        size = 1952 if self.SCHEME == tlslib.MLDSA65 else 2592
        public = read_pem(self.pki["public"])[-size:]
        other = read_pem(self.pki["other.pub"])[-size:]

        def container(version, key):
            body = bytes([2, 1, version]) + seed[5:18] + seed[18:54]
            if key is not None:
                body += b"\x81" + der_length(len(key) + 1) + b"\x00" + key
            return b"\x30" + der_length(len(body)) + body

        def write(name, der):
            path = os.path.join(self.directory, name)
            with open(path, "w") as out:
                out.write(pem("PRIVATE KEY", der))
            return path

        self.assertEqual(seed[18:22], b"\x04\x22\x80\x20")
        done = self.check(self.pki["chain"], write("v2.key", container(1, public)))
        self.assertEqual(done.returncode, 0, done.stderr)
        for name, version, key, said in (("v2-other.key", 1, other, b"is not the key of the first certificate"),
                                         ("v2-without.key", 1, None, b"not a private key"),
                                         ("v1-with.key", 0, public, b"not a private key")):
            with self.subTest(name):
                done = self.check(self.pki["chain"], write(name, container(version, key)))
                self.assertEqual(done.returncode, 1, done.stderr)
                self.assertIn(said, done.stderr)
        self.start(key=os.path.join(self.directory, "v2.key"))
        code, out, err = self.s_client("-groups", "X25519MLKEM768")
        self.assertIn("Verification: OK", out)

    def test_a_leaf_whose_key_usage_forbids_signing(self):
        # RFC 8446 section 4.4.2.2: with KeyUsage, digitalSignature must be
        # set. The leaf made here has keyEncipherment alone.
        directory = self.directory
        path = lambda name: os.path.join(directory, name)
        with open(path("nosign.ext"), "w") as out:
            out.write("subjectAltName=DNS:localhost\nkeyUsage=critical,keyEncipherment\n")
        run("x509", "-req", "-in", path("leaf.csr"), "-CA", path("ca.crt"), "-CAkey", path("ca.key"), "-CAcreateserial",
            "-out", path("nosign.crt"), "-days", "2", "-extfile", path("nosign.ext"))
        done = self.check(path("nosign.crt"), self.pki["leaf.key"])
        self.assertEqual(done.returncode, 1, done.stderr)
        self.assertIn(b"KeyUsage without digitalSignature", done.stderr)

    def test_a_quic_listener_reserves_room_for_the_ml_dsa_flight(self):
        # QUIC serves ML-DSA too (tests/test_quic_pq.py). Its handshake
        # slots are sized by the longest flight configured, so an ML-DSA
        # chain costs more than an ECDSA one, and only where it is used.
        import re
        done = self.check(self.pki["chain"], self.pki["leaf.key"], listen="quic")
        self.assertEqual(done.returncode, 0, done.stderr)
        mldsa = int(re.search(rb"quic_bytes=([0-9]+)", done.stderr).group(1))
        certificate, key, _ = make_identity(self.directory, "localhost", stem="ecdsa-quic")
        done = self.check(certificate, key, listen="quic")
        self.assertEqual(done.returncode, 0, done.stderr)
        ecdsa = int(re.search(rb"quic_bytes=([0-9]+)", done.stderr).group(1))
        handshakes = int(re.search(rb"quic_handshakes=([0-9]+)", done.stderr).group(1))
        self.assertGreater(mldsa - ecdsa, handshakes * (os.path.getsize(self.pki["chain"]) // 2))

    def test_a_client_that_cannot_check_mldsa65_is_refused(self):
        self.start()
        code, out, err = self.s_client("-sigalgs", "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256")
        self.assertNotEqual(code, 0)
        self.assertIn("alert number 40", err)

    def test_hybrid_shares_this_server_refuses(self):
        self.start()
        valid = tlslib.Hybrid().share
        # The first 1184 bytes are ML-KEM-768's key and the last 32 the
        # X25519 public key. A coefficient of 4095 fails FIPS 203's check
        # of the key; an X25519 key of zero gives an all-zero secret.
        cases = [("a share one byte short", valid[:-1], 47), ("a share one byte long", valid + b"\x00", 47),
                 ("a key of ML-KEM that fails its check", b"\xff\xff\xff" + valid[3:], 47),
                 ("an X25519 half of low order", valid[:1184] + bytes(32), 47)]
        for name, share, alert in cases:
            with self.subTest(name):
                client = self.raw()
                client.send_hello(extensions(name=b"localhost", shares=((0x11ec, share), (0x1d, client.share)),
                                             groups=(0x11ec, 0x1d), schemes=(self.SCHEME,)))
                self.assertEqual(client.expect_alert(), alert)
        client = self.raw(hybrid=True)
        share = client.hybrid.share
        client.send_hello(extensions(name=b"localhost", shares=((0x11ec, share), (0x11ec, share)), groups=(0x11ec,),
                                     schemes=(self.SCHEME,)))
        self.assertEqual(client.expect_alert(), 47)
        # The server is still there.
        code, out, err = self.s_client("-groups", "X25519MLKEM768")
        self.assertIn("Verification: OK", out)


@unittest.skipUnless(supports_mldsa() or REQUIRE_PQ, "ML-DSA-87 and SecP384r1MLKEM1024 need OpenSSL 3.5 or later")
class Level5(PostQuantum):
    """SecP384r1MLKEM1024 and ML-DSA-87, the optional pair. The tests of
    PostQuantum run again on an ML-DSA-87 chain, and these add the group."""
    ALGORITHM, SCHEME, NAME = "ML-DSA-87", tlslib.MLDSA87, "mldsa87"
    EXPANDED = b"\x04\x82\x13\x20"

    def test_s_client_negotiates_the_hybrid_verifies_the_chain_and_reads_the_signature(self):
        self.start()
        for group in ("SecP384r1MLKEM1024", "X25519MLKEM768"):
            with self.subTest(group=group):
                code, out, err = self.s_client("-groups", group)
                self.assertEqual(code, 0, err)
                self.assertIn("Negotiated TLS1.3 group: " + group, out)
                self.assertIn("Peer signature type: mldsa87", out)
                self.assertIn("Verification: OK", out)

    @unittest.skipUnless(HAS_CURL, "curl is not installed")
    def test_curl_with_secp384r1mlkem1024(self):
        self.start()
        done = self.curl("--curves", "SecP384r1MLKEM1024")
        self.assertEqual((done.returncode, done.stdout.decode()), (0, "hello\n 200 2"), done.stderr)

    def test_the_p384_hybrid_step_by_step(self):
        self.start()
        # Asked for by a retry when it is listed without a share, and
        # X25519MLKEM768 is not listed.
        client = self.raw(hybrid=True, group=tlslib.SECP384R1MLKEM1024)
        groups = (0x17, 0x11ed, 0x1d)
        client.send_hello(extensions(name=b"localhost", shares=(), groups=groups, schemes=(0x0906,)))
        self.assertFalse(client.read_server_hello())
        self.assertEqual(client.server_extensions[51], b"\x11\xed")
        client.send_hello(extensions(name=b"localhost", shares=((0x11ed, client.hybrid.share),), groups=groups,
                                     schemes=(0x0906,)))
        self.assertTrue(client.read_server_hello())
        self.assertEqual(client.group, 0x11ed)
        client.read_flight()
        self.verifies(client)
        # Two ML-DSA-87 certificates already take two records.
        self.assertGreaterEqual(len([length for kind, length in client.records[2:] if kind == 23]), 2)
        client.send_finished()
        client.write_data(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        kind, body = client.read_record()
        self.assertTrue(body.startswith(b"HTTP/1.1 200"), body)
        # With shares of both hybrids, X25519MLKEM768 is taken.
        client = self.raw(hybrid=True)
        other = tlslib.Hybrid(tlslib.SECP384R1MLKEM1024)
        client.handshake(found=extensions(name=b"localhost", shares=((0x11ed, other.share), (0x11ec, client.hybrid.share)),
                                          groups=(0x11ed, 0x11ec), schemes=(0x0906,)))
        self.assertEqual(client.group, 0x11ec)

    def test_p384_shares_this_server_refuses(self):
        self.start()
        valid = tlslib.Hybrid(tlslib.SECP384R1MLKEM1024).share
        # The first 97 bytes are the P-384 point, the rest ML-KEM-1024's key.
        point = bytearray(valid)
        point[96] ^= 1
        cases = [("a share one byte short", valid[:-1]), ("a point not on the curve", bytes(point)),
                 ("a compressed point's prefix", b"\x02" + valid[1:]),
                 ("a key of ML-KEM that fails its check", valid[:97] + b"\xff\xff\xff" + valid[100:])]
        for name, share in cases:
            with self.subTest(name):
                client = self.raw()
                client.send_hello(extensions(name=b"localhost", shares=((0x11ed, share), (0x1d, client.share)),
                                             groups=(0x11ed, 0x1d), schemes=(0x0906,)))
                self.assertEqual(client.expect_alert(), 47)

    def test_a_client_that_cannot_check_mldsa87_is_refused(self):
        self.start()
        code, out, err = self.s_client("-sigalgs", "mldsa65:ecdsa_secp256r1_sha256")
        self.assertNotEqual(code, 0)
        self.assertIn("alert number 40", err)


@unittest.skipUnless(supports_mldsa() or REQUIRE_PQ, "X25519MLKEM768 needs OpenSSL 3.5 or later")
@unittest.skipUnless(HAS_CURL, "curl is not installed")
class HybridWithEcdsa(unittest.TestCase):
    def test_an_ecdsa_certificate_with_any_group(self):
        directory = tempfile.mkdtemp(prefix="ratgnix-pq.")
        self.addCleanup(shutil.rmtree, directory, True)
        certificate, key, _ = make_identity(directory, "localhost")
        port = free_port()
        proxy = Proxy("""
            events { worker_connections 16; }
            worker_shutdown_timeout 2s;
            http { server { listen 127.0.0.1:%d ssl; http2 on; ssl_certificate %s; ssl_certificate_key %s;
                            location = / { return 200 "ecdsa\\n"; } } }
        """ % (port, certificate, key), port)
        try:
            for group in ("X25519MLKEM768", "SecP384r1MLKEM1024", "X25519"):
                with self.subTest(group=group):
                    done = subprocess.run([CURL, "-sS", "--cacert", certificate, "--curves", group, "--resolve",
                                           PROBE % ("localhost", port), "-w", " %{http_code}",
                                           "https://localhost:%d/" % port], capture_output=True, timeout=60)
                    self.assertEqual((done.returncode, done.stdout.decode()), (0, "ecdsa\n 200"), done.stderr)
                    done = subprocess.run([OPENSSL, "s_client", "-connect", "127.0.0.1:%d" % port, "-servername", "localhost",
                                           "-CAfile", certificate, "-groups", group], input=b"", capture_output=True,
                                          timeout=60)
                    out = done.stdout.decode(errors="replace")
                    self.assertEqual(done.returncode, 0, done.stderr)
                    self.assertIn("Peer signature type: ecdsa_secp256r1_sha256", out)
                    self.assertIn("Verification: OK", out)
                    if group != "X25519":
                        self.assertIn("Negotiated TLS1.3 group: " + group, out)
                    else:
                        self.assertIn("Peer Temp Key: X25519", out)
        finally:
            said = proxy.output()
            self.assertEqual(proxy.stop(), 0, said)


if __name__ == "__main__":
    unittest.main()
