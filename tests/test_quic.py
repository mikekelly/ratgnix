"""QUIC: first the test client itself against what the RFCs print and
against another server, so that what it later says of ratgnix can be
believed."""

import os
import shutil
import socket
import subprocess
import tempfile
import time
import unittest

import quiclib
import rfc9001
from quiclib import (HANDSHAKE_DONE, INITIAL, ONE, PING, Connection, Protection, ack, connection_close, crypto, full_number,
                     initial_keys, long_header, max_data, max_stream_data, max_streams, new_connection_id, padding, parameters,
                     path_challenge, read_frames, read_parameters, read_varint, retry_tag, short_header, stream, varint)
from test_tls_server import make_identity

# A reference nginx built with its HTTP/3 module, if there is one.
NGINX = os.environ.get("NGINX", "")


class Library(unittest.TestCase):
    def test_the_keys_and_packets_of_rfc_9001(self):
        client, server = initial_keys(rfc9001.DESTINATION)
        self.assertEqual((client.key, client.iv, client.hp), (rfc9001.CLIENT_KEY, rfc9001.CLIENT_IV, rfc9001.CLIENT_HP))
        self.assertEqual((server.key, server.iv, server.hp), (rfc9001.SERVER_KEY, rfc9001.SERVER_IV, rfc9001.SERVER_HP))
        header = long_header(INITIAL, rfc9001.DESTINATION, b"", len(rfc9001.CLIENT_PAYLOAD) + 16, size=4)
        self.assertEqual(header + (2).to_bytes(4, "big"), rfc9001.CLIENT_HEADER)
        self.assertEqual(client.protect(header, 2, 4, rfc9001.CLIENT_PAYLOAD), rfc9001.CLIENT_PACKET)
        header = long_header(INITIAL, b"", bytes.fromhex("f067a5502a4262b5"), len(rfc9001.SERVER_PAYLOAD) + 16, size=2)
        self.assertEqual(header + b"\x00\x01", rfc9001.SERVER_HEADER)
        self.assertEqual(server.protect(header, 1, 2, rfc9001.SERVER_PAYLOAD), rfc9001.SERVER_PACKET)
        self.assertEqual(retry_tag(rfc9001.DESTINATION, rfc9001.RETRY[:-16]), rfc9001.RETRY[-16:])
        short = Protection(rfc9001.SHORT_SECRET)
        self.assertEqual((short.key, short.iv, short.hp, short.next().secret),
                         (rfc9001.SHORT_KEY, rfc9001.SHORT_IV, rfc9001.SHORT_HP, rfc9001.SHORT_NEXT))
        self.assertEqual(short.protect(short_header(b"", 3), rfc9001.SHORT_NUMBER, 3, b"\x01"), rfc9001.SHORT_PACKET)

    def test_its_own_packets_open_again(self):
        reader = Connection(1)
        self.addCleanup(reader.close)
        reader.read[INITIAL] = initial_keys(rfc9001.DESTINATION)[0]
        packet, end = reader.unprotect(rfc9001.CLIENT_PACKET, 0)
        self.assertEqual((packet.number, packet.destination, packet.source, end), (2, rfc9001.DESTINATION, b"", 1200))
        self.assertEqual(packet.payload, rfc9001.CLIENT_PAYLOAD)
        self.assertEqual([frame[0] for frame in packet.frames], ["crypto", "padding"])
        damaged = bytearray(rfc9001.CLIENT_PACKET)
        damaged[700] ^= 1
        self.assertIsNone(reader.unprotect(bytes(damaged), 0)[0])

    def test_numbers_as_rfc_9000_writes_them(self):
        # Section 16 and appendix A.1 to A.3.
        for text, value in (("c2197c5eff14e88c", 151288809941952652), ("9d7f3e7d", 494878333), ("7bbd", 15293), ("25", 37),
                            ("4025", 37)):
            self.assertEqual(read_varint(bytes.fromhex(text), 0), (value, len(text) // 2))
        self.assertEqual([varint(value).hex() for value in (151288809941952652, 494878333, 15293, 37, 63, 64, 16383, 16384)],
                         ["c2197c5eff14e88c", "9d7f3e7d", "7bbd", "25", "3f", "4040", "7fff", "80004000"])
        self.assertRaises(IndexError, read_varint, b"\x40", 0)
        self.assertEqual(full_number(0xa82f30ea, 0x9b32, 16), 0xa82f9b32)
        self.assertEqual(full_number(-1, 0, 8), 0)
        self.assertEqual(full_number(255, 0, 8), 256)
        self.assertEqual(full_number(300, 255, 8), 255)

    def test_frames_and_parameters_there_and_back(self):
        frames = (ack([(0, 3), (5, 5), (9, 20)], 7) + crypto(5, b"hello") + stream(4, b"data", 9, True) + stream(8, b"x") + PING
                  + max_data(100) + max_stream_data(4, 7) + max_streams(3) + new_connection_id(1, 0, b"12345678")
                  + path_challenge(b"abcdefgh") + connection_close(10, b"why", 6) + padding(3) + HANDSHAKE_DONE)
        self.assertEqual(read_frames(frames), [
            ("ack", [(9, 20), (5, 5), (0, 3)], 7, None), ("crypto", 5, b"hello"), ("stream", 4, 9, b"data", True),
            ("stream", 8, 0, b"x", False), ("ping",), ("max_data", 100), ("max_stream_data", 4, 7), ("max_streams", 3, False),
            ("new_connection_id", 1, 0, b"12345678", bytes(16)), ("path_challenge", b"abcdefgh"),
            ("connection_close", 10, 6, b"why", False), ("padding", 3), ("handshake_done",)])
        self.assertEqual(read_frames(rfc9001.SERVER_PAYLOAD)[0], ("ack", [(0, 0)], 0, None))
        found = read_parameters(parameters([(quiclib.INITIAL_SOURCE, b"abc"), (quiclib.MAX_DATA, 70000), (quiclib.NO_MIGRATION, None)]))
        self.assertEqual(found, {quiclib.INITIAL_SOURCE: b"abc", quiclib.MAX_DATA: varint(70000), quiclib.NO_MIGRATION: b""})


@unittest.skipUnless(NGINX and shutil.which("openssl"), "needs NGINX, a reference nginx with HTTP/3, and openssl")
class Reference(unittest.TestCase):
    """The client against nginx: a handshake, a small exchange and a large
    one. It is the same client that tests ratgnix, so what it takes for
    right has been right for someone else's server too."""

    def setUp(self):
        self.directory = tempfile.mkdtemp(prefix="ratgnix-quic-")
        self.addCleanup(shutil.rmtree, self.directory, True)
        certificate, key, self.public = make_identity(self.directory)
        os.makedirs(os.path.join(self.directory, "logs"))
        root = os.path.join(self.directory, "root")
        os.makedirs(root)
        with open(os.path.join(root, "index.html"), "w") as out:
            out.write("hello from nginx\n")
        with open(os.path.join(root, "big"), "wb") as out:
            out.write(bytes(range(256)) * 400)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind(("127.0.0.1", 0))
            self.port = probe.getsockname()[1]
        path = os.path.join(self.directory, "nginx.conf")
        with open(path, "w") as out:
            out.write("""worker_processes 1; events { worker_connections 64; }
                         http { access_log off; server { listen 127.0.0.1:%d quic; http3 on; ssl_certificate %s;
                                ssl_certificate_key %s; ssl_protocols TLSv1.3; root %s; } }""" % (self.port, certificate, key, root))
        nginx = subprocess.Popen([NGINX, "-p", self.directory, "-c", path, "-g", "daemon off; pid nginx.pid; error_log stderr crit;"],
                                 stderr=subprocess.DEVNULL)
        self.addCleanup(nginx.wait)
        self.addCleanup(nginx.terminate)
        time.sleep(0.5)

    @staticmethod
    def request(path):
        def literal(index, value):
            return bytes([0x50 | index, len(value)]) + value

        # QPACK with no table of its own (RFC 9204): GET, https, the path
        # and the authority, in a HEADERS frame.
        fields = b"\x00\x00\xd1\xd7" + (b"\xc1" if path == b"/" else literal(1, path)) + literal(0, b"example.test")
        return b"\x01" + varint(len(fields)) + fields

    def test_a_handshake_and_two_requests(self):
        client = Connection(self.port)
        self.addCleanup(client.close)
        client.handshake(self.public)
        self.assertEqual(client.protocol, b"h3")
        self.assertEqual(client.peer[quiclib.ORIGINAL_DESTINATION], client.original)
        self.assertEqual(client.peer[quiclib.INITIAL_SOURCE], client.destination)
        # A control stream with empty SETTINGS, then the requests.
        client.send(ONE, stream(2, b"\x00\x04\x00"))
        client.stream_send(0, self.request(b"/"))
        client.until(lambda: client.complete(0))
        self.assertTrue(client.streams[0].endswith(b"\x00\x11hello from nginx\n"), client.streams[0])
        client.stream_send(4, self.request(b"/big"))
        client.until(lambda: client.complete(4), 20)
        self.assertTrue(client.streams[4].endswith(bytes(range(256)) * 4))
        self.assertGreater(len(client.streams[4]), 102400)
        # The server's own control stream begins with its SETTINGS.
        self.assertEqual(client.streams[3][:2], b"\x00\x04")
        client.send(ONE, connection_close(0x100, application=True))


if __name__ == "__main__":
    unittest.main()
