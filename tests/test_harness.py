"""Check that the independent socket readers actually reject bad wire data."""

import socket
import unittest
from unittest.mock import Mock

from harness import Client
from origin import Malformed, Origin


class Readers(unittest.TestCase):
    def reader(self, wire):
        reader = Client.__new__(Client)
        reader.sock = Mock()
        reader.sock.recv.return_value = b""
        reader.buffer = wire
        reader.interim = []
        return reader

    def test_invalid_response_heads(self):
        for wire in (
            b"000 OK", b"600 OK", b"101 Switching Protocols", b"200 ok\x00",
            b"200 OK\r\nX Y: ok", b"200 OK\r\nX: bad\x7f", b"200 OK\r\nX: bad\x00",
            b"200 OK\r\nContent-Length: -0", b"200 OK\r\nContent-Length: +0",
            b"204 OK\r\nContent-Length: 0", b"204 OK\r\nTransfer-Encoding: chunked",
            b"103 Early Hints\r\nContent-Length: 0\r\n\r\nHTTP/1.1 204 OK",
        ):
            with self.subTest(wire=wire), self.assertRaises(AssertionError):
                self.reader(b"HTTP/1.1 " + wire + b"\r\n\r\n").response()

    def test_malformed_proxy_chunks(self):
        for line in (b"0\n", b"-0", b"+0", b"0x0", b" 0 ", b"0" * 17, b"0\r\nX: trailer"):
            with self.subTest(line=line), self.assertRaises(AssertionError):
                self.reader(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + line + b"\r\n\r\n").response()

    def test_eof_is_distinct_from_timeout_reset_and_surplus_bytes(self):
        self.assertTrue(self.reader(b"").ended())
        for problem in (socket.timeout(), ConnectionResetError()):
            reader = self.reader(b"")
            reader.sock.recv.side_effect = problem
            self.assertFalse(reader.ended())
        reader = self.reader(b"")
        reader.sock.recv.return_value = b"x"
        self.assertFalse(reader.ended())
        self.assertEqual(reader.buffer, b"x")

    def test_origin_requires_full_lines(self):
        origin = Origin.__new__(Origin)
        with self.assertRaises(Malformed):
            origin._framing([("Host", "example.test"), ("Content-Length", "0\n")])
        with self.assertRaises(Malformed):
            origin._body(None, "chunked", 0, b"0\n\r\n\r\n", False)
        with self.assertRaises(Malformed):
            origin._parse(b"GET /path\n HTTP/1.1\r\nHost: example.test")
