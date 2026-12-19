"""QUIC: first the test client itself against what the RFCs print and
against another server, so that what it later says of ratgnix can be
believed."""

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

import quiclib
import rfc9001
import tlslib
from harness import QUICCHECK
from quiclib import (HANDSHAKE, HANDSHAKE_DONE, INITIAL, ONE, PING, RETRY, Connection, Protection, ack, connection_close, crypto, full_number,
                     initial_keys, long_header, max_data, max_stream_data, max_streams, new_connection_id, padding, parameters,
                     path_challenge, read_frames, read_parameters, read_varint, retry_tag, short_header, stream, varint)
from quiclib import Closed, Pipe, Relay, number_of, path_response, reset_stream, retire_connection_id, stop_sending
from test_tls_server import OPENSSL, make_identity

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


def check(mode, *inputs):
    """What quiccheck prints for these inputs, as lines."""
    packed = b"".join(struct.pack("<I", len(part)) + part for part in inputs)
    done = subprocess.run([QUICCHECK, mode], input=packed, capture_output=True)
    assert done.returncode == 0, (mode, done.returncode, done.stderr[:300])
    return done.stdout.decode().split("\n")[:-1]


def groups(lines, last="end"):
    """Lines in groups, each ended by a line that says `last`."""
    found, group = [], []
    for line in lines:
        if line == last:
            found.append(group)
            group = []
        else:
            group.append(line)
    assert not group, group
    return found


def field(data):
    return data.hex() or "-"


def lines(frames):
    """Frames as quiclib read them, as quiccheck prints them."""
    out = []
    for frame in frames:
        name, rest = frame[0], list(frame[1:])
        if name == "ack":
            ranges, delay, ecn = rest
            rest = [ranges[0][1], delay, ranges[0][1] - ranges[0][0]]
            for above, below in zip(ranges, ranges[1:]):
                rest += [above[0] - below[1] - 2, below[1] - below[0]]
            rest += ["ecn"] if ecn is not None else []
        elif name == "connection_close":
            rest[1] = rest[1] or 0
        out.append(" ".join([name] + [field(part) if isinstance(part, bytes) else part if isinstance(part, str) else str(int(part))
                                      for part in rest]))
    return out


def number(rng):
    """An integer of any of the four sizes."""
    return rng.randrange(1 << rng.choice([6, 6, 14, 30, 62]))


def some_frame(rng):
    choice = rng.randrange(20)
    data = rng.randbytes(rng.randrange(0, 40))
    if choice == 0:
        return padding(rng.randrange(1, 20))
    if choice == 1:
        return rng.choice([PING, HANDSHAKE_DONE])
    if choice == 2:
        ranges, top = [], rng.randrange(1 << rng.choice([6, 14, 30, 62]))
        for _ in range(rng.randrange(1, 6)):
            low = top - rng.randrange(0, 1 + min(top, 300))
            ranges.append((low, top))
            if low < 2:
                break
            top = low - 2 - rng.randrange(0, 1 + min(low - 2, 300))
        return ack(ranges, number(rng), (number(rng), number(rng), number(rng)) if rng.random() < 0.3 else None)
    if choice == 3:
        return quiclib.reset_stream(number(rng), number(rng), number(rng))
    if choice == 4:
        return quiclib.stop_sending(number(rng), number(rng))
    if choice == 5:
        return crypto(rng.randrange(1 << rng.choice([6, 14, 30, 61])), data)
    if choice in (6, 7, 8):
        return stream(number(rng), data, rng.choice([0, rng.randrange(1 << rng.choice([6, 14, 30, 61]))]), rng.random() < 0.3)
    if choice == 9:
        return max_data(number(rng))
    if choice == 10:
        return max_stream_data(number(rng), number(rng))
    if choice == 11:
        return max_streams(rng.randrange(1 << rng.choice([6, 14, 30, 60])), rng.random() < 0.5)
    if choice == 12:
        return new_connection_id(number(rng), 0, rng.randbytes(rng.randrange(1, 21)), rng.randbytes(16))
    if choice == 13:
        return quiclib.retire_connection_id(number(rng))
    if choice == 14:
        return rng.choice([path_challenge, quiclib.path_response])(rng.randbytes(8))
    if choice == 15:
        return connection_close(number(rng), data, number(rng), rng.random() < 0.5)
    if choice == 16:
        return b"\x07" + varint(len(data) + 1) + data + b"t"
    if choice == 17:
        return bytes([rng.choice([0x14, 0x16, 0x17])]) + varint(rng.randrange(1 << rng.choice([6, 14, 30, 60])))
    if choice == 18:
        return b"\x15" + varint(number(rng)) + varint(number(rng))
    return stream(number(rng), data, 0, rng.random() < 0.3)


def some_payload(rng):
    payload = b"".join(some_frame(rng) for _ in range(rng.randrange(1, 8)))
    if rng.random() < 0.2:
        # A STREAM frame with no length takes the rest of the packet.
        payload += stream(number(rng), rng.randbytes(rng.randrange(0, 30)), rng.randrange(1 << 20), rng.random() < 0.5, length=False)
    return payload


def damaged(rng, data):
    data = bytearray(data)
    for _ in range(rng.randrange(1, 4)):
        if not data:
            break
        choice, at = rng.randrange(6), rng.randrange(len(data))
        if choice == 0:
            data[at] ^= 1 << rng.randrange(8)
        elif choice == 1:
            data[at] = rng.choice([0, 1, 0x3f, 0x40, 0x7f, 0x80, 0xbf, 0xc0, 0xff])
        elif choice == 2:
            del data[at:]
        elif choice == 3:
            del data[at:at + rng.randrange(1, 9)]
        elif choice == 4:
            data[at:at] = rng.randbytes(rng.randrange(1, 9))
        else:
            data[at:at + 8] = b"\xff" * 8
    return bytes(data)


class Codec(unittest.TestCase):
    """The parts of the quic crate that read and write bytes, against the
    RFCs' own examples and against the test client's reading of the same
    bytes."""

    def test_frames_are_read_as_they_were_written(self):
        rng = random.Random(51)
        payloads = [some_payload(rng) for _ in range(3000)]
        found = groups(check("frames", *payloads))
        self.assertEqual(len(found), len(payloads))
        for payload, said in zip(payloads, found):
            self.assertEqual(said, lines(read_frames(payload)), payload.hex())

    def test_frames_no_packet_may_hold(self):
        cases = {
            "no such frame": b"\x1f",
            "a frame type in two bytes": b"\x40\x01",
            "another in eight": b"\xc0" + bytes(6) + b"\x06\x00\x00",
            "an ACK cut short": b"\x02\x05\x00",
            "an ACK whose first range goes below zero": ack([(0, 5)])[:-1] + b"\x06",
            "an ACK whose gap goes below zero": b"\x02\x0a\x00\x01\x02\x07\x00",
            "an ACK whose second range does": b"\x02\x0a\x00\x01\x02\x05\x02",
            "an ACK that promises more ranges than it has": b"\x02\x0a\x00\x02\x00\x00\x00",
            "an ACK with counts cut short": ack([(1, 2)], 0, (1, 2, 3))[:-1],
            "CRYPTO longer than its packet": b"\x06\x00\x05abcd",
            "CRYPTO that ends past the last offset": b"\x06" + varint((1 << 62) - 2) + b"\x02ab",
            "STREAM that does": b"\x0e\x00" + varint((1 << 62) - 1) + b"\x01a",
            "STREAM longer than its packet": b"\x0a\x00\x03ab",
            "a token of nothing": b"\x07\x00",
            "more streams than can be": b"\x12" + varint((1 << 60) + 1),
            "blocked at more streams than can be": b"\x17" + varint((1 << 60) + 1),
            "a connection ID of nothing": b"\x18\x01\x00\x00" + bytes(16),
            "a connection ID of 21 bytes": b"\x18\x01\x00\x15" + bytes(21 + 16),
            "a connection ID that retires itself": new_connection_id(1, 2, b"abcd"),
            "a reset token cut short": new_connection_id(1, 0, b"abcd")[:-1],
            "a challenge of seven bytes": b"\x1a1234567",
            "a close whose reason is cut short": b"\x1c\x0a\x00\x05why",
            "a reset cut short": b"\x04\x00\x00",
            "MAX_STREAM_DATA cut short": b"\x11\x04",
        }
        found = groups(check("frames", *[PING + payload for payload in cases.values()]))
        for name, said in zip(cases, found):
            with self.subTest(name):
                self.assertEqual(said, ["ping", "error 7"])
        # The last of everything that can be is read.
        edge = [b"\x06" + varint((1 << 62) - 2) + b"\x01a", b"\x12" + varint(1 << 60), new_connection_id(7, 7, bytes(20))]
        for payload, said in zip(edge, groups(check("frames", *edge))):
            self.assertEqual(said, lines(read_frames(payload)))

    def test_damaged_frames_are_refused_or_read_and_never_more(self):
        # The harness would die of any panic. It must answer every one,
        # and what it does read it reads as the test client does.
        rng = random.Random(52)
        payloads = [damaged(rng, some_payload(rng)) for _ in range(int(os.environ.get("QUICFUZZ_FRAMES", "30000")))]
        found = groups(check("frames", *payloads))
        self.assertEqual(len(found), len(payloads))
        refused = 0
        for payload, said in zip(payloads, found):
            if said and said[-1].startswith("error"):
                self.assertEqual(said[-1], "error 7")
                refused += 1
                continue
            self.assertEqual(said, lines(read_frames(payload)), payload.hex())
        self.assertGreater(refused, len(payloads) // 4)
        self.assertGreater(len(payloads) - refused, len(payloads) // 8)

    def test_packet_numbers(self):
        rng = random.Random(53)
        cases = [(0xa82f30eb, 0x9b32, 2), (0, 0, 1), (256, 0, 1), (301, 255, 1), ((1 << 62) - 1, 0, 1), ((1 << 62) - 1, 0xffffffff, 4)]
        for _ in range(3000):
            size = rng.randrange(1, 5)
            expected = rng.randrange(1 << rng.choice([4, 8, 16, 24, 32, 40, 62]))
            cases.append((expected, rng.randrange(1 << 8 * size), size))
        inputs = [str(part).encode() for case in cases for part in case]
        found = check("numbers", *inputs)
        self.assertEqual(len(found), len(cases))
        for (expected, sent, size), said in zip(cases, found):
            _, whole, least = said.split()
            self.assertEqual(int(whole), full_number(expected - 1, sent, 8 * size), (expected, sent, size))
            # A number sent in the size this server would pick is read
            # back whole by a peer that has seen what was acknowledged.
            unacked = sent - (expected - 1) if expected and expected - 1 < sent else (sent + 1 if not expected else 1)
            self.assertEqual(int(least), next(size for size in (1, 2, 3, 4) if unacked < 1 << 8 * size - 1 or size == 4))

    def test_the_packets_of_rfc_9001_are_opened(self):
        said = check("open", b"", b"0 0", rfc9001.CLIENT_PACKET)
        self.assertEqual(said[0], "packet 0 1 %s - - 2 4 %d" % (rfc9001.DESTINATION.hex(), rfc9001.CLIENT_HEADER[0]))
        self.assertEqual(said[1:], lines(read_frames(rfc9001.CLIENT_PAYLOAD)) + ["end", "done"])
        said = check("open", rfc9001.SHORT_SECRET, b"0 %d" % rfc9001.SHORT_NUMBER, rfc9001.SHORT_PACKET)
        self.assertEqual(said, ["packet 4 1 - - - %d 3 %d" % (rfc9001.SHORT_NUMBER, rfc9001.SHORT_HEADER[0]), "ping", "end", "done"])
        # The server's own, which it would open only with the client's keys.
        said = check("open", b"", b"0 0", rfc9001.SERVER_PACKET)
        self.assertRegex(said[0], r"^packet 0 1 - f067a5502a4262b5 - \d+ \d \d+ refused$")
        self.assertEqual(said[1:], ["done"])

    def test_the_packets_of_rfc_9001_are_written(self):
        said = check("seal", b"", b"0 1 2", b"", bytes.fromhex("f067a5502a4262b5"), rfc9001.SERVER_PAYLOAD, rfc9001.DESTINATION)
        self.assertEqual(said, [rfc9001.SERVER_PACKET.hex()])
        said = check("seal", rfc9001.SHORT_SECRET, b"4 %d 3" % rfc9001.SHORT_NUMBER, b"", b"", b"\x01", b"0")
        self.assertEqual(said, [rfc9001.SHORT_PACKET.hex()])
        self.assertEqual(check("retry", rfc9001.DESTINATION, rfc9001.RETRY[:-16]), [rfc9001.RETRY[-16:].hex()])
        self.assertEqual(check("retry", bytes(21), b"x", bytes(20), bytes(161), bytes(20), bytes(160), b"", b""),
                         ["refused", "refused", retry_tag(bytes(20), bytes(160)).hex(), retry_tag(b"", b"").hex()])

    def test_packets_there_and_back(self):
        # Packets the test client writes are opened, and packets written
        # here are what the test client writes for the same payload.
        rng = random.Random(54)
        opened, sealed, expected_open, expected_seal = [], [], [], []
        for _ in range(400):
            first = rng.random() < 0.4
            secret = b"" if first else rng.randbytes(32)
            original = rng.randbytes(rng.randrange(8, 21))
            destination = original if first else rng.randbytes(rng.randrange(0, 21))
            source = rng.randbytes(rng.randrange(0, 21))
            token = rng.randbytes(rng.choice([0, 0, 16, 100])) if first else b""
            keys = initial_keys(original) if first else (Protection(secret), Protection(secret))
            datagram, said = b"", []
            largest = rng.randrange(1 << rng.choice([4, 12, 20, 40]))
            for _ in range(rng.randrange(1, 4)):
                size = rng.randrange(1, 5)
                whole = largest + 1 + rng.randrange(1 << 8 * size - 2)
                payload = some_payload(rng)
                payload += bytes(max(0, 4 - size - len(payload)))
                kind = INITIAL if first else rng.choice([HANDSHAKE, ONE])
                last = kind == ONE
                if last:
                    header = short_header(destination, size, rng.randrange(2))
                else:
                    header = long_header(kind, destination, source, len(payload) + 16, size, token)
                datagram += keys[0].protect(header, whole, size, payload)
                unmasked = header[0]
                said += ["packet %d 1 %s %s %s %d %d %d" % (kind, field(destination), "-" if last else field(source),
                                                          field(token), whole, size, unmasked)]
                said += lines(read_frames(payload)) + ["end"]
                if last:
                    break
            opened += [secret, b"%d %d" % (len(destination), largest + 1), datagram]
            expected_open.append(said)
            # The same the other way, which a server writes with no token.
            size, whole, payload = rng.randrange(1, 5), rng.randrange(1 << 40), some_payload(rng)
            payload += bytes(max(0, 4 - size - len(payload)))
            kind = INITIAL if first else rng.choice([HANDSHAKE, ONE])
            phase = rng.randrange(2)
            if kind == ONE:
                header = short_header(destination, size, phase)
            else:
                header = long_header(kind, destination, source, len(payload) + 16, size)
            sealed += [secret, b"%d %d %d" % (kind, whole, size), destination, source, payload, original if first else b"%d" % phase]
            expected_seal.append(keys[1].protect(header, whole, size, payload).hex())
        self.assertEqual(groups(check("open", *opened), "done"), expected_open)
        self.assertEqual(check("seal", *sealed), expected_seal)

    def test_damaged_packets_are_refused_and_never_more(self):
        rng = random.Random(55)
        inputs, whole = [], []
        for _ in range(int(os.environ.get("QUICFUZZ_PACKETS", "3000"))):
            first = rng.random() < 0.5
            secret = b"" if first else rng.randbytes(32)
            destination = rng.randbytes(rng.randrange(8, 21))
            keys = initial_keys(destination)[0] if first else Protection(secret)
            payload = some_payload(rng) + bytes(4)
            if first or rng.random() < 0.5:
                header = long_header(INITIAL if first else HANDSHAKE, destination, rng.randbytes(rng.randrange(0, 21)),
                                     len(payload) + 16, 2, rng.randbytes(rng.choice([0, 20])) if first else b"")
            else:
                header = short_header(destination)
            datagram = keys.protect(header, 7, 2, payload)
            if rng.random() < 0.3:
                datagram += keys.protect(header, 8, 2, payload)
            changed = damaged(rng, datagram)
            inputs += [secret, b"%d 0" % len(destination), changed]
            whole.append(changed == datagram)
        found = groups(check("open", *inputs), "done")
        self.assertEqual(len(found), len(whole))
        for same, said in zip(whole, found):
            # Whatever is read from a packet that was changed is read
            # after its tag was checked, and so only from what is whole.
            for line in said:
                self.assertRegex(line, r"^(packet .*|no packet|end|[a-z_]+( [0-9a-f-]+)*( ecn)?)$")
            if same:
                self.assertFalse([line for line in said if line.endswith("refused") or line == "no packet"])
        self.assertLess(sum(whole), len(whole) // 20)

    def test_headers_of_every_kind(self):
        destination, source = b"12345678", b"abcd"
        long = bytes([0xc0]) + struct.pack(">I", 1) + bytes([8]) + destination + bytes([4]) + source
        cases = [
            ("another version", b"\xc0" + struct.pack(">I", 2) + bytes([8]) + destination + bytes([4]) + source + b"rest",
             ["packet 5 2 %s %s - 72657374" % (destination.hex(), source.hex())]),
            ("another version with longer IDs", b"\x80" + struct.pack(">I", 0xfaceb00c) + bytes([30]) + bytes(30) + bytes([40]) + bytes(40),
             ["packet 5 4207849484 %s %s - -" % (bytes(30).hex(), bytes(40).hex())]),
            ("a version negotiation", b"\x80" + bytes(4) + bytes([8]) + destination + bytes([4]) + source + struct.pack(">I", 1),
             ["packet 5 0 %s %s - 00000001" % (destination.hex(), source.hex())]),
            ("a retry", b"\xf0" + long[1:] + b"token" + bytes(16), ["packet 3 1 %s %s - %s" % (destination.hex(), source.hex(), (b"token" + bytes(16)).hex())]),
            ("a long header cut short", long[:6], ["no packet"]),
            ("a long header with no source", long[:14], ["no packet"]),
            ("a destination of 21 bytes", bytes([0xc0]) + struct.pack(">I", 1) + bytes([21]) + bytes(21) + bytes([0]) + b"\x00\x14" + bytes(20), ["no packet"]),
            ("a source of 21 bytes", bytes([0xc0]) + struct.pack(">I", 1) + bytes([0, 21]) + bytes(21) + b"\x00\x14" + bytes(20), ["no packet"]),
            ("a long header without the fixed bit", bytes([0x80]) + long[1:] + b"\x00\x14" + bytes(20), ["no packet"]),
            ("a short header without it", b"\x00" + bytes(40), ["no packet"]),
            ("a token longer than the packet", long + b"\x05abc", ["no packet"]),
            ("a length longer than the packet", long + b"\x00\x15" + bytes(20), ["no packet"]),
            ("a length cut short", long + b"\x00\x40", ["no packet"]),
            ("too short to sample", long + b"\x00\x13" + bytes(19), ["packet 0 1 %s %s - short" % (destination.hex(), source.hex())]),
            ("a short header too short for its ID", b"\x40" + bytes(7), ["no packet"]),
            ("a short header too short to sample", b"\x40" + bytes(8 + 19), ["packet 4 1 %s - - short" % bytes(8).hex()]),
            ("early data", bytes([0xd0]) + long[1:] + b"\x14" + bytes(20), ["packet 1 1 %s %s - refused" % (destination.hex(), source.hex())]),
            ("nothing", b"", []),
        ]
        inputs = [part for _, datagram, _ in cases for part in (b"", b"8 0", datagram)]
        for (name, _, expected), said in zip(cases, groups(check("open", *inputs), "done")):
            with self.subTest(name):
                # What a packet that is not opened seemed to say of its
                # number is nothing to go by.
                said = [re.sub(r"( \d+){3} refused$", " refused", line) for line in said]
                self.assertEqual(said, expected)

    def test_a_packet_after_one_that_is_not_opened_is_still_read(self):
        destination = bytes(range(8))
        client = initial_keys(destination)[0]
        other = Protection(bytes(32))
        payload = PING + bytes(20)
        header = long_header(HANDSHAKE, destination, b"", len(payload) + 16)
        first = long_header(INITIAL, destination, b"", len(payload) + 16)
        datagram = other.protect(header, 0, 2, payload) + client.protect(first, 1, 2, payload)
        said = check("open", b"", b"8 0", datagram)
        self.assertRegex(said[0], r"^packet 2 1 %s - -( \d+){3} refused$" % destination.hex())
        self.assertEqual(said[1:], ["packet 0 1 %s - - 1 2 193" % destination.hex(), "ping", "padding 20", "end", "done"])

    def test_transport_parameters(self):
        rng = random.Random(56)
        defaults = [0, 65527, 0, 0, 0, 0, 0, 0, 3, 25, 0, 2]
        order = [quiclib.IDLE_TIMEOUT, quiclib.MAX_PAYLOAD, quiclib.MAX_DATA, quiclib.MAX_STREAM_DATA_LOCAL,
                 quiclib.MAX_STREAM_DATA_REMOTE, quiclib.MAX_STREAM_DATA_UNI, quiclib.MAX_STREAMS_BIDI, quiclib.MAX_STREAMS_UNI,
                 quiclib.ACK_DELAY_EXPONENT, quiclib.MAX_ACK_DELAY, quiclib.NO_MIGRATION, quiclib.CONNECTION_ID_LIMIT]
        limits = {quiclib.MAX_PAYLOAD: (1200, 1 << 62), quiclib.MAX_STREAMS_BIDI: (0, (1 << 60) + 1),
                  quiclib.MAX_STREAMS_UNI: (0, (1 << 60) + 1), quiclib.ACK_DELAY_EXPONENT: (0, 21),
                  quiclib.MAX_ACK_DELAY: (0, 1 << 14), quiclib.CONNECTION_ID_LIMIT: (2, 1 << 62)}
        cases, expected = [], []
        for _ in range(1500):
            values, given, source = list(defaults), [], None
            for index in rng.sample(range(12), rng.randrange(0, 13)):
                kind = order[index]
                if kind == quiclib.NO_MIGRATION:
                    values[index] = 1
                    given.append((kind, None))
                else:
                    low, high = limits.get(kind, (0, 1 << 62))
                    values[index] = rng.choice([low, high - 1, rng.randrange(low, high), rng.randrange(low, min(high, low + 70000))])
                    given.append((kind, values[index]))
            if rng.random() < 0.7:
                source = rng.randbytes(rng.randrange(0, 21))
                given.append((quiclib.INITIAL_SOURCE, source))
            # And some this version has no meaning for, which are ignored.
            for _ in range(rng.randrange(0, 3)):
                given.append((rng.choice([17, 0x20, 27 + 31 * rng.randrange(1, 1000), 0x2ab2, (1 << 62) - 1]), rng.randbytes(rng.randrange(0, 20))))
            rng.shuffle(given)
            cases.append(parameters(given))
            expected.append("params " + " ".join(str(value) for value in values) + " " + ("none" if source is None else field(source)))
        self.assertEqual(check("params", *cases), expected)
        self.assertEqual(check("params", b""), ["params " + " ".join(str(value) for value in defaults) + " none"])

    def test_transport_parameters_no_client_may_send(self):
        def one(kind, value):
            return varint(kind) + varint(len(value)) + value

        cases = {
            "the first destination, which a server names": one(0, b"12345678"),
            "a reset token": one(2, bytes(16)),
            "a preferred address": one(13, bytes(41)),
            "the source of a retry": one(16, b"1234"),
            "an idle timeout given twice": one(1, b"\x05") + one(1, b"\x05"),
            "the source given twice": one(15, b"a") + one(15, b"a"),
            "a datagram limit of 1199": one(3, varint(1199)),
            "a delay exponent of 21": one(10, b"\x15"),
            "a delay of 16384 ms": one(11, varint(16384)),
            "one connection ID": one(14, b"\x01"),
            "none": one(14, b"\x00"),
            "too many streams": one(8, varint((1 << 60) + 1)),
            "too many one-way streams": one(9, varint((1 << 60) + 1)),
            "a source of 21 bytes": one(15, bytes(21)),
            "no migration with a value": one(12, b"\x00"),
            "a number with bytes after it": one(4, b"\x05\x00"),
            "a number cut short": one(4, b"\x40"),
            "a number of no bytes": one(4, b""),
            "a value longer than what is left": varint(4) + varint(3) + b"\x05",
            "a length cut short": varint(4) + b"\x40",
            "an identifier cut short": b"\x40",
            "an unknown one cut short": varint(0x1234) + varint(9) + b"abc",
        }
        for name, said in zip(cases, check("params", *cases.values())):
            with self.subTest(name):
                self.assertEqual(said, "refused")
        # Each alone and whole is taken.
        self.assertEqual(check("params", one(1, b"\x05"), one(4, b"\x05"), one(14, b"\x02"), one(0x1234, b"abc"))[0].split()[1], "5")

    def test_damaged_transport_parameters_are_refused_or_read(self):
        rng = random.Random(57)
        cases = []
        for _ in range(20000):
            given = [(kind, rng.randrange(1 << rng.choice([6, 14, 30]))) for kind in rng.sample([1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 14], 5)]
            cases.append(damaged(rng, parameters(given + [(15, rng.randbytes(8)), (12, None)])))
        found = check("params", *cases)
        self.assertEqual(len(found), len(cases))
        for said in found:
            self.assertRegex(said, r"^(refused|params( \d+){12} (none|-|[0-9a-f]+))$")
        self.assertGreater(found.count("refused"), len(cases) // 4)
        self.assertLess(found.count("refused"), len(cases) - len(cases) // 20)

    @staticmethod
    def model(numbers):
        """What the crate's set of received packets should say after
        each."""
        ranges, floor, largest_at, said = [], 0, 0, []
        for value in numbers:
            if value < floor or any(low <= value <= high for low, high in ranges):
                said.append("seen")
                continue
            if not ranges or value > ranges[0][1]:
                largest_at = value
            held = sorted({member for low, high in ranges for member in range(low, high + 1)} | {value}, reverse=True)
            ranges = []
            for member in held:
                if ranges and ranges[-1][0] == member + 1:
                    ranges[-1][0] = member
                else:
                    ranges.append([member, member])
            if len(ranges) > 16:
                floor = max(floor, ranges.pop()[1] + 1)
            if not ranges:
                said.append("nothing")
                continue
            gapped = len(ranges) > 1 or ranges[0][0] > floor
            said.append("%s %s %d %d" % ("gapped" if gapped else "whole", ack([tuple(pair) for pair in ranges]).hex(),
                                         ranges[0][1] + 1, largest_at))
        return said

    def test_what_is_acknowledged(self):
        rng = random.Random(58)
        cases = [list(range(30)), [5, 3, 1, 4, 2, 0, 0, 9], list(range(0, 80, 2)), list(range(80, 0, -2)),
                 [0, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 22, 24, 26, 28, 30, 32, 1, 34, 0, 100, 3, 33]]
        for _ in range(300):
            span = rng.choice([8, 40, 200])
            cases.append([rng.randrange(span) for _ in range(rng.randrange(1, 60))])
        for _ in range(100):
            # Mostly in order, with some lost and some late.
            at, numbers = rng.randrange(1 << rng.choice([4, 20, 40])), []
            for _ in range(rng.randrange(1, 80)):
                at += rng.choice([1, 1, 1, 1, 2, 3, 20])
                numbers.append(at if rng.random() < 0.9 else max(0, at - rng.randrange(1, 30)))
            cases.append(numbers)
        found = groups(check("acks", *[" ".join(map(str, numbers)).encode() for numbers in cases]))
        for numbers, said in zip(cases, found):
            self.assertEqual(said, self.model(numbers), numbers)

    def test_what_a_stream_sent_is_all_acknowledged_in_the_end(self):
        # A stream remembers only so many runs of bytes that were lost or
        # acknowledged out of order. Whatever it forgets, every byte goes
        # until the peer has said it has it, and none that the peer has
        # said so of, below the base, goes again.
        rng = random.Random(77)
        # Every other frame of a long flight is lost, then some come late.
        cases = [[60000] + [0, 1100] * 50 + [step for at in range(50) for step in (1 + at % 2, 0)][:60] + [1, 3] * 12 + [3, 0] * 200]
        for _ in range(150):
            script = [rng.randrange(1, 150000)]
            for _ in range(rng.randrange(10, 700)):
                step = rng.choice([0, 0, 0, 1, 1, 2])
                script += [step, rng.randrange(1, 1400) if step == 0 else rng.choice([0, 0, rng.randrange(1000)])]
            cases.append(script + [3, 0] * 400)
        found = groups(check("sends", *[" ".join(map(str, script)).encode() for script in cases]))
        self.assertEqual(len(found), len(cases))
        for script, said in zip(cases, found):
            size, base, whole = script[0], 0, 0
            have = bytearray(size)
            for line in said:
                words = line.split()
                if words[0] == "idle":
                    continue
                offset, length = int(words[1]), int(words[2])
                self.assertTrue(0 < length and offset + length <= size, (line, script))
                if words[0] == "wrote":
                    self.assertGreaterEqual(offset, base, (line, script))
                elif words[0] == "acked":
                    have[offset:offset + length] = b"\x01" * length
                    while whole < size and have[whole]:
                        whole += 1
                    self.assertGreaterEqual(int(words[3]), base, (line, script))
                    base = int(words[3])
                    self.assertLessEqual(base, whole, (line, script))
            self.assertEqual(base, size, script)

    def test_what_this_server_writes(self):
        said = dict(line.split(" ", 1) for line in check("written"))
        frames = read_frames(bytes.fromhex(said["frames"]))
        self.assertEqual(frames, [
            ("ping",), ("handshake_done",), ("crypto", 70000, b"hello"), ("stream", 4, 0, b"abc", False),
            ("stream", 1073741824, 16384, b"de", True), ("max_data", 1 << 40), ("max_stream_data", 8, 65536),
            ("max_streams", 100, False), ("max_streams", 3, True), ("reset_stream", 12, 0x10c, 77), ("stop_sending", 16, 0x10d),
            ("path_response", b"12345678"), ("retire_connection_id", 9), ("connection_close", 0x0a, 6, b"", False),
            ("connection_close", 0x101, None, b"", True)])
        # The sizes it reckons with before it writes are the sizes written.
        self.assertEqual(said["heads"], "%d %d %d" % (len(crypto(70000, b"hello")) - 5, len(stream(4, b"abc")) - 3 + 1,
                                                    len(stream(1073741824, b"de", 16384)) - 2 + 1))
        found = read_parameters(bytes.fromhex(said["params"]))
        self.assertEqual(found, {
            quiclib.ORIGINAL_DESTINATION: rfc9001.DESTINATION, quiclib.INITIAL_SOURCE: b"server-1", quiclib.RETRY_SOURCE: b"again",
            quiclib.IDLE_TIMEOUT: varint(30000), quiclib.MAX_PAYLOAD: varint(1472), quiclib.MAX_DATA: varint(1048576),
            quiclib.MAX_STREAM_DATA_REMOTE: varint(65536), quiclib.MAX_STREAM_DATA_UNI: varint(1024),
            quiclib.MAX_STREAMS_BIDI: varint(100), quiclib.MAX_STREAMS_UNI: varint(3), quiclib.NO_MIGRATION: b""})
        reader = Connection(1)
        self.addCleanup(reader.close)
        packet, _ = reader.unprotect(bytes.fromhex(said["negotiate"]), 0)
        self.assertEqual((packet.level, packet.destination, packet.source, packet.versions), ("negotiation", b"client", b"to-the-server", (1,)))
        retry = bytes.fromhex(said["retry"])
        packet, _ = reader.unprotect(retry, 0)
        self.assertEqual((packet.level, packet.destination, packet.source, packet.token), (RETRY, b"client", b"server-2", b"a token"))
        self.assertEqual(retry[0] & 0xf0, 0xf0)
        self.assertEqual(packet.tag, retry_tag(rfc9001.DESTINATION, retry[:-16]))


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


def pattern(count):
    """What `quiccheck serve` sends when asked for `count` bytes."""
    return bytes(at % 251 for at in range(count))


def merged(numbers):
    """Packet numbers as the ranges an ACK frame names, lowest first."""
    found = []
    for number in sorted(set(numbers)):
        if found and found[-1][1] == number - 1:
            found[-1] = (found[-1][0], number)
        else:
            found.append((number, number))
    return found


class Chatter:
    """A client that says what a client may say, in no order at all: new
    streams, bytes in their turn, before it and again, streams given up
    both ways, limits, true acknowledgments, and frames that only tell."""

    def __init__(self, rng, client, streams):
        self.rng, self.client = rng, client
        self.limit = streams
        # For each stream of two ways: how far its bytes go in order, how
        # far they go at all, where it ends if that is said, whether it is
        # given up.
        self.streams = {}
        self.one_way = {}
        self.said = []

    def heard(self):
        """Takes note of what the server allows."""
        for frame in self.client.frames:
            if frame[1] == "max_streams" and not frame[3]:
                self.limit = max(self.limit, frame[2])
        del self.client.frames[:]

    def frame(self):
        found = self.some()
        self.said.append(found)
        return found

    def some(self):
        rng = self.rng
        choice = rng.randrange(16)
        live = [number for number, state in self.streams.items() if state[2] is None and not state[3]]
        if choice < 2 and len(self.streams) < self.limit:
            number = 4 * len(self.streams)
            data = rng.choice([b"send %d\n" % rng.randrange(30000), b"count\n" + rng.randbytes(rng.randrange(300)),
                               rng.randbytes(rng.randrange(300))])
            ends = rng.random() < 0.5
            self.streams[number] = [len(data), len(data), len(data) if ends else None, False]
            return stream(number, data, 0, ends)
        if choice < 5 and live:
            # More, in its turn. It may end the stream if nothing was
            # sent past it.
            number = rng.choice(live)
            state = self.streams[number]
            data = rng.randbytes(rng.randrange(200))
            start, state[0] = state[0], state[0] + len(data)
            ends = state[0] >= state[1] and rng.random() < 0.3
            state[1] = max(state[1], state[0])
            if ends:
                state[2] = state[0]
            return stream(number, data, start, ends)
        if choice == 5 and live:
            # Before its turn.
            number = rng.choice(live)
            state = self.streams[number]
            start = state[0] + rng.randrange(1, 400)
            data = rng.randbytes(rng.randrange(1, 200))
            state[1] = max(state[1], start + len(data))
            return stream(number, data, start)
        if choice == 6 and self.streams:
            # Again.
            number = rng.choice(list(self.streams))
            state = self.streams[number]
            if state[3]:
                return PING
            start = rng.randrange(state[0] + 1)
            end = rng.randrange(start, state[0] + 1)
            return stream(number, bytes(end - start), start, end == state[2])
        if choice == 7 and self.streams:
            number = rng.choice(list(self.streams))
            state = self.streams[number]
            if state[2] is None:
                state[2] = state[1] + rng.randrange(100)
            state[3] = True
            return reset_stream(number, rng.randrange(1000), state[2])
        if choice == 8 and self.streams:
            return stop_sending(rng.choice(list(self.streams)), rng.randrange(1000))
        if choice == 9 and self.streams:
            return max_stream_data(rng.choice(list(self.streams)), rng.randrange(1 << 24))
        if choice == 10:
            return max_data(rng.randrange(1 << 26))
        if choice == 11:
            got = sorted(set(self.client.received[2]))
            got = rng.sample(got, rng.randrange(1, len(got) + 1))
            return ack(merged(got)[-20:])
        if choice == 12:
            number = rng.choice([2, 6, 10])
            sent = self.one_way.get(number, 0)
            data = rng.randbytes(rng.randrange(0, 20)) if sent < 900 else b""
            self.one_way[number] = sent + len(data)
            return stream(number, data, sent)
        if choice == 13:
            return rng.choice([b"\x14\x10", b"\x15\x00\x10", b"\x16\x10", b"\x17\x03", max_streams(rng.randrange(200), True),
                               max_streams(rng.randrange(200))])
        return rng.choice([PING, padding(rng.randrange(1, 30)), quiclib.path_challenge(rng.randbytes(8))])


# What `quiccheck serve` is told after its mode, and what it takes them
# for if it is not.
NUMBERS = (("bytes", 20), ("window", 1 << 20), ("stream_window", 65536), ("streams", 100), ("idle", 30000), ("packets", 256),
           ("handshake", 10000))


class Serving:
    """One connection of the server's, with no socket and with a clock
    that only moves when the test waits: `quiccheck serve`. What is said
    of time is exact, and nothing sleeps. For test cases to be made of."""

    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.mkdtemp(prefix="ratgnix-quic-")
        cls.certificate, cls.key, cls.public = make_identity(cls.directory)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.directory, ignore_errors=True)

    def command(self, mode, numbers):
        unknown = set(numbers) - set(name for name, _ in NUMBERS)
        assert not unknown, unknown
        return [QUICCHECK, "serve", self.certificate, self.key, mode] + [str(numbers.get(name, usual)) for name, usual in NUMBERS]

    def serve(self, mode="echo", lose=None, client=None, **numbers):
        """A server and a client that has not yet said anything."""
        pipe = Pipe(self.command(mode, numbers), lose)
        self.addCleanup(pipe.close)
        return pipe, Connection(pipe, **(client or {}))

    def open(self, mode="echo", lose=None, client=None, own=None, **numbers):
        """A server and a client past their handshake. `own` is what is
        other than usual in the client's transport parameters."""
        pipe, client = self.serve(mode, lose, client, **numbers)
        client.handshake(self.public, own=self.own(client, **(own or {})))
        return pipe, client

    @staticmethod
    def own(client, **changed):
        """The transport parameters a client sends, with some changed."""
        found = {quiclib.INITIAL_SOURCE: client.source, quiclib.MAX_DATA: 1 << 24, quiclib.MAX_STREAM_DATA_LOCAL: 1 << 20,
                 quiclib.MAX_STREAM_DATA_REMOTE: 1 << 20, quiclib.MAX_STREAM_DATA_UNI: 1 << 20, quiclib.MAX_STREAMS_BIDI: 16,
                 quiclib.MAX_STREAMS_UNI: 16, quiclib.IDLE_TIMEOUT: 30000, quiclib.CONNECTION_ID_LIMIT: 2}
        for name, value in changed.items():
            if value is None:
                found.pop(getattr(quiclib, name), None)
            else:
                found[getattr(quiclib, name)] = value
        return list(found.items())

    @staticmethod
    def drain(client):
        """Takes in everything the server has to say for now."""
        while True:
            try:
                client.receive()
            except socket.timeout:
                return

    def closed(self, client):
        """How the server closes the connection."""
        for _ in range(50):
            try:
                client.receive()
            except Closed as found:
                return found
            except socket.timeout:
                break
        self.fail("the server did not close the connection")

    def ended(self, pipe):
        """The line the server wrote when the connection ended."""
        found = [line for line in pipe.events if line.startswith("ended")]
        self.assertEqual(len(found), 1, pipe.events)
        return found[0]

    def deliver(self, client, number, data, piece=1000):
        """Sends a stream's bytes the way a real client does: again, for
        as long as the server has not acknowledged them."""
        waiting = {}

        def send(at, part):
            waiting[client.next[2]] = (at, part)
            client.send(ONE, stream(number, part, at, at + len(part) >= len(data)))

        for at in range(0, max(len(data), 1), piece):
            send(at, data[at:at + piece])
        for _ in range(400):
            self.drain(client)
            left = sorted(found for sent, found in waiting.items() if sent not in client.acked[2])
            waiting.clear()
            if not left:
                return
            for at, part in left:
                send(at, part)
        self.fail("the server never took the stream")


@unittest.skipUnless(OPENSSL, "openssl is not installed")
class Served(Serving, unittest.TestCase):
    # The handshake.

    def test_a_handshake_and_streams(self):
        pipe, client = self.open()
        self.assertEqual(client.protocol, b"h3")
        self.assertEqual(pipe.events, ["hello name=example.test", "answered", "opened"])
        # What the server says of itself, and nothing a server need not say.
        peer = client.peer
        self.assertEqual(peer[quiclib.ORIGINAL_DESTINATION], client.original)
        self.assertEqual(peer[quiclib.INITIAL_SOURCE], client.destination)
        self.assertEqual(len(client.destination), 8)
        self.assertEqual({kind: number_of(peer, kind) for kind in peer if kind not in (0, 15, 12)},
                         {quiclib.IDLE_TIMEOUT: 30000, quiclib.MAX_PAYLOAD: 1472, quiclib.MAX_DATA: 1 << 20,
                          quiclib.MAX_STREAM_DATA_REMOTE: 65536, quiclib.MAX_STREAM_DATA_UNI: 1024, quiclib.MAX_STREAMS_BIDI: 100,
                          quiclib.MAX_STREAMS_UNI: 3})
        self.assertEqual(peer[quiclib.NO_MIGRATION], b"")
        # Its whole flight is one datagram, filled as its first must be.
        self.assertEqual(pipe.sizes[0], 1200)
        self.assertEqual([packet.level for packet in client.packets[:3]], [INITIAL, HANDSHAKE, ONE])
        self.assertEqual(pipe.now, Pipe.START)
        client.stream_send(0, b"hello there")
        client.stream_send(4, b"send 100000\n")
        client.stream_send(8, b"count\n" + bytes(range(256)) * 200)
        client.send(ONE, stream(12, b"", fin=True))
        client.until(lambda: all(client.complete(number) for number in (0, 4, 8, 12)))
        self.assertEqual(client.streams[0], b"hello there")
        self.assertEqual(client.streams[4], pattern(100000))
        self.assertEqual(client.streams[8], b"51200 %d\n" % (sum(range(256)) * 200))
        self.assertEqual(client.streams.get(12, b""), b"")
        self.assertLessEqual(max(pipe.sizes), 1200)
        # Nothing it sent had to be sent twice, and no time had to pass.
        self.assertEqual(pipe.now, Pipe.START)
        self.assertEqual(pipe.events[3:], [])

    def test_a_hello_in_pieces_that_come_in_any_order(self):
        rng = random.Random(11)
        for round in range(6):
            pipe, client = self.serve()
            hello = client.hello(extra=[(21, bytes(rng.randrange(0, 6000)))])
            cuts = sorted(rng.sample(range(1, len(hello)), rng.randrange(1, 9)))
            pieces = [(start, hello[start:end]) for start, end in zip([0] + cuts, cuts + [len(hello)])]
            # Some of them twice, and some that lie over others.
            pieces += [rng.choice(pieces) for _ in range(rng.randrange(3))]
            for _ in range(rng.randrange(3)):
                start = rng.randrange(len(hello))
                pieces.append((start, hello[start:start + rng.randrange(1, 900)]))
            rng.shuffle(pieces)
            for start, piece in pieces:
                while piece:
                    client.send(INITIAL, crypto(start, piece[:1100]))
                    start, piece = start + 1100, piece[1100:]
            client.crypto_sent[INITIAL], sent = len(hello), client.next[0]
            client.finish(self.public)
            client.stream_send(0, b"round %d" % round)
            client.until(lambda: client.complete(0))
            self.assertEqual(client.streams[0], b"round %d" % round)
            # Every packet that brought a piece was acknowledged.
            self.assertLessEqual(set(range(sent)), client.acked[0])
            pipe.close()

    def test_bytes_of_a_hello_that_come_again_change_nothing(self):
        # First packets are under keys that anyone who sees them can make,
        # so the same place in the hello may come twice with other bytes.
        # What came first stays, and the handshake is the client's own.
        pipe, client = self.serve()
        hello = client.hello()
        cut = len(hello) // 2
        client.send(INITIAL, crypto(0, hello[:cut]))
        client.send(INITIAL, crypto(8, bytes(cut - 8)))
        client.send(INITIAL, crypto(cut - 20, bytes(20) + hello[cut:]))
        client.crypto_sent[INITIAL] = len(hello)
        client.finish(self.public)
        client.stream_send(0, b"still here")
        client.until(lambda: client.complete(0))
        self.assertEqual(client.streams[0], b"still here")
        self.assertEqual(pipe.events, ["hello name=example.test", "answered", "opened"])

    def test_hellos_this_server_refuses(self):
        def share(client):
            return ((0x1d, client.tls.share),)

        def built(client, **options):
            options.setdefault("alpn", (b"h3",))
            options.setdefault("shares", share(client))
            return {"found": tlslib.extensions(last=[(0x39, parameters(self.own(client)))], **options)}

        cases = [
            ("another protocol", lambda client: {"alpn": (b"h2",)}, 0x100 + 120),
            ("no protocol", lambda client: {"alpn": ()}, 0x100 + 120),
            ("no transport parameters", lambda client: {"found": tlslib.extensions(shares=share(client), alpn=(b"h3",))}, 0x100 + 109),
            ("an older TLS", lambda client: built(client, versions=(0x0303,)), 0x100 + 70),
            ("a suite this server has not", lambda client: {"suites": (0x1301,)}, 0x100 + 40),
            ("no group this server has", lambda client: built(client, groups=(0x17,), shares=((0x17, bytes(65)),)), 0x100 + 40),
            ("a session to resume", lambda client: {"session": bytes(32)}, quiclib.PROTOCOL_VIOLATION),
            ("a parameter only a server sends", lambda client: {"own": self.own(client, ORIGINAL_DESTINATION=b"12345678")},
             quiclib.TRANSPORT_PARAMETER_ERROR),
            ("a token to reset with", lambda client: {"own": self.own(client, RESET_TOKEN=bytes(16))}, quiclib.TRANSPORT_PARAMETER_ERROR),
            ("another connection ID than its packets'", lambda client: {"own": self.own(client, INITIAL_SOURCE=b"87654321")},
             quiclib.TRANSPORT_PARAMETER_ERROR),
            ("no connection ID", lambda client: {"own": self.own(client, INITIAL_SOURCE=None)}, quiclib.TRANSPORT_PARAMETER_ERROR),
            ("datagrams too small", lambda client: {"own": self.own(client, MAX_PAYLOAD=1199)}, quiclib.TRANSPORT_PARAMETER_ERROR),
            ("a delay it can't mean", lambda client: {"own": self.own(client, ACK_DELAY_EXPONENT=21)}, quiclib.TRANSPORT_PARAMETER_ERROR),
            ("too many streams", lambda client: {"own": self.own(client, MAX_STREAMS_BIDI=(1 << 60) + 1)},
             quiclib.TRANSPORT_PARAMETER_ERROR),
        ]
        for name, options, error in cases:
            with self.subTest(name):
                pipe, client = self.serve()
                client.send_crypto(INITIAL, client.hello(**options(client)))
                found = self.closed(client)
                self.assertEqual((found.error, found.application), (error, False), found)
                self.assertIn("gone", pipe.events)
                self.assertNotIn("opened", pipe.events)
                # It said so once, and is done.
                self.assertEqual(len(pipe.queue), 0)
                client.send(INITIAL, PING)
                self.assertEqual(pipe.events[-1], "dead")

    def test_what_is_not_a_hello(self):
        cases = [
            ("past what is kept", crypto(8190, bytes(10)), quiclib.CRYPTO_BUFFER_EXCEEDED),
            ("longer than is kept", crypto(0, b"\x01\x00\x20\x01"), quiclib.CRYPTO_BUFFER_EXCEEDED),
            ("another message", crypto(0, b"\x02\x00\x00\x04abcd"), 0x100 + 10),
            ("a stream", stream(0, b"too early"), quiclib.PROTOCOL_VIOLATION),
            ("the handshake is done", HANDSHAKE_DONE, quiclib.PROTOCOL_VIOLATION),
            ("no frame", b"", quiclib.PROTOCOL_VIOLATION),
            ("a frame there is not", b"\x21", quiclib.FRAME_ENCODING_ERROR),
            ("an acknowledgment of nothing", ack([(0, 0)]), quiclib.PROTOCOL_VIOLATION),
            ("the application's close", connection_close(1, application=True), quiclib.PROTOCOL_VIOLATION),
        ]
        for name, frames, error in cases:
            with self.subTest(name):
                pipe, client = self.serve()
                if frames:
                    client.send(INITIAL, frames)
                else:
                    client.send_datagram(client.packet(INITIAL, b"", size=4) + bytes(1160))
                found = self.closed(client)
                self.assertEqual((found.error, found.application), (error, False), found)

    def test_a_client_asked_for_another_hello(self):
        def hello(client, shares):
            message = tlslib.client_hello(tlslib.extensions(shares=shares, groups=(0x17, 0x1d), alpn=(b"h3",),
                                                            last=[(0x39, parameters(self.own(client)))]))
            client.tls.transcript += message
            return message

        # A client that offers no key the server can use is told which to
        # offer, in the same packets as a hello's answer.
        pipe, client = self.serve()
        client.send_crypto(INITIAL, hello(client, ()))
        self.assertFalse(client.tls.read_server_hello())
        self.assertEqual(client.tls.server_extensions, {43: b"\x03\x04", 51: b"\x00\x1d"})
        self.assertEqual(pipe.events, [])
        client.send_crypto(INITIAL, hello(client, ((0x1d, client.tls.share),)))
        client.finish(self.public)
        client.stream_send(0, b"second try")
        client.until(lambda: client.complete(0))
        self.assertEqual(client.streams[0], b"second try")
        # Once.
        pipe, client = self.serve()
        client.send_crypto(INITIAL, hello(client, ()))
        self.assertFalse(client.tls.read_server_hello())
        client.send_crypto(INITIAL, hello(client, ()))
        self.assertEqual(self.closed(client).error, 0x100 + 47)

    def test_a_hello_after_the_hello(self):
        pipe, client = self.serve()
        hello = client.hello()
        client.send_crypto(INITIAL, hello)
        # The same again changes nothing, and more is an error.
        client.send(INITIAL, crypto(0, hello))
        client.send(INITIAL, crypto(3, hello[3:40]))
        self.assertNotIn("gone", pipe.events)
        client.send(INITIAL, crypto(len(hello), b"\x01\x00\x00\x00"))
        self.assertEqual(self.closed(client).error, 0x100 + 10)

    def test_a_client_that_is_not_yet_known_is_sent_little(self):
        pipe, client = self.serve()
        client.auto_ack = False
        client.send_crypto(INITIAL, client.hello())
        # It hears nothing more. It asks again, but all it ever sends is
        # three times what came, and then it gives the handshake up.
        while pipe.wake():
            pass
        self.assertEqual(pipe.sizes, [1200, 1200, 1200])
        self.assertEqual(pipe.events[-2:], ["ended error=0 by_peer=1 application=0", "gone"])
        self.assertEqual(pipe.now, Pipe.START + 10000)

    def test_a_client_that_says_more_is_sent_more(self):
        pipe, client = self.serve()
        client.auto_ack = False
        client.send_crypto(INITIAL, client.hello())
        for _ in range(4):
            pipe.wake(3000)
        self.assertEqual(pipe.sizes, [1200, 1200, 1200])
        # Whatever the client sends lets the server send three times that.
        client.send(INITIAL, PING)
        self.assertGreater(len(pipe.sizes), 3)
        self.assertLessEqual(sum(pipe.sizes), 2 * 3 * 1200)
        client.auto_ack = True
        client.finish(self.public)
        client.stream_send(0, b"after all")
        client.until(lambda: client.complete(0))
        self.assertEqual(client.streams[0], b"after all")

    def test_first_packets_in_small_datagrams_are_not_read(self):
        pipe, client = self.serve()
        hello = client.hello()
        client.send(INITIAL, crypto(0, hello[:100]))
        client.send(INITIAL, crypto(100, hello[100:]), pad=0)
        self.drain(client)
        self.assertEqual(pipe.events, [])
        self.assertEqual(client.acked[0], {0})

    def test_a_version_this_server_does_not_speak(self):
        pipe, client = self.serve(client={"version": 0x1a2a3a4a})
        client.send(INITIAL, crypto(0, client.hello()), pad=0)
        self.assertEqual(len(pipe.queue), 0)
        client.send(INITIAL, crypto(0, client.hello()))
        (packet,) = client.receive()
        self.assertEqual(packet.level, "negotiation")
        self.assertEqual((packet.destination, packet.source), (client.source, client.original))
        self.assertIn(1, packet.versions)
        self.assertEqual(pipe.events, [])

    def test_a_client_sent_away_for_a_token(self):
        pipe, client = self.serve("retry")
        pipe.address(b"\x7f\x00\x00\x01\x12\x34")
        hello = client.hello()
        client.send(INITIAL, crypto(0, hello))
        (packet,) = client.receive()
        self.assertEqual(packet.level, RETRY)
        self.assertEqual(packet.destination, client.source)
        self.assertEqual(packet.tag, retry_tag(client.original, packet.raw[:-16]))
        self.assertEqual((pipe.events, len(pipe.queue)), (["retry"], 0))
        self.assertLess(pipe.sizes[0], 100)
        first, token = client.original, packet.token
        client.destination = client.retry_source = packet.source
        client.write[INITIAL], client.read[INITIAL] = initial_keys(client.destination)

        def again(token, **options):
            client.token = token
            client.send(INITIAL, crypto(0, hello), **options)
            return pipe.events[-1]

        # A token is good for one client at one address, for a while, and
        # only as it was made.
        self.assertEqual(again(token[:-1] + bytes([token[-1] ^ 1])), "bad token")
        self.assertEqual(again(token[:3] + bytes([token[3] ^ 1]) + token[4:]), "bad token")
        self.assertEqual(again(token[:-1]), "bad token")
        self.assertEqual(again(token + b"\x00"), "bad token")
        self.assertEqual(again(token, destination=bytes(8)), "bad token")
        pipe.address(b"\x7f\x00\x00\x01\x12\x35")
        self.assertEqual(again(token), "bad token")
        pipe.address(b"\x7f\x00\x00\x01\x12\x34")
        pipe.wait(5001)
        self.assertEqual(again(token), "bad token")
        self.assertEqual(len(pipe.queue), 0)
        # Without one it is sent away again, and with that one it is heard.
        client.token = b""
        client.send(INITIAL, crypto(0, hello), destination=first)
        (packet,) = client.receive()
        self.assertEqual(packet.level, RETRY)
        self.assertNotEqual(packet.token, token)
        client.destination, client.token, client.retry_source = packet.source, packet.token, packet.source
        client.write[INITIAL], client.read[INITIAL] = initial_keys(client.destination)
        client.send(INITIAL, crypto(0, hello))
        client.crypto_sent[INITIAL] = len(hello)
        client.finish(self.public)
        self.assertEqual(client.peer[quiclib.ORIGINAL_DESTINATION], first)
        self.assertEqual(client.peer[quiclib.RETRY_SOURCE], packet.source)
        # The server's own ID is another than the one that sent the
        # client away, and the client has taken it for the one to write to.
        self.assertEqual(client.peer[quiclib.INITIAL_SOURCE], client.destination)
        self.assertNotEqual(client.destination, packet.source)
        client.stream_send(0, b"here now")
        client.until(lambda: client.complete(0))
        self.assertEqual(client.streams[0], b"here now")

    # Loss.

    def test_what_is_lost_comes_again(self):
        for seed in range(int(os.environ.get("QUICFUZZ_LOSSES", "8"))):
            with self.subTest(seed=seed):
                rng = random.Random(seed)
                state = {"open": False, "lost": False}

                def lose(way, data):
                    if rng.random() >= 0.25:
                        return False
                    if state["open"]:
                        return rng.choice([True, "twice", "late"])
                    # This client sends its part of the handshake once,
                    # so that must come, and so must enough of the little
                    # a server may send before it has heard twice.
                    if way == "out" and not state["lost"]:
                        state["lost"] = True
                        return True
                    return "twice" if way == "in" else rng.choice(["twice", "late"])

                pipe, client = self.serve(lose=lose, idle=600000, handshake=600000)
                pipe.patience = 120000
                client.handshake(self.public, own=self.own(client, IDLE_TIMEOUT=600000))
                state["open"] = True
                sizes = [rng.randrange(1, 40000) for _ in range(3)]
                self.deliver(client, 0, b"send %d\n" % sizes[0])
                self.deliver(client, 4, b"count\n" + pattern(sizes[1]))
                self.deliver(client, 8, pattern(sizes[2]))
                for _ in range(400):
                    if all(client.complete(number) for number in (0, 4, 8)):
                        break
                    self.drain(client)
                    # An acknowledgment that was lost is sent again.
                    client.unacknowledged[2] = True
                    client.acknowledge()
                self.assertEqual(client.streams[0], pattern(sizes[0]))
                self.assertEqual(client.streams[4], b"%d %d\n" % (sizes[1], sum(pattern(sizes[1]))))
                self.assertEqual(client.streams[8], pattern(sizes[2]))
                self.assertNotIn("gone", pipe.events)
                pipe.close()

    def test_more_gaps_than_are_remembered(self):
        # Every other packet of a long flight is lost, and the client says
        # so in one acknowledgment: more gaps than a stream keeps count
        # of. What it cannot remember it sends again, all of it.
        state = {"lose": False, "seen": 0}

        def lose(way, data):
            if way != "out" or not state["lose"] or len(data) < 1000:
                return False
            state["seen"] += 1
            return state["seen"] % 2 == 1

        pipe, client = self.open(lose=lose)
        # First a window wide enough for many packets at once.
        client.stream_send(0, b"send 300000\n")
        client.until(lambda: client.complete(0))
        self.drain(client)
        client.auto_ack = False
        pipe.patience = 0
        state["lose"] = True
        client.stream_send(4, b"send 60000\n")
        self.drain(client)
        self.assertGreaterEqual(state["seen"], 40)
        state["lose"] = False
        pipe.patience = Pipe.patience
        client.auto_ack = True
        client.unacknowledged[2] = True
        client.acknowledge()
        client.until(lambda: client.complete(4))
        self.assertEqual(client.streams[4], pattern(60000))
        self.assertNotIn("gone", pipe.events)

    def test_when_what_is_lost_comes_again(self):
        lost = []

        def lose(way, data):
            return way == "out" and pipe.taken in lost

        # The server's first flight: it asks again once it has waited as
        # long as an answer could take, of which it knows nothing yet.
        pipe, client = self.serve(lose=lose)
        lost.append(1)
        client.handshake(self.public)
        self.assertEqual(pipe.now, Pipe.START + 333 + 4 * 166)
        self.assertEqual(pipe.sizes[:2], [1200, 1200])
        # A packet in the middle: the ones after it show that it is lost,
        # and no time need pass.
        before = pipe.now
        lost.append(pipe.taken + 4)
        client.stream_send(0, b"send 30000\n")
        client.until(lambda: client.complete(0))
        self.assertEqual(client.streams[0], pattern(30000))
        self.assertLessEqual(pipe.now - before, 2)
        # The last packet: nothing after it shows anything, so the server
        # asks, as soon as an acknowledgment is overdue.
        self.drain(client)
        before = pipe.now
        lost.append(pipe.taken + 1)
        client.stream_send(4, b"tail")
        self.assertEqual(len(pipe.queue), 0)
        client.until(lambda: client.complete(4))
        self.assertEqual(client.streams[4], b"tail")
        self.assertTrue(25 <= pipe.now - before <= 60, pipe.now - before)

    def test_how_much_goes_unacknowledged(self):
        pipe, client = self.open()
        self.drain(client)
        client.auto_ack = False
        before = len(pipe.sizes)
        client.stream_send(0, b"send 300000\n")
        # Ten datagrams, and then it waits to hear of them.
        self.assertEqual(pipe.sizes[before:], [1200] * 10)
        # When it has waited long enough it asks, with two packets, and
        # then with two more after twice as long.
        start = pipe.now
        pipe.wake()
        first = pipe.now - start
        self.assertEqual(len(pipe.sizes) - before, 12)
        pipe.wake()
        self.assertEqual(len(pipe.sizes) - before, 14)
        self.assertGreater(min(pipe.sizes[before:]), 1100)
        self.assertEqual(pipe.now - start, 3 * first)
        # A client that answers is sent more and more at a time: as many
        # packets as the server has room to remember, less the few it
        # keeps back. (One stream alone has only so much to send again.)
        client.auto_ack = True
        streams = range(0, 32, 4)
        for number in streams[1:]:
            client.stream_send(number, b"send 300000\n")
        most = 0
        for _ in range(100000):
            if all(client.complete(number) for number in streams):
                break
            try:
                client.receive()
            except socket.timeout:
                pass
            most = max(most, sum(len(data) > 100 for data in pipe.queue))
        for number in streams:
            self.assertEqual(client.streams[number], pattern(300000))
        self.assertEqual(most, 256 - 32)

    def test_few_packets_at_a_time(self):
        # With room to remember sixteen packets it sends no more than
        # that before it hears of them, however fast the path is.
        pipe, client = self.open(packets=16)
        client.stream_send(0, b"send 300000\n")
        client.stream_send(4, b"count\n" + bytes(40000))
        most = 0
        for _ in range(100000):
            if client.complete(0) and client.complete(4):
                break
            try:
                client.receive()
            except socket.timeout:
                pass
            most = max(most, sum(len(data) > 100 for data in pipe.queue))
        self.assertEqual(client.streams[0], pattern(300000))
        self.assertEqual(client.streams[4], b"40000 0\n")
        self.assertEqual(most, 12)

    def test_nothing_that_was_not_kept_is_acknowledged(self):
        pipe, client = self.open()
        ahead = client.next[2]
        client.send(ONE, stream(0, b"world", 6, True))
        client.send(ONE, PING)
        self.drain(client)
        # The bytes came before the ones they follow and were not kept, so
        # the packet that brought them is as good as lost.
        self.assertNotIn(ahead, client.acked[2])
        self.assertIn(ahead + 1, client.acked[2])
        client.send(ONE, stream(0, b"hello "))
        client.send(ONE, stream(0, b"world", 6, True))
        client.until(lambda: client.complete(0))
        self.assertEqual(client.streams[0], b"hello world")
        self.drain(client)
        self.assertNotIn(ahead, client.acked[2])
        self.assertLessEqual({ahead + 2, ahead + 3}, client.acked[2])
        # So with a frame about a stream that the server has not seen.
        about = client.next[2]
        client.send(ONE, max_stream_data(4, 1 << 21))
        client.send(ONE, stop_sending(8, 7))
        client.send(ONE, PING)
        self.drain(client)
        self.assertEqual(client.acked[2] & {about, about + 1, about + 2}, {about + 2})
        # A packet of two frames is one packet: what was kept of it is kept,
        # and all of it comes again.
        both = client.next[2]
        client.send(ONE, stream(12, b"count\nabc") + stream(16, b"late", 5, True))
        client.send(ONE, PING)
        self.drain(client)
        self.assertEqual(client.acked[2] & {both, both + 1}, {both + 1})
        client.send(ONE, stream(12, b"count\nabc") + stream(16, b"early"))
        client.send(ONE, stream(12, b"de", 9, True) + stream(16, b"late", 5, True))
        client.until(lambda: client.complete(12) and client.complete(16))
        self.assertEqual((client.streams[12], client.streams[16]), (b"5 %d\n" % sum(b"abcde"), b"earlylate"))
        # The same with the frame that could not be kept first: the one
        # behind it is kept all the same, and need not come again.
        both = client.next[2]
        client.send(ONE, stream(24, b"late", 5, True) + stream(20, b"count\nabc"))
        client.send(ONE, PING)
        self.drain(client)
        self.assertEqual(client.acked[2] & {both, both + 1}, {both + 1})
        client.send(ONE, stream(20, b"de", 9, True) + stream(24, b"early"))
        client.send(ONE, stream(24, b"late", 5, True))
        client.until(lambda: client.complete(20) and client.complete(24))
        self.assertEqual((client.streams[20], client.streams[24]), (b"5 %d\n" % sum(b"abcde"), b"earlylate"))

    # Limits.

    def test_what_comes_is_within_the_windows(self):
        cases = [
            ("a stream's", {"stream_window": 4096}, [stream(0, bytes(1000), 0), stream(0, bytes(1000), 3500)]),
            ("a stream's, by one byte", {"stream_window": 4096}, [stream(0, bytes(1), 4096)]),
            ("a stream's, by its end", {"stream_window": 4096}, [stream(0, b"", 4097, True)]),
            ("the connection's", {"window": 4096}, [stream(0, bytes(1000), 0), stream(0, bytes(1000), 3500)]),
            ("the connection's, over streams", {"window": 4096}, [stream(4 * at, bytes(1000), 100) for at in range(5)]),
            ("the connection's, by a reset", {"window": 4096}, [reset_stream(0, 0, 4097)]),
            ("a stream of one way", {}, [stream(2, bytes(1025))]),
        ]
        for name, numbers, frames in cases:
            with self.subTest(name):
                pipe, client = self.open(**numbers)
                for frame in frames:
                    client.send(ONE, frame)
                self.assertEqual(self.closed(client).error, quiclib.FLOW_CONTROL_ERROR)
        # Up to the windows is taken.
        pipe, client = self.open(window=4096, stream_window=4096)
        client.send(ONE, stream(0, b"count\n" + bytes(1000) + bytes(3090)))
        self.drain(client)
        self.assertNotIn("gone", pipe.events)

    def test_the_windows_move_as_bytes_are_taken(self):
        pipe, client = self.open(window=8192, stream_window=4096)
        data = b"count\n" + pattern(200000)
        limits = {"stream": 4096, "all": 8192}
        sent = 0
        for _ in range(100000):
            if client.complete(0):
                break
            for frame in client.frames:
                if frame[1] == "max_stream_data" and frame[2] == 0:
                    limits["stream"] = max(limits["stream"], frame[3])
                elif frame[1] == "max_data":
                    limits["all"] = max(limits["all"], frame[2])
            del client.frames[:]
            # The server never takes more than a window past what it has.
            self.assertLessEqual(limits["stream"], sent + 4096)
            self.assertLessEqual(limits["all"], sent + 8192)
            allowed = min(limits["stream"], limits["all"], len(data))
            if sent < allowed:
                part = data[sent:min(allowed, sent + 1000)]
                client.send(ONE, stream(0, part, sent, sent + len(part) == len(data)))
                sent += len(part)
            else:
                self.assertLess(sent, len(data) + 1)
                try:
                    client.receive()
                except socket.timeout:
                    pass
        self.assertEqual(client.streams[0], b"200000 %d\n" % sum(pattern(200000)))

    def test_a_stream_ends_where_it_said(self):
        cases = [
            ("bytes after the end", [stream(0, b"abc", 0, True), stream(0, b"d", 3)]),
            ("another end", [stream(0, b"abc", 0, True), stream(0, b"ab", 0, True)]),
            ("an end before what came", [stream(0, b"abcdef"), stream(0, b"abc", 0, True)]),
            ("a reset before what came", [stream(0, b"abcdef"), reset_stream(0, 0, 3)]),
            ("a reset to another size", [stream(0, b"abc", 0, True), reset_stream(0, 0, 4)]),
            ("two resets", [reset_stream(0, 0, 4), reset_stream(0, 0, 5)]),
        ]
        for name, frames in cases:
            with self.subTest(name):
                pipe, client = self.open()
                for frame in frames:
                    client.send(ONE, frame)
                self.assertEqual(self.closed(client).error, quiclib.FINAL_SIZE_ERROR)

    def test_what_goes_is_within_the_client_s_windows(self):
        # All streams together.
        pipe, client = self.open(own={"MAX_DATA": 5000})
        client.stream_send(0, b"send 20000\n")
        client.stream_send(4, b"send 20000\n")
        self.drain(client)
        self.assertEqual(len(client.streams.get(0, b"")) + len(client.streams.get(4, b"")), 5000)
        client.send(ONE, max_data(4000))
        client.send(ONE, max_data(12000))
        self.drain(client)
        self.assertEqual(len(client.streams[0]) + len(client.streams[4]), 12000)
        client.send(ONE, max_data(1 << 30))
        client.until(lambda: client.complete(0) and client.complete(4))
        self.assertEqual((client.streams[0], client.streams[4]), (pattern(20000), pattern(20000)))
        # One stream.
        pipe, client = self.open(own={"MAX_STREAM_DATA_LOCAL": 3000})
        client.stream_send(0, b"send 20000\n")
        client.stream_send(4, b"send 2000\n")
        self.drain(client)
        self.assertEqual((len(client.streams[0]), client.complete(4)), (3000, True))
        client.send(ONE, max_stream_data(0, 2000))
        client.send(ONE, max_stream_data(0, 3001))
        self.drain(client)
        self.assertEqual(len(client.streams[0]), 3001)
        client.send(ONE, max_stream_data(0, 20000))
        client.until(lambda: client.complete(0))
        self.assertEqual(client.streams[0], pattern(20000))

    def test_how_many_streams(self):
        pipe, client = self.open(streams=4)
        client.send(ONE, stream(16, b"one too many", 0, True))
        self.assertEqual(self.closed(client).error, quiclib.STREAM_LIMIT_ERROR)
        # Streams that are over make room for as many more.
        pipe, client = self.open(streams=4)
        for number in (12, 4, 8):
            client.stream_send(number, b"stream %d" % number)
        client.until(lambda: all(client.complete(number) for number in (4, 8, 12)))
        self.drain(client)
        self.assertEqual([frame[2:] for frame in client.frames if frame[1] == "max_streams"], [(6, False)])
        client.stream_send(20, b"the sixth")
        client.send(ONE, stream(0, b"the first, at last", 0, True))
        client.until(lambda: client.complete(20) and client.complete(0))
        self.assertEqual((client.streams[0], client.streams[20]), (b"the first, at last", b"the sixth"))
        # A stream that is over stays over, whatever comes for it.
        client.send(ONE, stream(4, b"stream 4", 0, True))
        client.send(ONE, stream(4, b"str"))
        client.send(ONE, reset_stream(8, 0, 8))
        self.drain(client)
        self.assertNotIn("gone", pipe.events)
        limit = max(frame[2] for frame in client.frames if frame[1] == "max_streams")
        client.send(ONE, stream(4 * limit, b"one too many"))
        self.assertEqual(self.closed(client).error, quiclib.STREAM_LIMIT_ERROR)

    def test_streams_of_one_way(self):
        pipe, client = self.open("h3")
        for number in (2, 6, 10):
            client.send(ONE, stream(number, b"\x00\x04\x00"))
        client.send(ONE, max_stream_data(3, 1 << 20))
        client.send(ONE, stop_sending(3, 0x103))
        self.drain(client)
        self.assertNotIn("gone", pipe.events)
        self.assertEqual(client.streams[3], b"\x00\x04\x00")
        cases = [
            ("a fourth of the client's", stream(14, b"x"), quiclib.STREAM_LIMIT_ERROR),
            ("bytes on the server's", stream(3, b"x"), quiclib.STREAM_STATE_ERROR),
            ("a reset of the server's", reset_stream(3, 0, 0), quiclib.STREAM_STATE_ERROR),
            ("one the server has not opened", max_stream_data(7, 100), quiclib.STREAM_STATE_ERROR),
            ("a stream of two ways that the server would open", stream(1, b"x"), quiclib.STREAM_STATE_ERROR),
            ("a stop of the client's own", stop_sending(2, 0), quiclib.STREAM_STATE_ERROR),
            ("more room on the client's own", max_stream_data(6, 100), quiclib.STREAM_STATE_ERROR),
        ]
        for name, frame, error in cases:
            with self.subTest(name):
                pipe, client = self.open("h3")
                client.send(ONE, frame)
                self.assertEqual(self.closed(client).error, error)

    def test_streams_given_up(self):
        pipe, client = self.open()
        # The client gives up what it was sending: the server does too.
        client.send(ONE, stream(0, b"count\n" + bytes(100)))
        client.send(ONE, reset_stream(0, 77, 500))
        # And what it was being sent.
        client.stream_send(4, b"send 5000000\n")
        client.send(ONE, stop_sending(4, 99))
        self.drain(client)
        self.assertEqual(client.resets, {0: 77, 4: 99})
        self.assertIn("reset stream=0 error=77 size=500", pipe.events)
        self.assertIn("stop stream=4 error=99", pipe.events)
        self.assertLess(len(client.streams.get(4, b"")), 5000000)
        # Both count as over.
        client.stream_send(8, b"still here")
        client.until(lambda: client.complete(8))
        self.assertNotIn("gone", pipe.events)

    # Frames.

    def test_frames_that_end_the_connection(self):
        cases = [
            ("the handshake is done", HANDSHAKE_DONE, quiclib.PROTOCOL_VIOLATION),
            ("a token", b"\x07\x01x", quiclib.PROTOCOL_VIOLATION),
            ("an answer to no question", path_response(b"12345678"), quiclib.PROTOCOL_VIOLATION),
            ("more of the handshake", crypto(0, b"\x18\x00\x00\x01\x00"), 0x100 + 10),
            ("an acknowledgment of nothing", ack([(900, 900)]), quiclib.PROTOCOL_VIOLATION),
            ("a frame there is not", b"\x1f", quiclib.FRAME_ENCODING_ERROR),
            ("half a frame", b"\x06\x00", quiclib.FRAME_ENCODING_ERROR),
            ("more streams than there can be", max_streams((1 << 60) + 1), quiclib.FRAME_ENCODING_ERROR),
            ("this server's connection ID retired", retire_connection_id(0), quiclib.PROTOCOL_VIOLATION),
        ]
        for name, frames, error in cases:
            with self.subTest(name):
                pipe, client = self.open()
                client.send(ONE, frames)
                found = self.closed(client)
                self.assertEqual((found.error, found.application), (error, False), found)
                self.assertEqual(self.ended(pipe), "ended error=%d by_peer=0 application=0" % error)
        with self.subTest("bits no packet sets"):
            pipe, client = self.open()
            client.send(ONE, PING, bits=0x48)
            self.assertEqual(self.closed(client).error, quiclib.PROTOCOL_VIOLATION)
        with self.subTest("a packet of nothing"):
            pipe, client = self.open()
            client.send(ONE, b"", size=4)
            self.assertEqual(self.closed(client).error, quiclib.PROTOCOL_VIOLATION)
        with self.subTest("a connection ID from a client that has none"):
            pipe, client = self.open(client={"source": b""})
            client.send(ONE, new_connection_id(1, 0, b"abcdefgh"))
            self.assertEqual(self.closed(client).error, quiclib.PROTOCOL_VIOLATION)

    def test_frames_that_are_answered(self):
        pipe, client = self.open()
        self.drain(client)
        # A lone packet is acknowledged after a little while.
        before, sent = pipe.now, client.next[2]
        client.send(ONE, PING)
        self.assertEqual(len(pipe.queue), 0)
        self.drain(client)
        self.assertIn(sent, client.acked[2])
        self.assertEqual(pipe.now - before, 20)
        # A second packet is acknowledged at once.
        client.send(ONE, PING)
        client.send(ONE, PING)
        self.assertEqual(len(pipe.queue), 1)
        self.drain(client)
        # A question about the path is answered in a full datagram.
        client.send(ONE, quiclib.path_challenge(b"12345678"))
        self.drain(client)
        found = [packet for packet in client.packets if packet.frames and ("path_response", b"12345678") in packet.frames]
        self.assertEqual([packet.datagram for packet in found], [1200])
        # What a client only tells the server changes nothing.
        client.send(ONE, b"\x14\x10" + b"\x15\x00\x10" + b"\x16\x10" + b"\x17\x03" + max_streams(1, True) + max_streams(50))
        self.drain(client)
        self.assertEqual(pipe.events[3:], [])

    def test_the_client_s_other_connection_ids(self):
        pipe, client = self.open()
        self.drain(client)
        first, second, third = client.source, b"second!!", b"third!!!"
        # One more is kept, and used when the first is retired.
        client.send(ONE, new_connection_id(1, 0, second))
        client.send(ONE, new_connection_id(1, 0, second))
        self.drain(client)
        self.assertEqual([frame for frame in client.frames if frame[1] == "retire_connection_id"], [])
        client.source = second
        client.send(ONE, new_connection_id(2, 2, third))
        client.source = third
        self.drain(client)
        self.assertEqual(sorted(frame[2] for frame in client.frames if frame[1] == "retire_connection_id"), [0, 1])
        client.stream_send(0, b"to the third")
        client.until(lambda: client.complete(0))
        self.assertEqual(client.packets[-1].destination, third)
        # The same under another number is not the same.
        client.send(ONE, new_connection_id(3, 0, third))
        self.assertEqual(self.closed(client).error, quiclib.PROTOCOL_VIOLATION)
        # More than two at once is more than the server said it takes.
        pipe, client = self.open()
        for sequence in (1, 2):
            client.send(ONE, new_connection_id(sequence, 0, b"another%d" % sequence))
        self.assertEqual(self.closed(client).error, quiclib.CONNECTION_ID_LIMIT_ERROR)
        # A client may change them as often as it likes, one at a time.
        pipe, client = self.open()
        for sequence in range(1, 40):
            name = b"name %3d" % sequence
            client.send(ONE, new_connection_id(sequence, sequence, name))
            client.source = name
            client.stream_send(4 * sequence, b"to %d" % sequence)
            client.until(lambda: client.complete(4 * sequence))
            self.assertEqual(client.packets[-1].destination, name)
        self.assertNotIn("gone", pipe.events)

    def test_new_keys(self):
        pipe, client = self.open()
        for round in range(3):
            # The server has acknowledged a packet under these keys.
            client.stream_send(4 * round, b"round %d" % round)
            client.until(lambda: client.complete(4 * round))
            self.drain(client)
            phase = client.phase
            client.update_keys()
            self.assertNotEqual(client.phase, phase)
            client.send(ONE, PING)
            client.send(ONE, PING)
            sent = client.next[2] - 1
            self.drain(client)
            # It follows: its acknowledgment can be read.
            self.assertIn(sent, client.acked[2])
        client.stream_send(100, b"after three")
        client.until(lambda: client.complete(100))
        self.assertEqual(client.streams[100], b"after three")
        self.assertNotIn("gone", pipe.events)
        # New keys before it has acknowledged anything under the last are
        # more than a client may ask.
        client.update_keys()
        client.send(ONE, PING)
        client.update_keys()
        client.send(ONE, PING)
        self.assertEqual(self.ended(pipe), "ended error=%d by_peer=0 application=0" % quiclib.KEY_UPDATE_ERROR)

    def test_packets_under_wrong_keys_are_not_read(self):
        pipe, client = self.open()
        self.drain(client)
        wrong = Protection(bytes(32))
        sent = client.next[2]
        client.send(ONE, stream(0, b"not this", 0, True), keys=wrong)
        client.send(ONE, stream(0, b"nor this", 0, True), keys=wrong, phase=1)
        client.send(ONE, stream(0, b"but this", 0, True))
        client.until(lambda: client.complete(0))
        self.drain(client)
        self.assertEqual(client.streams[0], b"but this")
        self.assertEqual(client.acked[2] & {sent, sent + 1, sent + 2}, {sent + 2})
        # A packet again is not read again.
        again = client.packet(ONE, stream(4, b"once", 0, True))
        client.send_datagram(again)
        client.until(lambda: client.complete(4))
        self.drain(client)
        count = len(pipe.sizes)
        client.send_datagram(again)
        self.drain(client)
        self.assertEqual(len(pipe.sizes), count)

    # The end.

    def test_a_connection_the_client_closes(self):
        pipe, client = self.open()
        client.stream_send(0, b"send 3000000\n")
        client.receive()
        client.send(ONE, connection_close(0x100, application=True))
        self.assertEqual(pipe.events[3:], ["ended error=256 by_peer=1 application=1", "gone"])
        # Nothing more is said to it, whatever it says.
        count = len(pipe.sizes)
        client.send(ONE, PING)
        pipe.wait(60000)
        self.assertEqual(len(pipe.sizes), count)
        self.assertEqual(pipe.events[-1], "dead")

    def test_a_connection_that_idles(self):
        pipe, client = self.open()
        self.drain(client)
        pipe.wait(29000)
        client.stream_send(0, b"still here")
        client.until(lambda: client.complete(0))
        self.drain(client)
        count = len(pipe.sizes)
        pipe.wait(29999)
        self.assertEqual(pipe.events[3:], [])
        pipe.wait(1)
        # It goes without a word.
        self.assertEqual(pipe.events[3:], ["ended error=0 by_peer=1 application=0", "gone"])
        self.assertEqual(len(pipe.sizes), count)
        # The client's own word on how long counts if it is shorter.
        pipe, client = self.open(own={"IDLE_TIMEOUT": 4000})
        self.drain(client)
        pipe.wait(3999)
        self.assertNotIn("gone", pipe.events)
        pipe.wait(1)
        self.assertIn("gone", pipe.events)

    def test_a_connection_that_is_kept(self):
        def pings(client):
            return len([found for found in client.frames if found[1] == "ping"])

        def quiet(pipe, client, milliseconds):
            """Lets time pass, and no more of it than was said."""
            pipe.wait(milliseconds)
            pipe.patience = 0
            self.drain(client)
            pipe.patience = 2000

        # With work in hand, a quiet client is asked for a word at half
        # the idle time, and its answer keeps the connection.
        pipe, client = self.open("busy")
        self.drain(client)
        for round in range(6):
            before = pings(client)
            quiet(pipe, client, 14999)
            self.assertEqual(pings(client), before, round)
            quiet(pipe, client, 1)
            self.assertEqual(pings(client), before + 1, round)
        self.assertEqual(pipe.events[3:], [])
        # A client that does not answer is asked again as what was lost
        # is, and is given up when the time is up.
        client.auto_ack = False
        quiet(pipe, client, 29999)
        self.assertEqual(pipe.events[3:], [])
        quiet(pipe, client, 1)
        self.assertEqual(pipe.events[3:], ["ended error=0 by_peer=1 application=0", "gone"])
        # With none in hand it is not asked.
        pipe, client = self.open()
        self.drain(client)
        quiet(pipe, client, 29000)
        self.assertEqual(pings(client), 0)

    # Whatever comes.

    def test_frames_of_any_kind_do_no_harm(self):
        rng = random.Random(int(os.environ.get("QUICFUZZ_SEED", "5")))
        ended, lived, faultless = set(), [], 0
        for round in range(int(os.environ.get("QUICFUZZ_CONNECTIONS", "30"))):
            streams = rng.choice([4, 100])
            pipe, client = self.open(rng.choice(["echo", "h3"]), streams=streams)
            # Most of what this client says is what a client may say. One
            # round in three says nothing else, and must not be closed.
            chatter = Chatter(rng, client, streams)
            fault = rng.choice([0, 0.02, 0.05])
            faults = sent = 0
            try:
                for _ in range(rng.randrange(20, 200)):
                    if rng.random() < fault:
                        faults += 1
                        frames = rng.choice([lambda: some_payload(rng), lambda: damaged(rng, some_payload(rng)),
                                             lambda: self.unlikely(rng)])()
                    else:
                        frames = b"".join(chatter.frame() for _ in range(rng.randrange(1, 5)))
                    client.send(ONE, frames)
                    sent += 1
                    if rng.random() < 0.3:
                        client.receive()
                        chatter.heard()
                    if rng.random() < 0.05:
                        pipe.wait(rng.choice([1, 20, 300]))
                self.drain(client)
            except Closed as found:
                self.assertFalse(found.application)
                ended.add(found.error)
            except socket.timeout:
                pass
            lived.append(sent)
            if not faults:
                faultless += 1
                self.assertNotIn("gone", pipe.events, chatter.said[-12:])
            # Whatever it made of them, it is still there to be asked.
            pipe.wait(1)
            pipe.wait(100000)
            self.assertIn("gone", pipe.events)
            pipe.close()
        self.assertLessEqual(ended, {quiclib.FLOW_CONTROL_ERROR, quiclib.STREAM_LIMIT_ERROR, quiclib.STREAM_STATE_ERROR,
                                     quiclib.FINAL_SIZE_ERROR, quiclib.FRAME_ENCODING_ERROR, quiclib.PROTOCOL_VIOLATION,
                                     quiclib.CONNECTION_ID_LIMIT_ERROR, 0x100 + 10})
        # The connections lived long enough to get somewhere.
        self.assertGreater(sum(lived) / len(lived), 30, lived)
        self.assertGreater(faultless, 0)

    @staticmethod
    def unlikely(rng):
        """A frame that is well made and that few connections outlive."""
        number = rng.choice([0, 4, 2, 6, 3, 1, 400, 14])
        return rng.choice([
            lambda: stream(number, rng.randbytes(rng.randrange(0, 300)), rng.randrange(70000), rng.random() < 0.4),
            lambda: reset_stream(number, rng.randrange(1000), rng.randrange(600)),
            lambda: stop_sending(number, rng.randrange(1000)),
            lambda: max_stream_data(number, rng.randrange(1 << 20)),
            lambda: ack([(0, rng.randrange(1 << 20))]),
        ])()

    def test_acknowledgments_of_any_kind(self):
        rng = random.Random(int(os.environ.get("QUICFUZZ_SEED", "8")))

        def some(got):
            """Some of the packets that came, as an ACK frame."""
            choice = rng.random()
            if choice < 0.5:
                got = rng.sample(got, rng.randrange(1, len(got) + 1))
            elif choice < 0.7:
                got = got[-rng.randrange(1, 7):]
            elif choice < 0.9:
                got = got[:rng.randrange(1, len(got) + 1)]
            return ack(merged(got)[-rng.randrange(1, 40):], rng.randrange(1 << rng.choice([0, 10, 30])))

        for round in range(int(os.environ.get("QUICFUZZ_ACKS", "6"))):
            # Acknowledgments that are true, of any part of what came, in
            # any order and as often as you like: everything still comes.
            pipe, client = self.open(own={"MAX_STREAM_DATA_LOCAL": 1 << 24}, packets=rng.choice([16, 64, 256]))
            client.auto_ack = False
            sizes = [rng.randrange(1, 300000), rng.randrange(1, 60000)]
            client.stream_send(0, b"send %d\n" % sizes[0])
            client.stream_send(4, b"send %d\n" % sizes[1])
            for _ in range(200000):
                if client.complete(0) and client.complete(4):
                    break
                try:
                    for _ in range(rng.randrange(1, 9)):
                        client.receive()
                except socket.timeout:
                    pass
                client.send(ONE, some(sorted(set(client.received[2]))))
                if rng.random() < 0.02:
                    pipe.wait(rng.choice([1, 30, 500]))
            self.assertEqual((client.streams[0], client.streams[4]), (pattern(sizes[0]), pattern(sizes[1])))
            self.assertNotIn("gone", pipe.events)
            pipe.close()
            # Acknowledgments that may not be true, of packets that are
            # still on their way or were never sent. Nothing can be said
            # of what then arrives, but the server is no worse for it.
            pipe, client = self.open(own={"MAX_STREAM_DATA_LOCAL": 1 << 24})
            client.auto_ack = False
            client.stream_send(0, b"send 300000\n")
            try:
                for _ in range(rng.randrange(1, 60)):
                    if rng.random() < 0.7:
                        client.receive()
                    top = max(client.received[2]) + rng.randrange(0, len(pipe.queue) + 2)
                    client.send(ONE, some(list(range(rng.randrange(0, top + 1), top + 1))))
                self.drain(client)
            except Closed as found:
                self.assertEqual((found.error, found.application), (quiclib.PROTOCOL_VIOLATION, False))
            except socket.timeout:
                pass
            pipe.wait(100000)
            self.assertIn("gone", pipe.events)
            pipe.close()

    def test_acknowledgments_during_the_handshake(self):
        rng = random.Random(int(os.environ.get("QUICFUZZ_SEED", "9")))
        for round in range(int(os.environ.get("QUICFUZZ_ACKS", "6")) * 3):
            first = rng.random() < 0.5

            def lose(way, data):
                return way == "out" and pipe.taken == 1 and first

            def noise(level):
                got = sorted(set(client.received[quiclib.SPACE[level]]))
                for _ in range(rng.randrange(0, 5)):
                    part = rng.sample(got, rng.randrange(1, len(got) + 1)) if got else []
                    frames = ack(merged(part)) if part else b""
                    client.send(level, frames + rng.choice([b"", PING, padding(3)]))

            pipe, client = self.serve(lose=lose)
            client.auto_ack = False
            client.send_crypto(INITIAL, client.hello())
            for _ in range(rng.randrange(0, 3)):
                pipe.wake(3000)
            client.receive()
            noise(INITIAL)
            client.auto_ack = rng.random() < 0.5
            client.finish(self.public, before=lambda: noise(HANDSHAKE))
            client.auto_ack = True
            client.stream_send(0, b"round %d" % round)
            client.until(lambda: client.complete(0))
            self.assertEqual(client.streams[0], b"round %d" % round)
            self.assertEqual(pipe.events, ["hello name=example.test", "answered", "opened"])
            pipe.close()

    def test_first_packets_of_any_kind_do_no_harm(self):
        rng = random.Random(int(os.environ.get("QUICFUZZ_SEED", "6")))
        for round in range(int(os.environ.get("QUICFUZZ_HELLOS", "60"))):
            pipe, client = self.serve()
            hello = client.hello(extra=[(21, bytes(rng.randrange(0, 3000)))])
            if rng.random() < 0.5:
                hello = damaged(rng, hello)
            try:
                for _ in range(rng.randrange(1, 12)):
                    choice = rng.random()
                    if choice < 0.6:
                        start = rng.randrange(len(hello) + 1)
                        frames = crypto(start, hello[start:start + rng.randrange(1, 1100)])
                    elif choice < 0.7:
                        frames = crypto(rng.randrange(20000), rng.randbytes(rng.randrange(0, 200)))
                    elif choice < 0.8:
                        frames = crypto(0, hello[:1100])
                    elif choice < 0.9:
                        frames = some_payload(rng)[:1100]
                    else:
                        frames = PING + ack([(0, 0)])
                    client.send(INITIAL, frames)
                    if rng.random() < 0.3:
                        client.receive()
                self.drain(client)
            except Closed as found:
                self.assertFalse(found.application)
            except (socket.timeout, AssertionError) as found:
                # The client's own reading of an answer to nonsense.
                self.assertNotIn("the server ended", str(found))
            pipe.wait(1)
            pipe.wait(100000)
            self.assertIn(pipe.events[-1], ("gone", "dead", "stray", "no packet"), pipe.events)
            pipe.close()

    def test_datagrams_of_any_kind_do_no_harm(self):
        rng = random.Random(int(os.environ.get("QUICFUZZ_SEED", "7")))
        count = int(os.environ.get("QUICFUZZ_DATAGRAMS", "3000"))
        # To a server that knows nobody, and to one with a connection.
        for known in (False, True):
            pipe, client = self.open() if known else self.serve()
            real = [client.packet(INITIAL, crypto(0, client.hello()), pad=900),
                    client.packet(ONE, stream(0, b"real"), number=7, keys=client.write.get(ONE, Protection(bytes(32)))),
                    client.packet(HANDSHAKE, PING, number=3, keys=Protection(bytes(32)))]
            for _ in range(count):
                choice = rng.random()
                if choice < 0.3:
                    data = rng.randbytes(rng.randrange(0, 1400))
                elif choice < 0.6:
                    data = damaged(rng, rng.choice(real))
                elif choice < 0.8:
                    # Something like a header, of every kind.
                    data = bytes([rng.randrange(256)]) + rng.choice([b"\x00\x00\x00\x01", b"\x00\x00\x00\x00", rng.randbytes(4)])
                    data += bytes([rng.choice([0, 8, 8, 20, 21, 255])]) + (client.destination if rng.random() < 0.5 else rng.randbytes(8))
                    data += rng.randbytes(rng.randrange(0, 1300))
                else:
                    data = rng.choice(real)[:rng.randrange(0, 60)] + rng.randbytes(rng.randrange(0, 1200))
                pipe.send(data)
                pipe.queue.clear()
            pipe.wait(1)
            if known:
                self.assertNotIn("gone", pipe.events)
                client.stream_send(4, b"none the worse")
                client.until(lambda: client.complete(4))
                self.assertEqual(client.streams[4], b"none the worse")

    # A client that is not this one.

    @unittest.skipUnless(shutil.which("curl") and b"HTTP3" in subprocess.run(["curl", "-V"], capture_output=True).stdout,
                         "needs a curl that speaks HTTP/3")
    def test_a_request_from_curl(self):
        for size in (0, 1, 300000):
            with self.subTest(size=size):
                relay = Relay(self.command("h3", {"bytes": size}))
                self.addCleanup(relay.close)
                relay.start()
                out = os.path.join(self.directory, "body")
                done = subprocess.run(["curl", "-sS", "--http3-only", "--cacert", self.certificate, "--resolve",
                                       "example.test:%d:127.0.0.1" % relay.port, "-o", out, "-w", "%{http_version} %{http_code}",
                                       "https://example.test:%d/" % relay.port], capture_output=True, timeout=30)
                self.assertEqual((done.returncode, done.stdout, done.stderr), (0, b"3 200", b""))
                with open(out, "rb") as body:
                    self.assertEqual(body.read(), pattern(size))
                time.sleep(0.1)
                self.assertIsNone(relay.failure)
                self.assertIn("opened", relay.pipe.events)


if __name__ == "__main__":
    unittest.main()
