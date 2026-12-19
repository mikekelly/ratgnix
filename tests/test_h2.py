"""The `h2` crate through tools/h2check: HPACK against the RFC's own examples
and against a second decoder, and the frames the proxy writes."""

import ipaddress
import random
import re
import struct
import subprocess
import unittest
from fractions import Fraction

import h2lib
from harness import H2CHECK


def unescape(text):
    return re.sub(rb"\\x([0-9a-f]{2})", lambda found: bytes([int(found.group(1), 16)]), text)


def run(mode, data):
    done = subprocess.run([H2CHECK, mode], input=data, capture_output=True)
    assert done.returncode == 0, (done.returncode, mode, data[:200])
    return done.stdout


def pairs(output):
    found = []
    for line in output.split(b"\n"):
        if line:
            key, _, value = line.partition(b"=")
            found.append((key.decode(), unescape(value)))
    return found


def decode_all(blocks):
    """What h2check makes of blocks decoded in turn with one table: for each
    its status, its fields, and the table afterwards, newest entry first."""
    packed = b"".join(struct.pack("<I", len(block)) + block for block in blocks)
    answers = run("hpack", packed).split(b"\n--\n")
    assert len(answers) == len(blocks) + 1, (len(answers), len(blocks))
    results = []
    for answer in answers[:-1]:
        facts = pairs(answer)
        status = int(facts[0][1])
        values = [value for _, value in facts]
        keys = [key for key, _ in facts]
        first_entry = keys.index("size")
        fields = list(zip(values[1:first_entry:2], values[2:first_entry:2]))
        table = list(zip(values[first_entry + 1 :: 2], values[first_entry + 2 :: 2]))
        results.append((status, fields, int(facts[first_entry][1]), table))
    return results


def expected(blocks):
    """The same from the decoder in h2lib."""
    table = h2lib.Table()
    results = []
    for block in blocks:
        try:
            fields = h2lib.decode(block, table)
            status = h2lib.DECODED
        except h2lib.Malformed:
            fields, status = [], h2lib.MALFORMED
        except h2lib.TooLarge:
            fields, status = [], h2lib.TOO_LARGE
        results.append((status, fields, table.size(), list(table.entries)))
        if status != h2lib.DECODED:
            # The connection ends there, and so does the comparison.
            break
    return results


class Tables(unittest.TestCase):
    """What RFC 7541 fixes about the generated tables."""

    def test_code_is_complete_and_canonical(self):
        lengths = h2lib.BITS
        self.assertEqual(sum(Fraction(1, 2**bits) for bits in lengths) + Fraction(1, 2**30), 1)
        code = 0
        last = min(lengths)
        for symbol in sorted(range(256), key=lambda symbol: (lengths[symbol], symbol)):
            code <<= lengths[symbol] - last
            last = lengths[symbol]
            self.assertEqual(h2lib.CODE[symbol], code, symbol)
            code += 1
        # What is left is the end-of-string symbol: thirty ones.
        self.assertEqual(code << (30 - last), (1 << 30) - 1)

    def test_static_table(self):
        self.assertEqual(len(h2lib.STATIC), 61)
        self.assertEqual(h2lib.STATIC[0], (b":authority", b""))
        self.assertEqual(h2lib.STATIC[1], (b":method", b"GET"))
        self.assertEqual(h2lib.STATIC[7], (b":status", b"200"))
        self.assertEqual(h2lib.STATIC[15], (b"accept-encoding", b"gzip, deflate"))
        self.assertEqual(h2lib.STATIC[31], (b"cookie", b""))
        self.assertEqual(h2lib.STATIC[60], (b"www-authenticate", b""))
        self.assertEqual(h2lib.STATIC[18], (b"accept", b""))
        self.assertEqual(h2lib.STATIC[27], (b"content-length", b""))
        self.assertEqual(h2lib.STATIC[53], (b"server", b""))


DATE = b"Mon, 21 Oct 2013 20:13:21 GMT"
LATER = b"Mon, 21 Oct 2013 20:13:22 GMT"
COOKIE = b"foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1"
REQUESTS = [
    ([(b":method", b"GET"), (b":scheme", b"http"), (b":path", b"/"), (b":authority", b"www.example.com")], 57),
    ([(b":method", b"GET"), (b":scheme", b"http"), (b":path", b"/"), (b":authority", b"www.example.com"), (b"cache-control", b"no-cache")], 110),
    ([(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/index.html"), (b":authority", b"www.example.com"), (b"custom-key", b"custom-value")], 164),
]
RESPONSES = [
    ([(b":status", b"302"), (b"cache-control", b"private"), (b"date", DATE), (b"location", b"https://www.example.com")], 222),
    ([(b":status", b"307"), (b"cache-control", b"private"), (b"date", DATE), (b"location", b"https://www.example.com")], 222),
    ([(b":status", b"200"), (b"cache-control", b"private"), (b"date", LATER), (b"location", b"https://www.example.com"), (b"content-encoding", b"gzip"), (b"set-cookie", COOKIE)], 215),
]
# The table in the response examples holds 256 bytes. Here a size update
# says so, where the RFC's example has a setting say it.
SMALL = "3fe101"


class Examples(unittest.TestCase):
    """Appendix C of RFC 7541."""

    def check(self, blocks, wanted):
        results = decode_all([bytes.fromhex(block) for block in blocks])
        self.assertEqual(results, expected([bytes.fromhex(block) for block in blocks]))
        for (status, fields, size, _), (wanted_fields, wanted_size) in zip(results, wanted):
            self.assertEqual(status, 0)
            self.assertEqual(fields, wanted_fields)
            self.assertEqual(size, wanted_size)

    def test_literals(self):
        results = decode_all([bytes.fromhex("400a637573746f6d2d6b65790d637573746f6d2d686561646572")])
        self.assertEqual(results, [(0, [(b"custom-key", b"custom-header")], 55, [(b"custom-key", b"custom-header")])])
        results = decode_all([bytes.fromhex("040c2f73616d706c652f70617468")])
        self.assertEqual(results, [(0, [(b":path", b"/sample/path")], 0, [])])
        results = decode_all([bytes.fromhex("100870617373776f726406736563726574")])
        self.assertEqual(results, [(0, [(b"password", b"secret")], 0, [])])
        self.assertEqual(decode_all([b"\x82"]), [(0, [(b":method", b"GET")], 0, [])])

    def test_requests(self):
        self.check(
            ["828684410f7777772e6578616d706c652e636f6d", "828684be58086e6f2d6361636865", "828785bf400a637573746f6d2d6b65790c637573746f6d2d76616c7565"],
            REQUESTS,
        )

    def test_requests_huffman(self):
        self.check(
            ["828684418cf1e3c2e5f23a6ba0ab90f4ff", "828684be5886a8eb10649cbf", "828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf"],
            REQUESTS,
        )

    def test_responses_with_eviction(self):
        self.check(
            [
                SMALL + "4803333032580770726976617465611d4d6f6e2c203231204f637420323031332032303a31333a323120474d546e1768747470733a2f2f7777772e6578616d706c652e636f6d",
                "4803333037c1c0bf",
                "88c1611d4d6f6e2c203231204f637420323031332032303a31333a323220474d54c05a04677a69707738666f6f3d4153444a4b48514b425a584f5157454f50495541585157454f49553b206d61782d6167653d333630303b2076657273696f6e3d31",
            ],
            RESPONSES,
        )

    def test_responses_huffman_with_eviction(self):
        self.check(
            [
                SMALL + "488264025885aec3771a4b6196d07abe941054d444a8200595040b8166e082a62d1bff6e919d29ad171863c78f0b97c8e9ae82ae43d3",
                "4883640effc1c0bf",
                "88c16196d07abe941054d444a8200595040b8166e084a62d1bffc05a839bd9ab77ad94e7821dd7f2e6c7b335dfdfcd5b3960d5af27087f3672c1ab270fb5291f9587316065c003ed4ee5b1063d5007",
            ],
            RESPONSES,
        )


def some_text(rng, limit):
    kind = rng.random()
    if kind < 0.1:
        return b""
    if kind < 0.8:
        return bytes(rng.choice(b"abcdefghijklmnopqrstuvwxyz0123456789-/=;. ") for _ in range(rng.randint(1, limit)))
    return bytes(rng.randrange(256) for _ in range(rng.randint(1, limit)))


def some_block(rng, table, big):
    """A valid block and what it does to `table`, which is the model."""
    out = b""
    if rng.random() < 0.08:
        for _ in range(rng.randint(1, 2)):
            limit = rng.choice([0, 31, 32, 100, 1000, 4095, 4096, rng.randint(0, 4096)])
            out += h2lib.integer(0x20, 5, limit)
            table.resize(limit)
    for _ in range(rng.randint(0, 12)):
        kind = rng.random()
        span = len(h2lib.STATIC) + len(table.entries)
        if kind < 0.35:
            index = rng.randint(1, span)
            out += h2lib.integer(0x80, 7, index)
            continue
        adds = kind < 0.75
        first, bits = (0x40, 6) if adds else rng.choice([(0x00, 4), (0x10, 4)])
        limit = rng.choice([4, 30, 200, 3000, 4200]) if big else rng.choice([4, 30, 200])
        if rng.random() < 0.5:
            index = rng.randint(1, span)
            name = table.get(index)[0]
            out += h2lib.integer(first, bits, index)
        else:
            name = some_text(rng, limit)
            out += h2lib.integer(first, bits, 0) + h2lib.string(name, rng.random() < 0.5)
        value = some_text(rng, limit)
        out += h2lib.string(value, rng.random() < 0.5)
        if adds:
            table.insert(name, value)
    return out


class Model(unittest.TestCase):
    """The proxy's decoder and h2lib's must agree on everything."""

    def compare(self, blocks):
        got = decode_all(blocks)
        want = expected(blocks)
        for index, wanted in enumerate(want):
            self.assertEqual(got[index], wanted, (index, blocks[index][:80]))
        return want

    def test_long_valid_sequences(self):
        rng = random.Random(7541)
        for big in (False, True):
            table = h2lib.Table()
            blocks = []
            while len(blocks) < 4000:
                # Blocks too large for a list end a sequence in the proxy,
                # so here the model drops them before they are sent.
                trial = h2lib.Table()
                trial.entries = list(table.entries)
                trial.limit = table.limit
                block = some_block(rng, trial, big)
                check = h2lib.Table()
                check.entries = list(table.entries)
                check.limit = table.limit
                try:
                    h2lib.decode(block, check)
                except h2lib.TooLarge:
                    continue
                table = trial
                blocks.append(block)
            results = self.compare(blocks)
            self.assertEqual(len(results), len(blocks))
            self.assertTrue(all(status == 0 for status, _, _, _ in results))
            self.assertEqual(results[-1][3], table.entries)

    def test_table_wraps_and_moves(self):
        # More than 128 entries pass through, and far more bytes than the
        # table's space holds, so its ring wraps and its bytes are moved.
        blocks = []
        for round in range(400):
            fields = b""
            for item in range(5):
                size = (round * 7 + item * 131) % 900
                fields += b"\x40" + h2lib.string(b"n%d-%d" % (round, item)) + h2lib.string(b"v" * size)
            blocks.append(fields + b"\xbe\xbf")
        empty = b"\x40\x00\x00" * 100
        blocks += [h2lib.integer(0x20, 5, 4096) + empty, empty[:180] + b"\xbe" * 3, b"\x40\x01a\x01b" * 100 + b"\xbe"]
        results = self.compare(blocks)
        self.assertEqual(len(results), len(blocks))
        self.assertTrue(all(status == 0 for status, _, _, _ in results))
        self.assertEqual(len(results[-2][3]), 128)

    def test_entry_larger_than_the_table_empties_it(self):
        blocks = [b"\x40\x01a\x01b", b"\x40\x01c" + h2lib.string(b"x" * 4096), b"\x82"]
        results = self.compare(blocks)
        self.assertEqual([status for status, _, _, _ in results], [0, 0, 0])
        self.assertEqual(results[1][3], [])

    def test_size_updates(self):
        grow = [b"\x40\x01a\x01b" * 3, b"\x20", b"\x82", b"\x3f\xe1\x1f\x40\x01c\x01d", b"\x3f\xe2\x1f"]
        results = self.compare(grow)
        self.assertEqual([status for status, _, _, _ in results], [0, 0, 0, 0, 1])
        self.assertEqual(results[1][3], [])
        self.assertEqual(self.compare([b"\x82\x20"])[0][0], 1)
        self.assertEqual(self.compare([b"\x20\x3f\xe1\x1f\x82"])[0][0], 0)

    def test_at_most_two_size_updates(self):
        self.assertEqual(self.compare([b"\x20\x3f\xe1\x1f\x82"])[0][0], 0)
        self.assertEqual(self.compare([b"\x20\x21\x3f\xe1\x1f\x82"])[0][0], 1)
        self.assertEqual(self.compare([b"\x20" * 5000])[0][0], 1)

    def test_integers_at_their_limits(self):
        # The largest index and length that mean anything, then one more
        # byte than an integer may have, and one written the long way.
        limit = h2lib.integer(0x00, 7, 1 << 24)
        self.assertEqual(self.compare([b"\x00" + limit])[0][0], 1)
        self.assertEqual(self.compare([b"\x00\x01a" + h2lib.integer(0x00, 7, (1 << 24) + 1)])[0][0], 1)
        self.assertEqual(self.compare([b"\xff\x80\x80\x80\x80\x00"])[0][0], 1)
        self.assertEqual(self.compare([b"\x00\x7f\x00" + b"n" * 127 + b"\x00"])[0][0], 0)
        self.assertEqual(self.compare([b"\x00\x7f\x80\x00" + b"n" * 127 + b"\x00"])[0][0], 0)

    def test_malformed(self):
        for block in [
            b"\x80",  # index zero
            b"\xbe",  # an entry that isn't there
            b"\xff\xff\xff\xff\xff\x0f",  # an integer with no end
            b"\xff\x80\x80\x80\x08",  # an integer past the limit
            b"\x40",  # a literal with nothing after it
            b"\x40\x05abc",  # a string longer than what is left
            b"\x00\x81\xff\x00",  # a Huffman string padded with a whole byte
            b"\x00\x81\x1e\x00",  # padding that isn't ones
            b"\x00\x84\xff\xff\xff\xff\x00",  # the end-of-string symbol
            b"\x7f\x80\x00\x00",  # a name index far outside the table
        ]:
            self.assertEqual(self.compare([block])[0][0], 1, block)

    def test_too_large(self):
        cases = [
            b"\x82" * 129,
            b"\x00\x01a" + h2lib.string(b"v" * 16352),
            (b"\x00\x01a" + h2lib.string(b"v" * 4000)) * 5,
            b"\x00\x01a" + h2lib.string(b"v" * 16400, True),
            b"\x40\x01a" + h2lib.string(b"v" * 4000) + b"\xbe" * 4,
        ]
        for block in cases:
            self.assertEqual(self.compare([block])[0][0], 2, block[:20])
        fits = b"\x00\x01a" + h2lib.string(b"v" * 16351)
        self.assertEqual(self.compare([fits])[0][0], 0)
        self.assertEqual(self.compare([b"\x82" * 128])[0][0], 0)

    def test_changed_blocks(self):
        # Any bytes at all get the same answer from both decoders, and
        # h2check exiting normally says that nothing panicked.
        rng = random.Random(9113)
        for _ in range(60):
            table = h2lib.Table()
            blocks = []
            for _ in range(200):
                trial = h2lib.Table()
                trial.entries = list(table.entries)
                trial.limit = table.limit
                block = bytearray(some_block(rng, trial, False))
                if not block:
                    continue
                roll = rng.random()
                if roll < 0.25:
                    block[rng.randrange(len(block))] = rng.randrange(256)
                elif roll < 0.35:
                    del block[rng.randrange(len(block)) :]
                elif roll < 0.45:
                    at = rng.randrange(len(block))
                    block[at:at] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 4)))
                elif roll < 0.5:
                    block = bytearray(rng.randrange(256) for _ in range(rng.randint(1, 40)))
                blocks.append(bytes(block))
                check = h2lib.Table()
                check.entries = list(table.entries)
                check.limit = table.limit
                try:
                    h2lib.decode(bytes(block), check)
                except (h2lib.Malformed, h2lib.TooLarge):
                    break
                table = check
            self.compare(blocks)


class Encoder(unittest.TestCase):
    """What the proxy writes, read back by h2lib's decoder."""

    def encode(self, fields):
        packed = b"".join(struct.pack("<I", len(item)) + item for pair in fields for item in pair)
        facts = dict(pairs(run("fields", packed)))
        return facts["full"] == b"1", facts["block"]

    def test_fields_come_back(self):
        rng = random.Random(55)
        names = [name for name, _ in h2lib.STATIC[14:]] + [b"X-Custom", b"x", b"Content-Length", b"SET-COOKIE", b"n" * 126, b"n" * 127, b"n" * 128, b"n" * 300]
        for _ in range(40):
            fields = []
            for _ in range(rng.randint(1, 40)):
                size = rng.choice([0, 1, 5, 126, 127, 128, 129, 254, 255, 256, 1000])
                fields.append((rng.choice(names), bytes(rng.randrange(256) for _ in range(size))))
            full, block = self.encode(fields)
            self.assertFalse(full)
            table = h2lib.Table()
            self.assertEqual(h2lib.decode(block, table), [(name.lower(), value) for name, value in fields])
            self.assertEqual(table.entries, [])

    def test_statuses(self):
        for status in list(range(100, 600)) + [999]:
            full, block = self.encode([(b":status", b"%d" % status)])
            self.assertFalse(full)
            self.assertEqual(h2lib.decode(block, h2lib.Table()), [(b":status", b"%d" % status)])
        for status in (0, 99, 1000, 65535):
            full, block = self.encode([(b":status", b"%d" % status)])
            self.assertTrue(full)
            self.assertEqual(block, b"")

    def test_a_cookie_is_never_indexed(self):
        _, block = self.encode([(b"Set-Cookie", b"a=b"), (b"Server", b"x")])
        self.assertEqual(block, b"\x1f\x28\x03a=b" + b"\x0f\x27\x01x")

    def test_what_does_not_fit_marks_the_writer(self):
        full, block = self.encode([(b"x", b"v" * 70000)])
        self.assertTrue(full)


class Frames(unittest.TestCase):
    def test_written(self):
        block = bytes(range(256)) * 160
        facts = dict(pairs(run("written", block)))
        self.assertEqual(facts["full"], b"0")
        frames, rest = h2lib.parse_frames(facts["bytes"])
        self.assertEqual(rest, b"")
        wanted = [
            (h2lib.SETTINGS, 0, 0, struct.pack(">HIHIHI", 3, 128, 4, 16384, 6, 16384)),
            (h2lib.WINDOW_UPDATE, 0, 0, struct.pack(">I", 0x7FFFFFFF - 65535)),
            (h2lib.SETTINGS, h2lib.ACK, 0, b""),
            (h2lib.PING, h2lib.ACK, 0, b"12345678"),
            (h2lib.WINDOW_UPDATE, 0, 7, struct.pack(">I", 0x12345678)),
            (h2lib.RST_STREAM, 0, 0x7FFFFFFF, struct.pack(">I", 7)),
            (h2lib.GOAWAY, 0, 0, struct.pack(">II", 0x01020304, 11)),
            (h2lib.HEADERS, h2lib.END_STREAM, 5, block[:16384]),
            (h2lib.CONTINUATION, 0, 5, block[16384:32768]),
            (h2lib.CONTINUATION, h2lib.END_HEADERS, 5, block[32768:]),
            (h2lib.HEADERS, h2lib.END_HEADERS, 9, b""),
        ]
        self.assertEqual(frames, wanted)
        self.assertEqual(int(facts["size"]), len(block) + 27)

    def test_written_sizes(self):
        for size in (0, 1, 16383, 16384, 16385, 32768, 32769):
            facts = dict(pairs(run("written", b"x" * size)))
            frames, rest = h2lib.parse_frames(facts["bytes"])
            mine = [one for one in frames if one[2] == 5]
            self.assertEqual(b"".join(one[3] for one in mine), b"x" * size)
            self.assertEqual(int(facts["size"]), size + 9 * len(mine))
            self.assertEqual([one[1] & h2lib.END_HEADERS for one in mine], [0] * (len(mine) - 1) + [h2lib.END_HEADERS])

    def test_read(self):
        rng = random.Random(2)
        data = b""
        wanted = []
        for _ in range(300):
            kind = rng.randrange(12)
            flags = rng.randrange(256)
            stream = rng.randrange(1 << 32)
            payload = bytes(rng.randrange(256) for _ in range(rng.choice([0, 1, 4, 5, 8, 9, 300])))
            data += struct.pack(">I", len(payload))[1:] + bytes([kind, flags]) + struct.pack(">I", stream) + payload
            start, end = 0, len(payload)
            fine = True
            if flags & h2lib.PADDED:
                if not payload or payload[0] > len(payload) - 1:
                    fine = False
                else:
                    start, end = 1, len(payload) - payload[0]
            if fine and kind == h2lib.HEADERS and flags & h2lib.HAS_PRIORITY:
                if end - start < 5:
                    fine = False
                else:
                    start += 5
            wanted += [("length", len(payload)), ("kind", kind), ("flags", flags), ("stream", stream & 0x7FFFFFFF)]
            wanted += [("error", frame_error(kind, flags, stream & 0x7FFFFFFF, len(payload)))]
            wanted += [("start", start), ("end", end)] if fine else [("content", "bad")]
            wanted += [("word", int.from_bytes(payload[:4], "big") if len(payload) >= 4 else 0)]
            wanted += [("setting", int.from_bytes(payload[6:12], "big") if len(payload) >= 12 else 0)]
        got = [(key, value.decode() if key in ("content", "error") and not value.isdigit() else int(value)) for key, value in pairs(run("frames", data + b"\x00\x00"))]
        self.assertEqual(got, wanted + [("left", 2)])

    def test_header_checks(self):
        cases = [
            ((h2lib.DATA, 0, 0, 5), 1),
            ((h2lib.DATA, 0, 2, 5), 1),
            ((h2lib.DATA, 0, 1, 16384), "none"),
            ((h2lib.DATA, 0, 1, 16385), 6),
            ((h2lib.HEADERS, 0, 0, 5), 1),
            ((h2lib.HEADERS, 0, 4, 5), 1),
            ((h2lib.PRIORITY, 0, 0, 5), 1),
            ((h2lib.PRIORITY, 0, 2, 4), "none"),
            ((h2lib.RST_STREAM, 0, 0, 4), 1),
            ((h2lib.RST_STREAM, 0, 1, 5), 6),
            ((h2lib.RST_STREAM, 0, 1, 4), "none"),
            ((h2lib.SETTINGS, 0, 1, 0), 1),
            ((h2lib.SETTINGS, 0, 0, 7), 6),
            ((h2lib.SETTINGS, 1, 0, 6), 6),
            ((h2lib.SETTINGS, 1, 0, 0), "none"),
            ((h2lib.SETTINGS, 0, 0, 12), "none"),
            ((h2lib.PUSH_PROMISE, 0, 1, 4), 1),
            ((h2lib.PING, 0, 1, 8), 1),
            ((h2lib.PING, 0, 0, 7), 6),
            ((h2lib.PING, 1, 0, 8), "none"),
            ((h2lib.GOAWAY, 0, 1, 8), 1),
            ((h2lib.GOAWAY, 0, 0, 7), 6),
            ((h2lib.GOAWAY, 0, 0, 30), "none"),
            ((h2lib.WINDOW_UPDATE, 0, 0, 3), 6),
            ((h2lib.WINDOW_UPDATE, 0, 2, 4), 1),
            ((h2lib.WINDOW_UPDATE, 0, 0, 4), "none"),
            ((h2lib.WINDOW_UPDATE, 0, 3, 4), "none"),
            ((h2lib.CONTINUATION, 0, 0, 0), 1),
            ((11, 0, 0, 3), "none"),
            ((200, 255, 2, 16384), "none"),
            ((200, 255, 2, 16385), 6),
        ]
        for (kind, flags, stream, length), wanted in cases:
            self.assertEqual(frame_error(kind, flags, stream, length), wanted, (kind, flags, stream, length))


def frame_error(kind, flags, stream, length):
    """What a frame's header alone shows to be wrong with it."""
    if length > 16384:
        return 6
    even = stream % 2 == 0
    if kind in (h2lib.DATA, h2lib.HEADERS, h2lib.CONTINUATION):
        return 1 if even else "none"
    if kind == h2lib.PRIORITY:
        return 1 if stream == 0 else "none"
    if kind == h2lib.RST_STREAM:
        return 1 if even else 6 if length != 4 else "none"
    if kind == h2lib.SETTINGS:
        if stream != 0:
            return 1
        return 6 if length % 6 or (flags & 1 and length) else "none"
    if kind == h2lib.PUSH_PROMISE:
        return 1
    if kind == h2lib.PING:
        return 1 if stream != 0 else 6 if length != 8 else "none"
    if kind == h2lib.GOAWAY:
        return 1 if stream != 0 else 6 if length < 8 else "none"
    if kind == h2lib.WINDOW_UPDATE:
        return 6 if length != 4 else 1 if stream != 0 and even else "none"
    return "none"


TOKEN = re.compile(rb"^[!#$%&'*+.^_`|~0-9a-z-]+$")
VALUE = re.compile(rb"^[\t\x20-\x7e\x80-\xff]*$")
HOST = re.compile(rb"^(\[[0-9a-fA-F:.]+\]|(?:[A-Za-z0-9._~!$&'()*+,;=-]|%[0-9a-fA-F]{2})+)(?::([0-9]{1,5}))?$")


def valid_host(host):
    """A name or a bracketed IPv6 address, then perhaps a port."""
    found = HOST.fullmatch(host)
    if not found or len(host) > 255:
        return False
    if host.startswith(b"["):
        try:
            ipaddress.IPv6Address(found.group(1)[1:-1].decode())
        except ValueError:
            return False
    port = found.group(2)
    return not (port and len(port) == 5 and port > b"65535")


def build(fields, end_stream):
    """What the proxy is meant to make of a request's header list: 1 for a
    malformed one, a status that refuses it, or (0, has_length, length,
    head)."""
    pseudo = {}
    at = 0
    while at < len(fields) and fields[at][0].startswith(b":"):
        name, value = fields[at]
        if name not in (b":method", b":scheme", b":path", b":authority") or name in pseudo:
            return 1
        pseudo[name] = value
        at += 1
    regular = fields[at:]
    authority = pseudo.get(b":authority")
    lengths = []
    differs = False
    for name, value in regular:
        if not TOKEN.fullmatch(name) or not VALUE.fullmatch(value) or value[:1] in (b" ", b"\t") or value[-1:] in (b" ", b"\t"):
            return 1
        if name in (b"connection", b"keep-alive", b"proxy-connection", b"transfer-encoding", b"upgrade"):
            return 1
        if name == b"te" and value.lower() != b"trailers":
            return 1
        if name == b"content-length":
            if not re.match(rb"^[0-9]{1,19}$", value):
                differs = True
            else:
                lengths.append(int(value))
        if name == b"host" and authority is not None and value.lower() != authority.lower():
            differs = True
    hosts = [value for name, value in regular if name == b"host"]
    if len(lengths) > 1 or len(hosts) > 1 or any(not valid_host(host) for host in hosts):
        differs = True
    method = pseudo.get(b":method")
    if not method or not re.fullmatch(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+", method):
        return 1
    if method == b"CONNECT":
        return 405
    if b":scheme" not in pseudo or not pseudo.get(b":path"):
        return 1
    if end_stream and lengths and lengths[-1] != 0:
        return 1
    if pseudo[b":scheme"].lower() not in (b"http", b"https"):
        return 400
    path = pseudo[b":path"]
    if differs or len(method) > 32 or not re.fullmatch(rb"/[\x21-\x7e]*", path) or b"#" in path:
        return 400
    if len(path) > 8192:
        return 414
    if authority is None and not hosts:
        return 400
    if authority is not None and not valid_host(authority):
        return 400
    if any(name == b"expect" and value.lower() != b"100-continue" for name, value in regular):
        return 417
    lines = [method + b" " + pseudo[b":path"] + b" HTTP/1.1"]
    if authority is not None:
        lines.append(b"host: " + authority)
    cookies = [value for name, value in regular if name == b"cookie"]
    for name, value in regular:
        if name == b"cookie":
            if cookies:
                lines.append(b"cookie: " + b"; ".join(cookies))
                cookies = []
        elif name != b"host" or authority is None:
            lines.append(name + b": " + value)
    if not end_stream and not lengths:
        lines.append(b"transfer-encoding: chunked")
    head = b"\r\n".join(lines) + b"\r\n\r\n"
    if len(head) > 16384 or len(lines) - 1 > 100:
        return 431
    return (0, bool(lengths), lengths[-1] if lengths else 0, head)


def built(cases, mode="request"):
    """What h2check makes of (fields, end_stream) cases."""
    packed = b""
    for fields, end_stream in cases:
        item = bytes([end_stream]) + h2lib.encode(fields)
        packed += struct.pack("<I", len(item)) + item
    answers = run(mode, packed).split(b"\n--\n")
    assert len(answers) == len(cases) + 1, (len(answers), len(cases))
    results = []
    for answer in answers[:-1]:
        facts = dict(pairs(answer))
        if facts["decoded"] != b"0":
            results.append("undecoded")
        elif mode == "trailers":
            results.append(facts["valid"] == b"1")
        elif facts["status"] != b"0":
            results.append(int(facts["status"]))
        else:
            results.append((0, facts["has_length"] == b"1", int(facts["length"]), facts["head"]))
    return results


GET = [(b":method", b"GET"), (b":scheme", b"http"), (b":path", b"/"), (b":authority", b"example.test")]


class Requests(unittest.TestCase):
    def check(self, cases):
        got = built(cases)
        for (fields, end_stream), result in zip(cases, got):
            self.assertEqual(result, build(fields, end_stream), (fields[:8], end_stream))
        return got

    def test_plain(self):
        got = self.check([(GET + [(b"accept", b"*/*"), (b"x-empty", b"")], True)])
        self.assertEqual(got[0], (0, False, 0, b"GET / HTTP/1.1\r\nhost: example.test\r\naccept: */*\r\nx-empty: \r\n\r\n"))

    def test_bodies(self):
        post = [(b":method", b"POST"), (b":path", b"/in"), (b":scheme", b"https"), (b":authority", b"a.test:8443")]
        got = self.check([
            (post, False),
            (post + [(b"content-length", b"12")], False),
            (post + [(b"content-length", b"0")], True),
            (post + [(b"content-length", b"12")], True),
            (post + [(b"content-length", b"12"), (b"content-length", b"12")], False),
            (post + [(b"content-length", b"12"), (b"content-length", b"13")], False),
            (post + [(b"content-length", b"1x")], False),
            (post + [(b"content-length", b"")], False),
            (post + [(b"content-length", b"1" * 20)], False),
        ])
        self.assertEqual(got[0], (0, False, 0, b"POST /in HTTP/1.1\r\nhost: a.test:8443\r\ntransfer-encoding: chunked\r\n\r\n"))
        self.assertEqual(got[1], (0, True, 12, b"POST /in HTTP/1.1\r\nhost: a.test:8443\r\ncontent-length: 12\r\n\r\n"))
        self.assertEqual(got[2][:3], (0, True, 0))
        self.assertEqual(got[3], 1)
        self.assertEqual(got[4], 400)
        self.assertEqual(got[5:], [400, 400, 400, 400])

    def test_cookies_become_one_field(self):
        got = self.check([(GET + [(b"cookie", b"a=1"), (b"x", b"y"), (b"cookie", b"b=2"), (b"cookie", b"c=3")], True)])
        self.assertEqual(got[0][3], b"GET / HTTP/1.1\r\nhost: example.test\r\ncookie: a=1; b=2; c=3\r\nx: y\r\n\r\n")

    def test_host(self):
        no_authority = GET[:3]
        got = self.check([
            (GET + [(b"host", b"EXAMPLE.test")], True),
            (GET + [(b"host", b"other.test")], True),
            (no_authority + [(b"host", b"only.test")], True),
            (no_authority, True),
            (GET[:3] + [(b":authority", b"bad host")], True),
            (GET[:3] + [(b":authority", b"")], True),
            (GET[:3] + [(b":authority", b"user@example.test")], True),
        ])
        self.assertEqual(got[0][3], b"GET / HTTP/1.1\r\nhost: example.test\r\n\r\n")
        self.assertEqual(got[1], 400)
        self.assertEqual(got[2][3], b"GET / HTTP/1.1\r\nhost: only.test\r\n\r\n")
        self.assertEqual(got[3], 400)
        self.assertEqual(got[4:], [400, 400, 400])

    def test_target_cannot_replace_authority(self):
        cases = [GET[:2] + [(b":path", path)] + GET[3:] for path in
                 (b"http://other.test/", b"https://other.test/path", b"relative", b"/a#fragment")]
        cases += [GET + [(b"host", b"example.test")] * 2,
                  GET[:3] + [(b"host", b"[:::]")]]
        self.assertEqual(self.check([(case, True) for case in cases]), [400] * len(cases))
        fields = GET[:3] + [(b":authority", b"Example.TEST"), (b"host", b"example.test")]
        self.assertEqual(self.check([(fields, True)])[0][3], b"GET / HTTP/1.1\r\nhost: Example.TEST\r\n\r\n")

    def test_translation_limits_match_ingress(self):
        self.assertEqual(self.check([
            ([(b":method", b"x" * 33)] + GET[1:], True),
            (GET[:2] + [(b":path", b"/" + b"a" * 8192)] + GET[3:], True),
            (GET + [(b"expect", b"unsupported")], True),
            (GET + [(b"x", b"")] * 99, False),
        ]), [400, 414, 417, 431])

    def test_malformed(self):
        cases = [
            GET[1:],  # no method
            GET[:1] + GET[2:],  # no scheme
            GET[:2] + GET[3:],  # no path
            GET + [(b":method", b"GET")],  # twice
            GET + [(b":protocol", b"websocket")],
            GET + [(b":status", b"200")],
            GET + [(b"a", b"b"), (b":path", b"/late")],  # a pseudo-field after a field
            GET[:2] + [(b":path", b"")] + GET[3:],
            [(b":method", b"")] + GET[1:],
            [(b":method", b"G T")] + GET[1:],
            GET + [(b"Accept", b"*/*")],
            GET + [(b"", b"x")],
            GET + [(b"a b", b"x")],
            GET + [(b"a:", b"x")],
            GET + [(b"a", b"x\r\ny: z")],
            GET + [(b"a", b"x\ny")],
            GET + [(b"a", b"x\x00y")],
            GET + [(b"a", b" x")],
            GET + [(b"a", b"x\t")],
            GET + [(b"a", b"x\x7fy")],
            GET + [(b"connection", b"close")],
            GET + [(b"keep-alive", b"timeout=5")],
            GET + [(b"proxy-connection", b"keep-alive")],
            GET + [(b"transfer-encoding", b"chunked")],
            GET + [(b"upgrade", b"h2c")],
            GET + [(b"te", b"gzip")],
            GET + [(b"te", b"trailers, gzip")],
        ]
        got = self.check([(fields, True) for fields in cases])
        self.assertEqual(got, [1] * len(cases))
        self.assertEqual(self.check([(GET + [(b"te", b"trailers")], True)])[0][0], 0)

    def test_refused(self):
        got = self.check([
            ([(b":method", b"CONNECT"), (b":authority", b"example.test:443")], True),
            ([(b":method", b"GET"), (b":scheme", b"ftp"), (b":path", b"/"), (b":authority", b"a.test")], True),
            (GET[:2] + [(b":path", b"/a b")] + GET[3:], True),
            (GET[:2] + [(b":path", b"/a\x80")] + GET[3:], True),
            (GET[:2] + [(b":path", b"/ HTTP/1.1\r\nx: y")] + GET[3:], True),
            (GET[:2] + [(b":path", b"/a\tb")] + GET[3:], True),
        ])
        self.assertEqual(got, [405, 400, 400, 400, 400, 400])

    def test_every_head_is_what_the_fields_say(self):
        # Whatever the list holds, an accepted head has one line for the
        # request, one for each field kept, and nothing else. The proxy's
        # HTTP/1 parser then reads it without complaint or refuses it.
        rng = random.Random(8113)
        names = [b"accept", b"cookie", b"host", b"content-length", b"te", b"x-a", b"connection", b"user-agent", b"transfer-encoding", b"x:y", b"X-Upper", b""]
        values = [b"", b"1", b"12", b"trailers", b"example.test", b"a=b", b"with space", b" lead", b"trail ", b"new\r\nline: x", b"nul\x00", b"\xff\xfe", b"tab\tin", b"a.test:80"]
        pseudo = [
            (b":method", [b"GET", b"POST", b"HEAD", b"CONNECT", b"", b"B D", b"get"]),
            (b":scheme", [b"http", b"https", b"HTTP", b"ws", b""]),
            (b":path", [b"/", b"/a?b=c", b"*", b"", b"/a b", b"/a\r\nb", b"//x/../y"]),
            (b":authority", [b"example.test", b"a.test:80", b"[::1]:8080", b"", b"bad/host", b"x" * 300, b"a.test:", b"a.test:65536", b"a%2e.test", b"a%2.test", b"[::g]", b"[1::2::3]"]),
        ]
        cases = []
        for _ in range(6000):
            fields = []
            for name, choices in pseudo:
                roll = rng.random()
                if roll < 0.9:
                    fields.append((name, choices[0] if rng.random() < 0.7 else rng.choice(choices)))
                if roll > 0.985:
                    fields.append((name, rng.choice(choices)))
            if rng.random() < 0.05:
                rng.shuffle(fields)
            for _ in range(rng.randint(0, 6)):
                if rng.random() < 0.9:
                    fields.append((rng.choice([b"accept", b"cookie", b"x-a", b"user-agent"]), rng.choice(values[:7])))
                else:
                    fields.append((rng.choice(names), rng.choice(values)))
            if rng.random() < 0.03:
                fields.insert(rng.randrange(len(fields) + 1), (b":path", b"/again"))
            cases.append((fields, rng.random() < 0.5))
        got = self.check(cases)
        accepted = [(case, result) for case, result in zip(cases, got) if isinstance(result, tuple)]
        self.assertGreater(len(accepted), 1000)
        self.assertGreater(len(got) - len(accepted), 1000)
        from test_h1 import check_requests, strict_head

        parsed = check_requests([result[3] for _, result in accepted])
        for ((fields, end_stream), result), facts in zip(accepted, parsed):
            method, target, lines = strict_head(result[3])
            given = dict(fields)
            self.assertEqual((method, target), (given[b":method"], given[b":path"]))
            kept = [name for name, _ in fields if not name.startswith(b":") and name != b"cookie" and (name != b"host" or b":authority" not in given)]
            extra = (b":authority" in given) + any(name == b"cookie" for name, _ in fields) + (not end_stream and not result[1])
            self.assertEqual(len(lines), len(kept) + extra, result[3])
            self.assertEqual(facts["status"], b"0", result[3])
            self.assertEqual(facts["method"], method)
            self.assertEqual(facts["target"], target)
            self.assertEqual(facts["authority"], given.get(b":authority", given.get(b"host")))

    def test_largest_list_fits_a_head(self):
        # The longest head a list of the allowed size can make: many short
        # fields, each four bytes longer as a line than as a pair.
        fields = GET + [(b"a", b"")] * 123
        got = self.check([(fields, False), (GET + [(b"a", b"v" * 16000)], False),
                          (GET + [(b"a", b"")] * 99, True)])
        self.assertEqual(got[0], 431)
        self.assertEqual(got[2][0], 0)
        self.assertEqual(got[1][0], 0)
        self.assertLess(len(got[1][3]), 16384)

    def test_trailers(self):
        got = built([
            ([(b"x-checksum", b"abc")], True),
            ([], True),
            ([(b":path", b"/")], True),
            ([(b"X-Upper", b"abc")], True),
            ([(b"x", b"a\nb")], True),
        ], "trailers")
        self.assertEqual(got, [True, True, False, False, False])
        forbidden = [b"connection", b"keep-alive", b"proxy-connection", b"transfer-encoding",
                     b"upgrade", b"content-length", b"host", b"te"]
        self.assertEqual(built([([(name, b"1")], True) for name in forbidden], "trailers"),
                         [False] * len(forbidden))


class Responses(unittest.TestCase):
    def block(self, head):
        facts = dict(pairs(run("response", head)))
        self.assertEqual(facts["ok"], b"1", head)
        return h2lib.decode(facts["block"], h2lib.Table())

    def test_head(self):
        head = (
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 42\r\nConnection: keep-alive, X-Hop\r\n"
            b"Keep-Alive: timeout=5\r\nX-Hop: gone\r\nSet-Cookie: a=b\r\nSet-Cookie: c=d\r\nX-Mixed-Case: Value\r\n"
            b"Upgrade: h2c\r\nProxy-Connection: close\r\nTE: gzip\r\nTrailer: X-Sum\r\n\r\n"
        )
        self.assertEqual(self.block(head), [
            (b":status", b"200"),
            (b"content-type", b"text/html"),
            (b"set-cookie", b"a=b"),
            (b"set-cookie", b"c=d"),
            (b"x-mixed-case", b"Value"),
            (b"x-added", b"by the proxy"),
            (b"server", b""),
            (b"content-length", b"42"),
        ])

    def test_statuses_and_lengths(self):
        for status in (200, 204, 206, 304, 400, 404, 500, 201, 302, 418, 503, 599):
            fields = self.block(b"HTTP/1.1 %d Reason\r\n\r\n" % status)
            self.assertEqual(fields[0], (b":status", b"%d" % status))
            self.assertNotIn(b"content-length", dict(fields))
        fields = self.block(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
        self.assertEqual([name for name, _ in fields], [b":status", b"x-added", b"server"])
        fields = self.block(b"HTTP/1.1 200 OK\r\nContent-Length: 9999999999999999999\r\n\r\n")
        self.assertEqual(fields[-1], (b"content-length", b"9999999999999999999"))
        fields = self.block(b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n")
        self.assertEqual(fields[-1], (b"content-length", b"0"))

    def test_long_names_and_values(self):
        name = b"X-" + b"n" * 300
        value = b"v" * 5000
        fields = self.block(b"HTTP/1.1 200 OK\r\n" + name + b": " + value + b"\r\n\r\n")
        self.assertEqual(fields[1], (name.lower(), value))

    def test_local(self):
        def local(status, length):
            facts = dict(pairs(run_args("local", str(status), str(length))))
            return h2lib.decode(facts["block"], h2lib.Table())

        date = b"Sun, 06 Nov 1994 08:49:37 GMT"
        start = [(b"server", b"ratgnix"), (b"date", date), (b"content-type", b"text/plain"), (b"location", b"/elsewhere")]
        no_body = [(b"server", b"ratgnix"), (b"date", date), (b"location", b"/elsewhere")]
        self.assertEqual(local(404, 10), [(b":status", b"404")] + start + [(b"content-length", b"10"), (b":status", b"100")])
        self.assertEqual(local(204, 10), [(b":status", b"204")] + no_body + [(b":status", b"100")])
        self.assertEqual(local(304, 10), [(b":status", b"304")] + no_body + [(b":status", b"100")])
        self.assertEqual(local(205, 10), [(b":status", b"205")] + no_body + [(b"content-length", b"0"), (b":status", b"100")])
        self.assertEqual(local(301, 0)[-2], (b"content-length", b"0"))


def run_args(mode, *args):
    done = subprocess.run([H2CHECK, mode, *args], input=b"", capture_output=True)
    assert done.returncode == 0, (done.returncode, mode, args)
    return done.stdout


if __name__ == "__main__":
    unittest.main()
