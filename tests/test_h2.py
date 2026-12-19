"""The `h2` crate through tools/h2check: HPACK against the RFC's own examples
and against a second decoder, and the frames the proxy writes."""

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
            wanted += [("start", start), ("end", end)] if fine else [("content", "bad")]
            wanted += [("word", int.from_bytes(payload[:4], "big") if len(payload) >= 4 else 0)]
        got = [(key, value.decode() if key == "content" else int(value)) for key, value in pairs(run("frames", data + b"\x00\x00"))]
        self.assertEqual(got, wanted + [("left", 2)])


if __name__ == "__main__":
    unittest.main()
