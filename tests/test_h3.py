"""HTTP/3: the `h3` crate against a codec written apart from it, and one
connection that speaks it, through `quiccheck serve`."""

import os
import random
import shutil
import socket
import struct
import subprocess
import tempfile
import unittest

import h2lib
import h3lib
import quiclib
from h2lib import Malformed, TooLarge
from h3lib import (CANCEL_PUSH, CLOSED_CRITICAL_STREAM, DATA, DECODER_STREAM_ERROR, DECOMPRESSION_FAILED, ENCODER_STREAM_ERROR,
                   EXCESSIVE_LOAD, FRAME_ERROR, FRAME_UNEXPECTED, GOAWAY, HEADERS, ID_ERROR, MAX_PUSH_ID, MESSAGE_ERROR,
                   MISSING_SETTINGS, NO_ERROR, PUSH_PROMISE, REQUEST_CANCELLED, REQUEST_INCOMPLETE, SETTINGS, SETTINGS_ERROR,
                   STREAM_CREATION_ERROR, Client, frame, indexed, literal, named, prefix, settings)
from harness import H3CHECK, QUICCHECK
from quiclib import ONE, Closed, Connection, Pipe, Relay, read_varint, varint
from test_h2 import build, built as built_h2, pairs
from test_quic import Serving, pattern
from test_tls_server import OPENSSL


def run(mode, data=b"", *args):
    done = subprocess.run([H3CHECK, mode, *args], input=data, capture_output=True)
    assert done.returncode == 0, (done.returncode, mode, args, data[:200])
    return done.stdout


def packed(items):
    return b"".join(struct.pack("<I", len(item)) + item for item in items)


def pieces(rng, data, most=6):
    """`data` cut in a few pieces at random."""
    cuts = sorted(rng.randrange(len(data) + 1) for _ in range(rng.randrange(most)))
    return [data[start:end] for start, end in zip([0] + cuts, cuts + [len(data)])]


# What the scratch that `h3check` rewrites a section in has room for.
SCRATCH = 16384 + 128 * (76 + 8)

GET = h3lib.GET
BROKEN = 2


def read(cases, mode="request"):
    """What h3check makes of (section, ends) cases: `BROKEN` for what is
    not a section, 1 for a malformed request, the status that refuses
    it, or (0, has_length, length, head)."""
    items = [section if mode == "trailers" else bytes([ends]) + section for section, ends in cases]
    answers = run(mode, packed(items)).split(b"\n--\n")
    assert len(answers) == len(cases) + 1, (len(answers), len(cases))
    results = []
    for answer in answers[:-1]:
        facts = dict(pairs(answer))
        # Nothing a section says outlives it.
        assert facts["table"] == b"0", facts
        if facts["status"] != b"0":
            results.append(int(facts["status"]))
        elif mode == "trailers":
            results.append(0)
        else:
            results.append((0, facts["has_length"] == b"1", int(facts["length"]), facts["head"]))
    return results


def fields_of(section):
    """A section's fields, as the proxy is meant to read them: `BROKEN`,
    431, or the list."""
    try:
        return h2lib.decode(h3lib.transcode(section, room=SCRATCH), h2lib.Table())
    except Malformed:
        return BROKEN
    except TooLarge:
        return 431


def meant(section, ends):
    """What the proxy is meant to make of a request's section."""
    fields = fields_of(section)
    return fields if isinstance(fields, int) else build(fields, ends)


class Tables(unittest.TestCase):
    def test_static_table(self):
        # RFC 9204 appendix A: 99 entries from 0, and these among them.
        static = h3lib.STATIC
        self.assertEqual(len(static), 99)
        self.assertEqual(static[0], (b":authority", b""))
        self.assertEqual(static[1], (b":path", b"/"))
        self.assertEqual(static[17], (b":method", b"GET"))
        self.assertEqual(static[25], (b":status", b"200"))
        self.assertEqual(static[31], (b"accept-encoding", b"gzip, deflate, br"))
        self.assertEqual(static[53], (b"content-type", b"text/plain"))
        self.assertEqual(static[58], (b"strict-transport-security", b"max-age=31536000; includesubdomains; preload"))
        self.assertEqual(static[85], (b"content-security-policy", b"script-src 'none'; object-src 'none'; base-uri 'none'"))
        self.assertEqual(static[98], (b"x-frame-options", b"sameorigin"))
        self.assertEqual([name for name, _ in static if name.startswith(b":")].count(b":status"), 14)
        self.assertTrue(all(name == name.lower() and name for name, _ in static))
        # The names it has are in the order the RFC gives, by their first
        # letters and how often they are met: no entry comes twice.
        self.assertEqual(len(set(static)), 99)

    def test_the_rfc_s_example(self):
        # RFC 9204 appendix B.1.
        section = bytes.fromhex("0000510b2f696e6465782e68746d6c")
        self.assertEqual(h3lib.decode(section), [(b":path", b"/index.html")])
        self.assertEqual(section, prefix() + named(1, b"/index.html"))


def some_requests(rng, count):
    names = [b"accept", b"cookie", b"host", b"content-length", b"te", b"x-a", b"connection", b"user-agent", b"transfer-encoding",
             b"x:y", b"X-Upper", b"", b"content-type", b"accept-encoding", b"referer", b"upgrade"]
    values = [b"", b"1", b"12", b"trailers", b"example.test", b"a=b", b"with space", b" lead", b"trail ", b"new\r\nline: x", b"nul\x00",
              b"\xff\xfe", b"tab\tin", b"a.test:80", b"*/*", b"gzip, deflate, br", b"text/plain", b"application/json"]
    pseudo = [
        (b":method", [b"GET", b"POST", b"HEAD", b"CONNECT", b"", b"B D", b"get", b"PUT", b"OPTIONS", b"DELETE"]),
        (b":scheme", [b"https", b"http", b"HTTP", b"ws", b""]),
        (b":path", [b"/", b"/a?b=c", b"*", b"", b"/a b", b"/a\r\nb", b"//x/../y", b"/index.html"]),
        (b":authority", [b"example.test", b"a.test:80", b"[::1]:8080", b"", b"bad/host", b"x" * 300, b"a.test:", b"a.test:65536"]),
    ]
    cases = []
    for _ in range(count):
        fields = []
        for name, choices in pseudo:
            roll = rng.random()
            if roll < 0.9:
                fields.append((name, choices[0] if rng.random() < 0.6 else rng.choice(choices)))
            if roll > 0.985:
                fields.append((name, rng.choice(choices)))
        if rng.random() < 0.05:
            rng.shuffle(fields)
        for _ in range(rng.randint(0, 6)):
            if rng.random() < 0.9:
                fields.append((rng.choice([b"accept", b"cookie", b"x-a", b"user-agent", b"accept-encoding"]), rng.choice(values[:7] + values[14:])))
            else:
                fields.append((rng.choice(names), rng.choice(values)))
        if rng.random() < 0.03:
            fields.insert(rng.randrange(len(fields) + 1), (b":path", b"/again"))
        cases.append((fields, rng.random() < 0.5))
    return cases


class Sections(unittest.TestCase):
    def check(self, cases):
        got = read(cases)
        for (section, ends), result in zip(cases, got):
            self.assertEqual(result, meant(section, ends), (section[:200], ends))
        return got

    def test_plain(self):
        got = self.check([(h3lib.encode(GET + [(b"accept", b"*/*"), (b"x-empty", b"")]), True)])
        self.assertEqual(got[0], (0, False, 0, b"GET / HTTP/1.1\r\nhost: example.test\r\naccept: */*\r\nx-empty: \r\n\r\n"))

    def test_every_way_to_write_a_field(self):
        head = b"GET / HTTP/1.1\r\nhost: example.test\r\naccept: */*\r\nx-a: b\r\n\r\n"
        ways = [
            # All of the static table that can be.
            indexed(17) + indexed(23) + indexed(1) + named(0, b"example.test") + indexed(29) + literal(b"x-a", b"b"),
            # Its names alone, with the values coded and not.
            named(15, b"GET") + named(22, b"https", True) + named(1, b"/") + named(0, b"example.test", True) + named(29, b"*/*", True)
            + literal(b"x-a", b"b", True),
            # None of it, and with every bit that says to index nothing.
            h3lib.lines(GET + [(b"accept", b"*/*"), (b"x-a", b"b")], coded=True),
            literal(b":method", b"GET", never=True) + named(23, b"https", never=True) + literal(b":path", b"/", True, True, False)
            + literal(b":authority", b"example.test", False, True, True) + named(29, b"*/*", never=True) + literal(b"x-a", b"b", never=True),
        ]
        for base in (0, 1, 126, 127, 128, 1 << 20, (1 << 62) - 1):
            # A base says where the dynamic table's entries are counted
            # from, and may be anywhere when none is named.
            got = self.check([(prefix(0, base) + way, True) for way in ways])
            self.assertEqual(got, [(0, False, 0, head)] * len(ways))

    def test_requests_as_http2_reads_them(self):
        # The same fields make the same head by either way in, however
        # each field is written.
        rng = random.Random(9114)
        cases = some_requests(rng, int(os.environ.get("H3FUZZ_REQUESTS", "4000")))
        got = self.check([(h3lib.encode(fields, rng), ends) for fields, ends in cases])
        by_http2 = built_h2(cases)
        self.assertEqual(got, by_http2)
        self.assertGreater(sum(isinstance(result, tuple) for result in got), len(cases) // 6)
        self.assertGreater(sum(result == 1 for result in got), len(cases) // 20)
        self.assertGreater(sum(isinstance(result, int) and result >= 400 for result in got), len(cases) // 20)

    def test_what_is_not_a_section(self):
        rest = h3lib.lines(GET)
        huge = b"\xff" * 9 + b"\x7f"
        cases = [
            b"",
            # A prefix alone is a section with no field, which is no request.
            b"\x00\x00",
            b"\x00",
            # An entry required of a table that never had one.
            b"\x01\x00" + rest,
            b"\xff\x00\x00" + rest,
            # A base below nothing.
            b"\x00\x80" + rest,
            b"\x00\x81" + rest,
            # Fields and names of the dynamic table, from either end of it.
            prefix() + indexed(0, static=False) + rest,
            prefix() + b"\x10" + rest,
            prefix() + b"\x1f\x00" + rest,
            prefix() + named(0, b"x", static=False) + rest,
            prefix() + b"\x00\x01x" + rest,
            prefix() + b"\x08\x01x" + rest,
            # Entries the static table has not.
            prefix() + indexed(99) + rest,
            prefix() + indexed(1 << 40) + rest,
            prefix() + named(99, b"x") + rest,
            prefix() + named((1 << 62) - 1, b"x") + rest,
            # Integers with no end, or past 62 bits.
            prefix() + rest + b"\xff",
            prefix() + rest + b"\xff\x80",
            prefix() + rest + b"\xff" + huge,
            b"\xff" + b"\x80" * 12 + b"\x00\x00" + rest,
            b"\x00\x7f" + huge + rest,
            # Strings that say they are longer than the section.
            prefix() + rest + b"\x23ab",
            prefix() + rest + b"\x21a\x05abcd",
            prefix() + rest + named(29, b"abc")[:-1],
            prefix() + rest + b"\x27\x7f",
            prefix() + rest + b"\x21a\x7f" + huge,
            # Huffman code that is no code: the symbol that ends a string,
            # padding of a byte, and padding that is not ones.
            prefix() + rest + b"\x21a\x84\xff\xff\xff\xff",
            prefix() + rest + b"\x21a\x82\x1f\xff",
            prefix() + rest + b"\x21a\x81\x18",
            prefix() + rest + b"\x29\x18\x01b",
        ]
        got = self.check([(section, True) for section in cases])
        self.assertEqual(got[1], 1)
        self.assertEqual(got[:1] + got[2:], [BROKEN] * (len(cases) - 1))
        self.assertEqual(h3lib.decode(b"\x00\x00"), [])

    def test_integers_at_their_limits(self):
        def spelled(first, bits, value, zeros):
            # An integer with bytes it has no need of, as HPACK allows.
            text = bytearray(h2lib.integer(first, bits, value))
            if len(text) > 1 and zeros:
                text[-1] |= 0x80
                text += b"\x80" * (zeros - 1) + b"\x00"
            return bytes(text)

        head = b"GET / HTTP/1.1\r\nhost: example.test\r\naccept: " + b"a" * 200 + b"\r\n\r\n"
        start = prefix() + h3lib.lines(GET)
        cases = []
        for zeros in (0, 1, 2, 5, 8):
            cases.append(start + spelled(0x50, 4, 29, 0) + spelled(0, 7, 200, zeros) + b"a" * 200)
            cases.append(start + spelled(0x20, 3, 6, 0)[:1] + b"accept" + spelled(0, 7, 200, zeros) + b"a" * 200)
            cases.append(start + spelled(0x20, 3, 200, zeros) + b"b" * 200 + b"\x00")
        got = self.check([(section, True) for section in cases])
        self.assertEqual(got[0], (0, False, 0, head))
        self.assertEqual([result for result in got if isinstance(result, tuple) and result[3] == head], [got[0]] * 10)

    def test_too_large(self):
        fat = max(range(99), key=lambda index: sum(map(len, h3lib.STATIC[index])))
        self.assertEqual(sum(map(len, h3lib.STATIC[fat])), 76)
        cases = [
            # As many fields as a list holds, and one more.
            prefix() + h3lib.lines(GET) + indexed(29) * 124,
            prefix() + h3lib.lines(GET) + indexed(29) * 125,
            # A section of one byte to a field, each the longest the static
            # table has: more written out than came, and still within what
            # is kept of it.
            prefix() + indexed(fat) * 128,
            prefix() + indexed(fat) * 129,
            # More bytes than a list holds, in one field and in many.
            prefix() + h3lib.lines(GET + [(b"a", b"v" * 16000)]),
            prefix() + h3lib.lines(GET + [(b"a", b"v" * 16300)]),
            prefix() + h3lib.lines(GET + [(b"abcdefgh", b"v" * 150)] * 90),
            # A section that is not one after the last field that is kept.
            prefix() + indexed(29) * 128 + b"\x10",
            prefix() + indexed(29) * 127 + b"\x10",
        ]
        got = self.check([(section, False) for section in cases])
        # 124 fields more than the head's four are within a list and are
        # more lines than a head has.
        self.assertEqual([result if isinstance(result, int) else 0 for result in got], [431, 431, 1, 431, 0, 431, 431, 431, BROKEN])

    def test_changed_sections(self):
        # Sections with a few bytes changed, cut short or run together are
        # read as the codec written apart reads them.
        rng = random.Random(9204)
        cases = []
        for fields, ends in some_requests(rng, int(os.environ.get("H3FUZZ_SECTIONS", "6000"))):
            section = bytearray(h3lib.encode(fields, rng))
            for _ in range(rng.randrange(1, 4)):
                roll = rng.random()
                if roll < 0.5 and section:
                    section[rng.randrange(len(section))] = rng.randrange(256)
                elif roll < 0.65 and section:
                    section[rng.randrange(len(section))] ^= 1 << rng.randrange(8)
                elif roll < 0.8:
                    del section[rng.randrange(len(section) + 1):]
                elif roll < 0.9:
                    at = rng.randrange(len(section) + 1)
                    section[at:at] = rng.randbytes(rng.randrange(1, 4))
                else:
                    section += h3lib.lines(rng.choice([GET, [(b"a", b"b")], [(b"cookie", b"c=d")]]), rng)
            cases.append((bytes(section), ends))
        got = self.check(cases)
        self.assertGreater(got.count(BROKEN), len(cases) // 10)
        self.assertGreater(sum(isinstance(result, tuple) for result in got), len(cases) // 50)

    def test_trailers(self):
        forbidden = [b"connection", b"keep-alive", b"proxy-connection", b"transfer-encoding", b"upgrade", b"content-length", b"host", b"te"]
        cases = [
            (h3lib.encode([(b"x-checksum", b"abc")]), 0),
            (h3lib.encode([]), 0),
            (prefix() + named(2, b"abc") + literal(b"x-sum", b"1", True), 0),
            (h3lib.encode([(b":path", b"/")]), 1),
            (prefix() + indexed(1), 1),
            (h3lib.encode([(b"X-Upper", b"abc")]), 1),
            (h3lib.encode([(b"x", b"a\nb")]), 1),
            (prefix() + indexed(29) * 129, 1),
            (b"", BROKEN),
            (prefix() + indexed(99), BROKEN),
            (prefix() + b"\x21a\x81\x18", BROKEN),
        ] + [(h3lib.encode([(name, b"1")]), 1) for name in forbidden]
        self.assertEqual(read([(section, True) for section, _ in cases], "trailers"), [wanted for _, wanted in cases])


class Responses(unittest.TestCase):
    def frames(self, mode, data=b"", *args):
        facts = dict(pairs(run(mode, data, *args)))
        self.assertEqual(facts.get("ok", b"1"), b"1", data)
        self.assertEqual(facts["full"], b"0")
        frames, rest = h3lib.read_frames(facts["frame" if mode == "response" else "frames"])
        self.assertEqual(rest, b"")
        self.assertTrue(all(kind == HEADERS for kind, _ in frames))
        return [payload for _, payload in frames]

    def section(self, head):
        found = self.frames("response", head)
        self.assertEqual(len(found), 1)
        return found[0]

    def test_head(self):
        head = (
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 42\r\nConnection: keep-alive, X-Hop\r\n"
            b"Keep-Alive: timeout=5\r\nX-Hop: gone\r\nSet-Cookie: a=b\r\nSet-Cookie: c=d\r\nX-Mixed-Case: Value\r\n"
            b"Upgrade: h2c\r\nProxy-Connection: close\r\nTE: gzip\r\nTrailer: X-Sum\r\n\r\n"
        )
        self.assertEqual(h3lib.decode(self.section(head)), [
            (b":status", b"200"),
            (b"content-type", b"text/html"),
            (b"set-cookie", b"a=b"),
            (b"set-cookie", b"c=d"),
            (b"x-mixed-case", b"Value"),
            (b"x-added", b"by the proxy"),
            (b"server", b""),
            (b"content-length", b"42"),
        ])

    def test_heads_as_http2_writes_them(self):
        from test_h2 import run as run_h2

        rng = random.Random(7541)
        names = [b"Content-Type", b"content-type", b"Set-Cookie", b"X-A", b"Vary", b"Cache-Control", b"ETag", b"Location", b"Server",
                 b"Date", b"Content-Encoding", b"Accept-Ranges", b"Age", b"Connection", b"Strict-Transport-Security", b"Alt-Svc",
                 b"X-Frame-Options", b"Content-Length", b"Transfer-Encoding", b"x-" + b"n" * 200]
        values = [b"text/plain", b"text/html; charset=utf-8", b"a=b; Path=/", b"accept-encoding", b"no-cache", b"gzip", b"bytes", b"0",
                  b"12", b"close", b"chunked", b"max-age=31536000", b"deny", b"", b"v" * 3000, b"application/json", b"*", b"\xe9t\xe9"]
        for _ in range(300):
            status = rng.choice([200, 200, 204, 206, 301, 302, 304, 400, 403, 404, 418, 500, 502, 503, 100, 103, 599])
            lines = [b"HTTP/1.1 %d Reason" % status]
            for _ in range(rng.randrange(8)):
                lines.append(rng.choice(names) + b": " + rng.choice(values))
            head = b"\r\n".join(lines) + b"\r\n\r\n"
            facts = dict(pairs(run_h2("response", head)))
            mine = dict(pairs(run("response", head)))
            self.assertEqual(mine["ok"], facts["ok"], head)
            if facts["ok"] == b"1":
                self.assertEqual(h3lib.decode(self.section(head)), h2lib.decode(facts["block"], h2lib.Table()), head)

    def test_the_static_table_is_used(self):
        def written(fields):
            facts = dict(pairs(run("fields", packed([part for field in fields for part in field]))))
            self.assertEqual(facts["full"], b"0")
            return facts["block"]

        # Each status the table has is one byte, and any other is the
        # table's name for it and three digits.
        for index, (name, value) in enumerate(h3lib.STATIC):
            if name == b":status":
                self.assertEqual(written([(b":status", value)]), prefix() + indexed(index))
        self.assertEqual(written([(b":status", b"201")]), prefix() + named(24, b"201"))
        for status in (b"99", b"1000", b"0"):
            self.assertEqual(dict(pairs(run("fields", packed([b":status", status]))))["full"], b"1")
        # A field the table has whole is its index, in whatever case its
        # name came. A name it has is the first index of that name.
        self.assertEqual(written([(b"Content-Type", b"text/plain"), (b"vary", b"origin"), (b"Content-Length", b"0"),
                                  (b"X-Frame-Options", b"sameorigin")]),
                         prefix() + indexed(53) + indexed(60) + indexed(4) + indexed(98))
        self.assertEqual(written([(b"Content-Type", b"Text/Plain"), (b"vary", b"x"), (b"Content-Length", b"10"), (b"ETag", b'"a"')]),
                         prefix() + named(44, b"Text/Plain") + named(59, b"x") + named(4, b"10") + named(7, b'"a"'))
        # Any other name is written out in lowercase, and nothing is coded.
        self.assertEqual(written([(b"X-Mixed", b"Va Lue"), (b"abcdefgh", b""), (b"", b"")]),
                         prefix() + literal(b"x-mixed", b"Va Lue") + literal(b"abcdefgh", b"") + literal(b"", b""))
        # A cookie is marked as never to be indexed.
        self.assertEqual(written([(b"Set-Cookie", b"a=b")]), prefix() + named(14, b"a=b", never=True))
        # Whatever is written is read back, by every name the table has.
        rng = random.Random(3)
        fields = [(name.title() if rng.random() < 0.5 else name, rng.choice([value, value + b"x", b"", b"v" * 300]))
                  for name, value in h3lib.STATIC if not name.startswith(b":")]
        self.assertEqual(h3lib.decode(written(fields)), [(name.lower(), value) for name, value in fields])

    def test_what_does_not_fit_marks_the_writer(self):
        facts = dict(pairs(run("fields", packed([b"x-long", b"v" * 70000]))))
        self.assertEqual(facts["full"], b"1")
        mine = dict(pairs(run("response", b"HTTP/1.1 200 OK\r\n" + b"".join(b"X-%d: %s\r\n" % (index, b"v" * 300) for index in range(120)) + b"\r\n")))
        self.assertEqual(mine.get("full", b"1"), b"1")

    def test_local(self):
        def local(status, length):
            return [h3lib.decode(section) for section in self.frames("local", b"", str(status), str(length))]

        date = b"Sun, 06 Nov 1994 08:49:37 GMT"
        start = [(b"server", b"ratgnix"), (b"date", date), (b"content-type", b"text/plain"), (b"location", b"/elsewhere")]
        no_body = [(b"server", b"ratgnix"), (b"date", date), (b"location", b"/elsewhere")]
        proceed = [(b":status", b"100")]
        self.assertEqual(local(404, 10), [[(b":status", b"404")] + start + [(b"content-length", b"10")], proceed])
        self.assertEqual(local(204, 10), [[(b":status", b"204")] + no_body, proceed])
        self.assertEqual(local(304, 10), [[(b":status", b"304")] + no_body, proceed])
        self.assertEqual(local(205, 10), [[(b":status", b"205")] + no_body + [(b"content-length", b"0")], proceed])
        self.assertEqual(local(301, 0)[0][-1], (b"content-length", b"0"))

    def test_written(self):
        facts = pairs(run("written"))
        wanted = b"".join(varint(value) for value in (0, 63, 64, 16383, 16384, (1 << 30) - 1, 1 << 30, (1 << 62) - 1))
        wanted += frame(DATA, b"", 70000) + frame(HEADERS, b"abc", size=4)
        self.assertEqual(facts, [("full", b"0"), ("bytes", wanted), ("full", b"1")])


def frames_meant(data, limit):
    """What a request stream's bytes hold, frame by frame: (kind, payload,
    whole) for each that the caller is told of, then how it ends, and
    what `finish` says of it."""
    events, at, stage = [], 0, 0
    while at < len(data):
        try:
            kind, start = read_varint(data, at)
            length, start = read_varint(data, start)
        except IndexError:
            return events, FRAME_ERROR
        name = None
        if kind == DATA:
            if stage != 1:
                return events + [("failed", FRAME_UNEXPECTED)], None
            name = "body"
        elif kind == HEADERS:
            if stage == 2:
                return events + [("failed", FRAME_UNEXPECTED)], None
            if length > limit:
                return events + [("long",)], 0
            name = "head" if stage == 0 else "trailers"
        elif kind in (CANCEL_PUSH, SETTINGS, PUSH_PROMISE, GOAWAY, MAX_PUSH_ID, 2, 6, 8, 9):
            return events + [("failed", FRAME_UNEXPECTED)], None
        payload = data[start:start + length]
        whole = len(payload) == length
        if name and (whole or payload):
            events.append((name, payload, whole))
        if not whole:
            return events, FRAME_ERROR
        if kind == HEADERS:
            stage += 1
        at = start + length
    return events, REQUEST_INCOMPLETE if stage == 0 else 0


def frames_read(parts, limit):
    """The same, as h3check reads the stream in `parts`."""
    events, finish, open_ = [], None, None
    for key, value in pairs(run("stream", packed(parts), str(limit))):
        if key == "step":
            raise AssertionError(value)
        if key == "--":
            continue
        if key == "long":
            events.append(("long",))
        elif key == "failed":
            events.append(("failed", int(value)))
        elif key == "finish":
            finish = int(value)
        elif key != "begun":
            name, whole = key.rstrip("."), key.endswith(".")
            if open_ is not None:
                assert open_[0] == name, (open_, key)
                value = open_[1] + value
            open_ = None if whole else (name, value)
            if whole:
                events.append((name, value, True))
    if open_ is not None and open_[1]:
        events.append((open_[0], open_[1], False))
    return events, finish


class Streams(unittest.TestCase):
    def check(self, data, limit=16384, rng=None, wanted=None):
        meant = frames_meant(data, limit)
        if wanted is not None:
            self.assertEqual(meant, wanted)
        ways = [[data], [data[at:at + 1] for at in range(len(data))]] if len(data) < 400 else [[data]]
        if rng is not None:
            ways += [pieces(rng, data) for _ in range(3)]
        for parts in ways:
            self.assertEqual(frames_read(parts, limit), meant, (data[:100], [len(part) for part in parts]))
        return meant

    def test_a_request(self):
        head, trailers = h3lib.encode(GET), h3lib.encode([(b"x-sum", b"1")])
        self.check(frame(HEADERS, head), wanted=([("head", head, True)], 0))
        self.check(frame(HEADERS, head) + frame(DATA, b"abc") + frame(DATA, b"") + frame(DATA, b"defg") + frame(HEADERS, trailers),
                   wanted=([("head", head, True), ("body", b"abc", True), ("body", b"", True), ("body", b"defg", True),
                            ("trailers", trailers, True)], 0))
        # Lengths written in more bytes than they need are lengths still.
        for size in (1, 2, 4, 8):
            self.check(frame(HEADERS, head, size=size) + frame(DATA, b"abc", size=size),
                       wanted=([("head", head, True), ("body", b"abc", True)], 0))
        self.check(frame(HEADERS, b""), wanted=([("head", b"", True)], 0))

    def test_frames_of_kinds_unknown_are_passed_over(self):
        head = h3lib.encode(GET)
        grease = frame(0x21, b"grease") + frame(0x1F * 7 + 0x21, b"") + frame((1 << 62) - 1, b"x" * 300) + frame(0xF0700, b"\x00u=3")
        self.check(grease + frame(HEADERS, head) + grease + frame(DATA, b"abc") + grease + frame(HEADERS, head) + grease,
                   wanted=([("head", head, True), ("body", b"abc", True), ("trailers", head, True)], 0))
        self.check(grease, wanted=([], REQUEST_INCOMPLETE))

    def test_frames_out_of_place(self):
        head = frame(HEADERS, h3lib.encode(GET))
        unexpected = ([("failed", FRAME_UNEXPECTED)], None)
        self.check(frame(DATA, b"abc"), wanted=unexpected)
        self.check(frame(DATA, b""), wanted=unexpected)
        self.check(frame(0x21, b"x") + frame(DATA, b"abc") + head, wanted=unexpected)
        started = [("head", h3lib.encode(GET), True)]
        ended = started + [("trailers", h3lib.encode(GET), True)]
        self.check(head + head + frame(DATA, b"late"), wanted=(ended + [("failed", FRAME_UNEXPECTED)], None))
        self.check(head + head + head, wanted=(ended + [("failed", FRAME_UNEXPECTED)], None))
        self.check(head + head + frame(0x21, b"x"), wanted=(ended, 0))
        # The frames of a control stream, and the ones HTTP/2 had that
        # HTTP/3 has not, on a request stream at any point of it.
        for kind in (CANCEL_PUSH, SETTINGS, PUSH_PROMISE, GOAWAY, MAX_PUSH_ID, 2, 6, 8, 9):
            self.check(frame(kind, b"\x00"), wanted=unexpected)
            self.check(frame(kind, b""), wanted=unexpected)
            self.check(head + frame(kind, b"\x00"), wanted=(started + [("failed", FRAME_UNEXPECTED)], None))
            self.check(head + head + frame(kind, b"\x00"), wanted=(ended + [("failed", FRAME_UNEXPECTED)], None))

    def test_a_stream_that_ends_too_soon(self):
        head = h3lib.encode(GET)
        self.check(b"", wanted=([], REQUEST_INCOMPLETE))
        self.check(b"\x01", wanted=([], FRAME_ERROR))
        self.check(b"\x40", wanted=([], FRAME_ERROR))
        self.check(b"\x01\x40", wanted=([], FRAME_ERROR))
        self.check(frame(HEADERS, head)[:-1], wanted=([("head", head[:-1], False)], FRAME_ERROR))
        self.check(frame(HEADERS, head) + frame(DATA, b"abc")[:-1], wanted=([("head", head, True), ("body", b"ab", False)], FRAME_ERROR))
        self.check(frame(HEADERS, head) + frame(DATA, b"abc", length=4), wanted=([("head", head, True), ("body", b"abc", False)], FRAME_ERROR))
        self.check(frame(HEADERS, head) + frame(0x21, b"abc")[:-1], wanted=([("head", head, True)], FRAME_ERROR))
        self.check(frame(HEADERS, head) + b"\x00", wanted=([("head", head, True)], FRAME_ERROR))
        self.check(frame(0x21, b"", length=(1 << 62) - 1), wanted=([], FRAME_ERROR))

    def test_a_section_longer_than_is_kept(self):
        head = h3lib.encode(GET)
        self.check(frame(HEADERS, head), limit=len(head), wanted=([("head", head, True)], 0))
        self.check(frame(HEADERS, head) + frame(DATA, b"abc"), limit=len(head) - 1, wanted=([("long",)], 0))
        self.check(frame(HEADERS, b"", length=(1 << 62) - 1), wanted=([("long",)], 0))
        self.check(frame(HEADERS, head) + frame(HEADERS, head + b"\x00"), limit=len(head), wanted=([("head", head, True), ("long",)], 0))
        # Nothing after it is told of, whatever it is.
        self.check(frame(HEADERS, head, length=17000) + frame(SETTINGS, b"") + frame(DATA, b"abc"), wanted=([("long",)], 0))
        self.check(frame(DATA, b"", length=(1 << 62) - 1), wanted=([("failed", FRAME_UNEXPECTED)], None))

    def test_streams_of_any_kind(self):
        rng = random.Random(9000)
        head = h3lib.encode(GET)
        for _ in range(int(os.environ.get("H3FUZZ_STREAMS", "400"))):
            data = b""
            for _ in range(rng.randrange(1, 8)):
                kind = rng.choice([HEADERS, DATA, DATA, DATA, 0x21, 0x40, rng.randrange(16), rng.randrange(1 << 20)])
                payload = head if kind == HEADERS else rng.randbytes(rng.choice([0, 1, 5, 70, 300, 5000]))
                data += frame(kind, payload, None if rng.random() < 0.95 else rng.randrange(40000), rng.choice([None, None, 2, 4, 8]) if len(payload) < 64 else None)
            if rng.random() < 0.2:
                data = data[:rng.randrange(len(data) + 1)]
            self.check(data, rng.choice([16384, 16384, len(head), 10]), rng)


class Waiting(Exception):
    """The bytes that would say more have not come."""


def control_meant(data):
    """What a control stream's bytes come to: the error that ends the
    connection, or None and what the client has said so far. An error
    shows when the byte that makes it one has come, and not before."""
    state = {"settled": False, "limit": None, "going": None, "pushes": None}

    def one(kind, length, payload):
        whole = len(payload) == length
        if kind == SETTINGS:
            if state["settled"]:
                return FRAME_UNEXPECTED
            state["settled"] = True
            seen, place = [], 0
            while place < length:
                numbers = []
                for which in (0, 1):
                    if place >= len(payload):
                        raise Waiting()
                    size = 1 << (payload[place] >> 6)
                    if place + size > length:
                        # A number that the frame ends inside of.
                        if whole:
                            return FRAME_ERROR
                        raise Waiting()
                    if place + size > len(payload):
                        raise Waiting()
                    numbers.append(read_varint(payload, place)[0])
                    place += size
                    if which == 0:
                        if place == length:
                            return FRAME_ERROR
                        if numbers[0] in (0, 2, 3, 4, 5) or numbers[0] in seen:
                            return SETTINGS_ERROR
                        if len(seen) >= 16:
                            return EXCESSIVE_LOAD
                        seen.append(numbers[0])
                if numbers[0] == h3lib.MAX_FIELD_SECTION_SIZE:
                    state["limit"] = numbers[1]
            return None
        if not state["settled"]:
            return MISSING_SETTINGS
        if kind in (DATA, HEADERS, PUSH_PROMISE, 2, 6, 8, 9):
            return FRAME_UNEXPECTED
        if kind in (CANCEL_PUSH, GOAWAY, MAX_PUSH_ID):
            if length == 0:
                return FRAME_ERROR
            if not payload:
                raise Waiting()
            size = 1 << (payload[0] >> 6)
            if size > length:
                if whole:
                    return FRAME_ERROR
                raise Waiting()
            if size > len(payload):
                raise Waiting()
            if size < length:
                return FRAME_ERROR
            value = read_varint(payload, 0)[0]
            if kind == CANCEL_PUSH:
                return ID_ERROR
            if kind == GOAWAY:
                if state["going"] is not None and value > state["going"]:
                    return ID_ERROR
                state["going"] = value
            else:
                if state["pushes"] is not None and value < state["pushes"]:
                    return ID_ERROR
                state["pushes"] = value
        if not whole:
            raise Waiting()
        return None

    at = 0
    try:
        while at < len(data):
            try:
                kind, start = read_varint(data, at)
                length, start = read_varint(data, start)
            except IndexError:
                break
            error = one(kind, length, data[start:start + length])
            if error is not None:
                return error
            at = start + length
    except Waiting:
        pass
    return None, state["settled"], state["limit"], state["going"] is not None


class Control(unittest.TestCase):
    def read(self, parts):
        facts = dict(pairs(run("control", packed(parts))))
        if "error" in facts:
            return int(facts["error"])
        return None, facts["settled"] == b"1", int(facts["limit"]) if facts["has_limit"] == b"1" else None, facts["going"] == b"1"

    def check(self, data, wanted=None, rng=None):
        meant = control_meant(data)
        if wanted is not None:
            self.assertEqual(meant, wanted, data[:100])
        ways = [[data], [data[at:at + 1] for at in range(len(data))]] if len(data) < 400 else [[data]]
        if rng is not None:
            ways += [pieces(rng, data) for _ in range(3)]
        for parts in ways:
            self.assertEqual(self.read(parts), meant, (data[:100], [len(part) for part in parts]))

    def test_settings(self):
        self.check(b"", (None, False, None, False))
        self.check(settings(), (None, True, None, False))
        self.check(settings([(1, 0), (6, 16384), (7, 0)]), (None, True, 16384, False))
        self.check(settings([(1, 4096), (7, 100), (0x33, 1), (8, 1), (0x1F * 5 + 0x21, 99), (6, (1 << 62) - 1)]), (None, True, (1 << 62) - 1, False))
        self.check(settings([(6, 0)]), (None, True, 0, False))
        # Settings come first, and once.
        self.check(settings() + settings(), FRAME_UNEXPECTED)
        self.check(settings() + frame(0x21, b"x") + settings([(6, 1)]), FRAME_UNEXPECTED)
        self.check(frame(GOAWAY, b"\x00"), MISSING_SETTINGS)
        self.check(frame(0x21, b"grease"), MISSING_SETTINGS)
        self.check(frame(DATA, b""), MISSING_SETTINGS)
        self.check(frame(MAX_PUSH_ID, b"\x00") + settings(), MISSING_SETTINGS)

    def test_settings_that_may_not_be(self):
        # The ones HTTP/2 had and HTTP/3 has not, and any that comes twice.
        for name in (0, 2, 3, 4, 5):
            self.check(settings([(name, 0)]), SETTINGS_ERROR)
            self.check(settings([(6, 100), (name, 1)]), SETTINGS_ERROR)
        self.check(settings([(6, 100), (6, 100)]), SETTINGS_ERROR)
        self.check(settings([(0x21, 1), (7, 0), (0x21, 2)]), SETTINGS_ERROR)
        self.check(settings([(1, 0), (6, 1), (7, 0), (1, 0)]), SETTINGS_ERROR)
        # As many as are remembered, and one more.
        self.check(settings([(0x40 + index, index) for index in range(64)]), (None, True, None, False))
        self.check(settings([(0x40 + index, index) for index in range(65)]), EXCESSIVE_LOAD)
        # A frame that ends inside a setting.
        self.check(frame(SETTINGS, b"\x06"), FRAME_ERROR)
        self.check(frame(SETTINGS, b"\x06\x40"), FRAME_ERROR)
        self.check(frame(SETTINGS, b"\x40"), FRAME_ERROR)
        self.check(frame(SETTINGS, b"\x06\x01\x07"), FRAME_ERROR)
        self.check(frame(SETTINGS, b"\x06\x01\xc0\x00\x00"), FRAME_ERROR)
        # And one whose end has not come says nothing yet.
        self.check(frame(SETTINGS, b"\x06\x01\x07", length=4), (None, True, 1, False))
        self.check(frame(SETTINGS, b"\x06", length=3), (None, True, None, False))

    def test_frames_after_the_settings(self):
        start = settings([(6, 5000)])
        fine = (None, True, 5000, False)
        # Frames of kinds unknown are passed over, whatever their length.
        self.check(start + frame(0x21, b"grease") + frame(0xF0700, b"\x04u=1") + frame((1 << 62) - 1, b"") + frame(0x21, b"x" * 2000), fine)
        self.check(start + frame(0x21, b"abc", length=(1 << 62) - 1), fine)
        # What a client may say of pushes that this server never makes.
        self.check(start + frame(MAX_PUSH_ID, varint(0)) + frame(MAX_PUSH_ID, varint(7)) + frame(MAX_PUSH_ID, varint(7, 8)), fine)
        self.check(start + frame(MAX_PUSH_ID, varint(7)) + frame(MAX_PUSH_ID, varint(6)), ID_ERROR)
        self.check(start + frame(CANCEL_PUSH, varint(0)), ID_ERROR)
        self.check(start + frame(MAX_PUSH_ID, varint(9)) + frame(CANCEL_PUSH, varint(3)), ID_ERROR)
        # A client that is going away, and may say so again for no more.
        self.check(start + frame(GOAWAY, varint(8)), (None, True, 5000, True))
        self.check(start + frame(GOAWAY, varint(8)) + frame(GOAWAY, varint(8)) + frame(GOAWAY, varint(0)), (None, True, 5000, True))
        self.check(start + frame(GOAWAY, varint(8)) + frame(GOAWAY, varint(9)), ID_ERROR)
        # Each of those is one number and no more.
        for kind in (MAX_PUSH_ID, CANCEL_PUSH, GOAWAY):
            self.check(start + frame(kind, b""), FRAME_ERROR)
            self.check(start + frame(kind, b"\x00\x00"), FRAME_ERROR)
            self.check(start + frame(kind, b"\x40"), FRAME_ERROR)
            self.check(start + frame(kind, varint(5, 8) + b"\x00"), FRAME_ERROR)
        # The frames of a request, and the ones HTTP/2 had.
        for kind in (DATA, HEADERS, PUSH_PROMISE, 2, 6, 8, 9):
            self.check(start + frame(kind, b""), FRAME_UNEXPECTED)
            self.check(start + frame(0x21, b"x") + frame(kind, b"abc"), FRAME_UNEXPECTED)

    def test_control_streams_of_any_kind(self):
        rng = random.Random(9114)
        for _ in range(int(os.environ.get("H3FUZZ_STREAMS", "400")) * 2):
            data = settings([(rng.choice([1, 6, 7, 8, 0x33, 0x21, 0x40, 2, 0]), rng.randrange(1 << rng.choice([0, 6, 14, 30, 62])))
                             for _ in range(rng.choice([0, 1, 2, 3, 20]))]) if rng.random() < 0.9 else b""
            for _ in range(rng.randrange(6)):
                kind = rng.choice([SETTINGS, GOAWAY, GOAWAY, MAX_PUSH_ID, MAX_PUSH_ID, CANCEL_PUSH, 0x21, 0x21, rng.randrange(16), rng.randrange(1 << 20)])
                payload = rng.choice([varint(rng.randrange(1 << rng.choice([0, 6, 14, 30]))), rng.randbytes(rng.randrange(20)), b""])
                data += frame(kind, payload, None if rng.random() < 0.9 else rng.randrange(40), rng.choice([None, None, 2, 4, 8]))
            if rng.random() < 0.3:
                data = data[:rng.randrange(len(data) + 1)]
            self.check(data, rng=rng)

    def test_a_client_s_encoder_has_nothing_to_say(self):
        def error(parts, mode="encoder"):
            return int(dict(pairs(run(mode, packed(parts))))["error"])

        # That it knows the table has no room, as often as it likes.
        self.assertEqual(error([]), 0)
        self.assertEqual(error([b"\x20", b"\x20\x20"]), 0)
        # A capacity above none, entries by any means, and a copy of one.
        for said in (b"\x21", b"\x3f\x00", b"\x3f\xe1\x1f", b"\xc0\x01a", b"\x80\x01a", b"\x41a\x01b", b"\x00", b"\x01"):
            self.assertEqual(error([said]), ENCODER_STREAM_ERROR, said)
            self.assertEqual(error([b"\x20", b"", said]), ENCODER_STREAM_ERROR, said)

    def test_a_client_s_decoder_may_give_streams_up(self):
        def error(parts):
            return int(dict(pairs(run("decoder", packed(parts))))["error"])

        cancels = [h2lib.integer(0x40, 6, stream) for stream in (0, 4, 62, 63, 64, 1000, 1 << 30, (1 << 62) - 4)]
        self.assertEqual(error([]), 0)
        self.assertEqual(error(cancels), 0)
        self.assertEqual(error([bytes([byte]) for byte in b"".join(cancels)]), 0)
        # Nothing was sent that it could acknowledge, and no entry that it
        # could count.
        for said in (b"\x80", b"\x84", b"\xff\x00", b"\x00", b"\x01", b"\x3f\x00"):
            self.assertEqual(error([said]), DECODER_STREAM_ERROR, said)
            self.assertEqual(error(cancels + [said]), DECODER_STREAM_ERROR, said)
            self.assertEqual(error([cancels[5][:1], cancels[5][1:], said]), DECODER_STREAM_ERROR, said)
        # A number with no end, or one past 2^62 - 1.
        self.assertEqual(error([b"\x7f" + b"\x80" * 9]), 0)
        self.assertEqual(error([b"\x7f" + b"\x80" * 10]), DECODER_STREAM_ERROR)
        self.assertEqual(error([b"\x7f" + b"\x80" * 8 + b"\x40"]), DECODER_STREAM_ERROR)


@unittest.skipUnless(OPENSSL, "openssl is not installed")
class Served(Serving, unittest.TestCase):
    """HTTP/3 on one connection: `quiccheck serve` in the mode `http`,
    which answers a request with the request as a backend would be sent
    it."""

    def start(self, greet=True, **options):
        pipe, connection = self.open("http", **options)
        return pipe, connection, Client(connection, greet)

    def reset_of(self, connection, stream):
        """The error the server gives a stream up with."""
        connection.until(lambda: stream in connection.resets)
        return connection.resets[stream]

    def failed(self, connection):
        """The error the server ends the connection with, which is one of
        HTTP/3's."""
        found = self.closed(connection)
        self.assertTrue(found.application, found)
        return found.error

    # Requests.

    def test_a_request(self):
        pipe, connection, client = self.start()
        found = client.response(client.get(b"/a?b=c", [(b"accept", b"*/*"), (b"user-agent", b"test")]))
        self.assertEqual(found.status, 200)
        self.assertEqual(found.content, b"GET /a?b=c HTTP/1.1\r\nhost: example.test\r\naccept: */*\r\nuser-agent: test\r\n\r\n")
        self.assertEqual(found.fields, [(b":status", b"200"), (b"server", b"ratgnix"), (b"date", b"Sun, 06 Nov 1994 08:49:37 GMT"),
                                        (b"content-type", b"text/plain"), (b"content-length", b"%d" % len(found.content))])
        self.assertEqual(found.rest, b"")
        # What answers HEAD says how long the content would be, and has
        # no frame of it.
        stream = client.request([(b":method", b"HEAD")] + GET[1:])
        asked = client.response(stream)
        self.assertEqual((asked.status, asked.get(b"content-length"), asked.content), (200, [b"%d" % len(b"HEAD / HTTP/1.1\r\nhost: example.test\r\n\r\n")], b""))
        self.assertEqual(h3lib.read_frames(connection.streams[stream])[0][-1][0], HEADERS)
        # The server's control stream: what it is, and its settings, which
        # say how long a field section may be and leave the table at
        # nothing. It has no use for an encoder's or a decoder's stream.
        connection.until(lambda: len(connection.streams.get(3, b"")) >= 8)
        self.assertEqual(connection.streams[3], b"\x00" + settings([(h3lib.MAX_FIELD_SECTION_SIZE, 16384)]))
        self.assertNotIn(3, connection.finished)
        self.assertEqual(set(connection.streams) - {0, 3, 4}, set())
        self.assertNotIn("gone", pipe.events)

    def test_requests_however_their_fields_are_written(self):
        rng = random.Random(1)
        pipe, connection, client = self.start(streams=20)
        client.send(6, b"\x02\x20")
        client.send(10, b"\x03" + h2lib.integer(0x40, 6, 400))
        wanted = b"GET /index.html HTTP/1.1\r\nhost: example.test\r\naccept-encoding: gzip, deflate, br\r\ncookie: a=b; c=d\r\n\r\n"
        fields = [(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/index.html"), (b":authority", b"example.test"),
                  (b"accept-encoding", b"gzip, deflate, br"), (b"cookie", b"a=b"), (b"cookie", b"c=d")]
        for round in range(40):
            # More requests than the client was first allowed streams.
            found = client.response(client.request(fields, rng=rng, piece=rng.choice([1100, 7, 1])))
            self.assertEqual((found.status, found.content), (200, wanted), round)
        self.assertNotIn("gone", pipe.events)

    def test_content(self):
        pipe, connection, client = self.start()
        content = pattern(70000)
        head = b"POST /in HTTP/1.1\r\nhost: example.test\r\ncontent-length: 70000\r\n\r\n"
        found = client.response(client.post(b"/in", content))
        self.assertEqual((found.status, found.content), (200, head + content))
        # In frames of any size, with frames of no kind among them.
        stream = client.request([(b":method", b"POST"), (b":scheme", b"https"), (b":path", b"/in"), (b":authority", b"example.test"),
                                 (b"content-length", b"70000")], fin=False)
        rng = random.Random(2)
        at = 0
        while at < len(content):
            size = rng.choice([0, 1, 100, 5000, 20000])
            client.send(stream, frame(0x21, rng.randbytes(rng.randrange(40))) + frame(DATA, content[at:at + size]))
            at += size
        client.send(stream, b"", fin=True)
        found = client.response(stream)
        self.assertEqual((found.status, found.content), (200, head + content))
        # With no length said, it is passed on in chunks, which the end of
        # the stream ends.
        found = client.response(client.post(b"/in", b"abc", length=False))
        self.assertEqual(found.content, b"POST /in HTTP/1.1\r\nhost: example.test\r\ntransfer-encoding: chunked\r\n\r\nabc")
        # A request that does not end with its fields may have content
        # yet, and none comes.
        stream = client.get(b"/late", fin=False)
        client.send(stream, b"", fin=True)
        self.assertEqual(client.response(stream).content, b"GET /late HTTP/1.1\r\nhost: example.test\r\ntransfer-encoding: chunked\r\n\r\n")
        # Counted, and not kept.
        found = client.response(client.post(b"/count", content, length=False))
        self.assertEqual(found.content, b"%d %d\n" % (len(content), sum(content)))
        self.assertNotIn("gone", pipe.events)

    def test_content_of_another_length_than_was_said(self):
        pipe, connection, client = self.start()
        for said, content in ((5, b"abc"), (2, b"abc"), (1, None), (0, b"a")):
            stream = client.request(GET[:1] + [(b":scheme", b"https"), (b":path", b"/"), (b":authority", b"example.test"),
                                               (b"content-length", b"%d" % said)], content)
            self.assertEqual(self.reset_of(connection, stream), MESSAGE_ERROR, (said, content))
        found = client.response(client.post(b"/", b""))
        self.assertEqual(found.status, 200)
        self.assertNotIn("gone", pipe.events)

    def test_trailers(self):
        pipe, connection, client = self.start()
        found = client.response(client.post(b"/in", b"abc", trailers=[(b"x-sum", b"6")]))
        self.assertEqual(found.content, b"POST /in HTTP/1.1\r\nhost: example.test\r\ncontent-length: 3\r\n\r\nabc")
        found = client.response(client.post(b"/in", b"abc", length=False, trailers=[]))
        self.assertEqual(found.status, 200)
        # Trailers that say what trailers may not.
        for trailers in ([(b"content-length", b"3")], [(b":path", b"/")], [(b"X-Upper", b"1")], [(b"host", b"example.test")]):
            stream = client.post(b"/in", b"abc", trailers=trailers)
            self.assertEqual(self.reset_of(connection, stream), MESSAGE_ERROR, trailers)
        self.assertNotIn("gone", pipe.events)

    def test_requests_that_are_not_requests(self):
        pipe, connection, client = self.start(streams=40)
        cases = [
            [(b":method", b"GET"), (b":path", b"/"), (b":authority", b"example.test")],
            GET + [(b":path", b"/again")],
            GET + [(b"Accept", b"*/*")],
            GET + [(b"connection", b"close")],
            GET + [(b"te", b"gzip")],
            GET + [(b"x-a", b"new\nline")],
            [(b"accept", b"*/*")] + GET,
            GET + [(b":status", b"200")],
            [],
        ]
        for fields in cases:
            stream = client.request(fields)
            self.assertEqual(self.reset_of(connection, stream), MESSAGE_ERROR, fields)
            # And it wants no more of the stream.
            connection.until(lambda: stream in connection.stops or connection.complete(stream) or True)
        # A stream that ends before it has said anything, or said enough.
        for said in (b"", frame(0x21, b"grease")):
            stream = client.next
            client.next += 4
            client.send(stream, said, fin=True)
            self.assertEqual(self.reset_of(connection, stream), REQUEST_INCOMPLETE)
        found = client.response(client.get())
        self.assertEqual(found.status, 200)
        self.assertNotIn("gone", pipe.events)

    def test_requests_that_are_refused(self):
        pipe, connection, client = self.start(streams=40)
        cases = [
            (400, GET[:2] + [(b":path", b"no-slash"), (b":authority", b"example.test")]),
            (400, GET[:3]),
            (400, GET + [(b"host", b"other.test")]),
            (405, [(b":method", b"CONNECT"), (b":authority", b"example.test:443")]),
            (417, GET + [(b"expect", b"something")]),
            (431, GET + [(b"x-a", b"b")] * 110),
            (431, GET + [(b"x-a", b"v" * 16200)]),
            (414, GET[:2] + [(b":path", b"/" + b"p" * 9000), (b":authority", b"example.test")]),
        ]
        for status, fields in cases:
            found = client.response(client.request(fields))
            self.assertEqual(found.status, status, fields[:6])
            self.assertEqual(found.content, b"refused\n")
        # A section longer than is kept is refused when its length is
        # read, and the stream is asked to stop, since none of it is.
        stream = client.next
        client.next += 4
        client.send(stream, frame(HEADERS, b"", length=16385) + bytes(1000))
        connection.until(lambda: stream in connection.stops and connection.complete(stream))
        self.assertEqual(connection.stops[stream], EXCESSIVE_LOAD)
        self.assertEqual(client.read(stream).status, 431)
        # One of exactly the length that is kept is read.
        section = h3lib.encode(GET + [(b"x-a", b"v" * 100)] * 3 + [(b"x-b", b"")])
        section += h3lib.lines([(b"x-c", b"v" * (16384 - len(section) - 7))])
        self.assertEqual(len(section), 16384)
        stream = client.next
        client.next += 4
        client.send(stream, frame(HEADERS, section), fin=True)
        self.assertEqual(client.response(stream).status, 431)
        # A request with content is answered at once, and its content is
        # not waited for.
        stream = client.request(GET + [(b"host", b"other.test"), (b"content-length", b"100000")], fin=False)
        found = client.response(stream)
        self.assertEqual(found.status, 400)
        connection.until(lambda: stream in connection.stops)
        self.assertEqual(connection.stops[stream], NO_ERROR)
        # The client gives the rest up, as it was asked to, and the
        # response is no less whole for it.
        client.reset(stream, NO_ERROR)
        self.drain(connection)
        self.assertNotIn(stream, connection.resets)
        found = client.response(client.get())
        self.assertEqual(found.status, 200)
        self.assertNotIn("gone", pipe.events)

    def test_a_response_as_a_backend_gives_it(self):
        pipe, connection, client = self.start()
        given = (b"HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\nContent-Length: 9\r\nConnection: close\r\nSet-Cookie: a=b\r\n"
                 b"X-Mixed: Case\r\nVary: accept-encoding\r\n\r\nnot here\n")
        found = client.response(client.post(b"/respond", given))
        self.assertEqual(found.fields, [(b":status", b"404"), (b"content-type", b"text/html"), (b"set-cookie", b"a=b"), (b"x-mixed", b"Case"),
                                        (b"vary", b"accept-encoding"), (b"content-length", b"9")])
        self.assertEqual(found.content, b"not here\n")
        found = client.response(client.post(b"/respond", b"HTTP/1.1 204 No Content\r\nServer: origin\r\n\r\n"))
        self.assertEqual((found.fields, found.content), ([(b":status", b"204"), (b"server", b"origin")], b""))
        found = client.response(client.post(b"/respond", b"not a response\r\n\r\n"))
        self.assertEqual(found.status, 502)
        # An interim response comes before the final one.
        found = client.response(client.get(b"/proceed"))
        self.assertEqual(found.sections[0], [(b":status", b"100")])
        self.assertEqual((len(found.sections), found.status), (2, 200))

    def test_a_long_response(self):
        pipe, connection, client = self.start(own={"MAX_STREAM_DATA_LOCAL": 1 << 24})
        found = client.response(client.get(b"/bytes/700000"), timeout=30)
        self.assertEqual((found.status, found.get(b"content-length")), (200, [b"700000"]))
        self.assertEqual(found.content, pattern(700000))
        found = client.response(client.get(b"/bytes/0"))
        self.assertEqual((found.status, found.content), (200, b""))

    def test_a_request_given_up(self):
        pipe, connection, client = self.start()
        # Before it is all there: the stream is given up the other way too.
        stream = client.post(b"/in", b"abc", fin=False)
        client.reset(stream)
        self.assertEqual(self.reset_of(connection, stream), REQUEST_CANCELLED)
        # A response that the client wants no more of.
        stream = client.get(b"/bytes/5000000")
        connection.until(lambda: len(connection.streams.get(stream, b"")) > 10000)
        client.stop(stream)
        self.assertEqual(self.reset_of(connection, stream), REQUEST_CANCELLED)
        found = client.response(client.get())
        self.assertEqual(found.status, 200)
        self.assertNotIn("gone", pipe.events)

    # What ends the connection.

    def test_frames_that_end_the_connection(self):
        head = frame(HEADERS, h3lib.encode(GET))
        tail = frame(HEADERS, h3lib.encode([(b"x-sum", b"1")]))
        cases = [
            (FRAME_UNEXPECTED, frame(DATA, b"abc")),
            (FRAME_UNEXPECTED, head + tail + frame(DATA, b"abc")),
            (FRAME_UNEXPECTED, head + tail + tail),
            (FRAME_UNEXPECTED, head + frame(SETTINGS, b"")),
            (FRAME_UNEXPECTED, frame(GOAWAY, b"\x00")),
            (FRAME_UNEXPECTED, head + frame(PUSH_PROMISE, b"\x00")),
            (FRAME_UNEXPECTED, head + frame(MAX_PUSH_ID, b"\x00")),
            (FRAME_UNEXPECTED, head + frame(CANCEL_PUSH, b"\x00")),
            (FRAME_UNEXPECTED, frame(2, b"")),
            (FRAME_ERROR, head[:-1]),
            (FRAME_ERROR, head + frame(DATA, b"abc", length=4)),
            (FRAME_ERROR, head + b"\x00"),
            (DECOMPRESSION_FAILED, frame(HEADERS, b"")),
            (DECOMPRESSION_FAILED, frame(HEADERS, b"\x01\x00" + h3lib.lines(GET))),
            (DECOMPRESSION_FAILED, frame(HEADERS, prefix() + indexed(0, static=False))),
            (DECOMPRESSION_FAILED, frame(HEADERS, prefix() + indexed(99))),
            (DECOMPRESSION_FAILED, frame(HEADERS, h3lib.encode(GET) + b"\x21a\x81\x18")),
            (DECOMPRESSION_FAILED, head + frame(DATA, b"") + frame(HEADERS, prefix() + b"\x10")),
        ]
        for error, said in cases:
            with self.subTest(said=said[:20]):
                pipe, connection, client = self.start()
                client.send(0, said, fin=True)
                self.assertEqual(self.failed(connection), error)
                self.assertEqual(self.ended(pipe), "ended error=%d by_peer=0 application=1" % error)
                pipe.close()

    def test_streams_of_one_way(self):
        def opened(*streams, greet=False):
            pipe, connection, client = self.start(greet=greet)
            for number, said in enumerate(streams):
                client.send(2 + 4 * number, said)
            return pipe, connection, client

        fine = b"\x00" + settings()
        cases = [
            # One of each kind, and none that is pushed.
            (STREAM_CREATION_ERROR, [fine, fine]),
            (STREAM_CREATION_ERROR, [b"\x02", b"\x03", b"\x02"]),
            (STREAM_CREATION_ERROR, [b"\x03", b"\x03"]),
            (STREAM_CREATION_ERROR, [fine, b"\x01\x00"]),
            (STREAM_CREATION_ERROR, [b"\x40\x01"]),
            # What a control stream may not say.
            (MISSING_SETTINGS, [b"\x00" + frame(GOAWAY, b"\x00")]),
            (FRAME_UNEXPECTED, [fine + settings()]),
            (FRAME_UNEXPECTED, [fine + frame(DATA, b"")]),
            (FRAME_UNEXPECTED, [fine + frame(HEADERS, h3lib.encode(GET))]),
            (SETTINGS_ERROR, [b"\x00" + settings([(4, 65535)])]),
            (SETTINGS_ERROR, [b"\x00" + settings([(6, 1), (6, 1)])]),
            (FRAME_ERROR, [b"\x00" + frame(SETTINGS, b"\x06")]),
            (ID_ERROR, [fine + frame(CANCEL_PUSH, b"\x00")]),
            (ID_ERROR, [fine + frame(MAX_PUSH_ID, b"\x05") + frame(MAX_PUSH_ID, b"\x04")]),
            # What QPACK's streams may not.
            (ENCODER_STREAM_ERROR, [fine, b"\x02\x3f\xe1\x1f"]),
            (ENCODER_STREAM_ERROR, [fine, b"\x02\x20\xc0\x01a"]),
            (DECODER_STREAM_ERROR, [fine, b"\x02", b"\x03\x80"]),
            (DECODER_STREAM_ERROR, [fine, b"\x03\x40\x01"]),
        ]
        for error, streams in cases:
            with self.subTest(streams=streams):
                pipe, connection, client = opened(*streams)
                self.assertEqual(self.failed(connection), error)
                pipe.close()
        # None of the three may end, either way a stream ends.
        for which in range(3):
            for reset in (False, True):
                pipe, connection, client = opened(fine, b"\x02\x20", b"\x03")
                self.assertEqual(client.response(client.get()).status, 200)
                if reset:
                    client.reset(2 + 4 * which, NO_ERROR)
                else:
                    client.send(2 + 4 * which, b"", fin=True)
                self.assertEqual(self.failed(connection), CLOSED_CRITICAL_STREAM, (which, reset))
                pipe.close()
        # A stream of a kind unknown is not read, and does no harm, in one
        # piece or a byte at a time.
        pipe, connection, client = opened(fine, b"\x40\x21 a stream of no kind")
        connection.until(lambda: 6 in connection.stops)
        self.assertEqual(connection.stops[6], STREAM_CREATION_ERROR)
        self.assertEqual(client.response(client.get()).status, 200)
        client.send(10, b"\x80", piece=1)
        client.send(10, b"\x00\x01", piece=1)
        self.assertNotIn(10, connection.stops)
        client.send(10, b"\x00more", piece=1)
        connection.until(lambda: 10 in connection.stops)
        self.assertEqual(client.response(client.get()).status, 200)
        self.assertNotIn("gone", pipe.events)
        # Requests need not wait for the client's settings, and a control
        # stream may say a good deal that means nothing here.
        pipe, connection, client = opened()
        self.assertEqual(client.response(client.get()).status, 200)
        said = b"\x00" + settings([(1, 4096), (6, 1 << 20), (7, 16), (0x33, 1), (0x21 + 0x1F * 3, 7)])
        said += frame(0x21, b"grease") * 300 + frame(0xF0700, b"\x00u=3") + frame(MAX_PUSH_ID, b"\x08") + frame(GOAWAY, b"\x00")
        client.send(2, said, piece=37)
        self.assertEqual(client.response(client.get()).status, 200)
        self.assertNotIn("gone", pipe.events)

    # Whatever comes.

    def test_requests_under_loss(self):
        for seed in range(int(os.environ.get("H3FUZZ_LOSSES", "4"))):
            rng = random.Random(seed)

            def lose(way, data):
                if rng.random() >= 0.1 or not ready[0]:
                    return False
                return rng.choice([True, "twice", "late"])

            ready = [False]
            pipe, connection, client = self.start(lose=lose, own={"MAX_STREAM_DATA_LOCAL": 1 << 24})
            ready[0] = True
            content = pattern(30000)
            self.deliver(connection, 0, frame(HEADERS, h3lib.encode([(b":method", b"POST"), (b":scheme", b"https"), (b":path", b"/count"),
                                                                    (b":authority", b"example.test")])) + frame(DATA, content))
            self.deliver(connection, 4, frame(HEADERS, h3lib.encode([(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/bytes/200000"),
                                                                    (b":authority", b"example.test")])))
            connection.until(lambda: connection.complete(0) and connection.complete(4), 60)
            self.assertEqual(client.read(0).content, b"%d %d\n" % (len(content), sum(content)), seed)
            self.assertEqual(client.read(4).content, pattern(200000), seed)
            self.assertNotIn("gone", pipe.events)
            pipe.close()

    def test_streams_of_any_kind_do_no_harm(self):
        rng = random.Random(int(os.environ.get("H3FUZZ_SEED", "11")))
        known = {FRAME_UNEXPECTED, FRAME_ERROR, DECOMPRESSION_FAILED, STREAM_CREATION_ERROR, CLOSED_CRITICAL_STREAM, MISSING_SETTINGS,
                 SETTINGS_ERROR, ID_ERROR, ENCODER_STREAM_ERROR, DECODER_STREAM_ERROR, EXCESSIVE_LOAD}
        ended, answered = set(), 0
        for round in range(int(os.environ.get("H3FUZZ_CONNECTIONS", "40"))):
            pipe, connection, client = self.start(greet=False, streams=rng.choice([4, 100]))
            head = frame(HEADERS, h3lib.encode(rng.choice([GET, GET + [(b"content-length", b"3")], GET[:2], GET + [(b"X", b"y")]]), rng))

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
                                    lambda: connection.send(ONE, quiclib.PING)])()
                    if rng.random() < 0.3:
                        self.drain(connection)
                self.drain(connection)
            except Closed as found:
                # An error of HTTP/3's, or the transport's for a frame
                # about a stream in a state it cannot be in.
                self.assertTrue((found.application and found.error in known)
                                or (not found.application and found.error in (quiclib.STREAM_STATE_ERROR, quiclib.FINAL_SIZE_ERROR,
                                                                              quiclib.STREAM_LIMIT_ERROR)), found)
                ended.add((found.application, found.error))
            except socket.timeout:
                pass
            for stream in connection.streams:
                if stream % 4 == 0 and connection.complete(stream):
                    answered += client.read(stream).status in (200, 400, 431)
            pipe.wait(1)
            pipe.wait(100000)
            self.assertIn("gone", pipe.events)
            pipe.close()
        self.assertGreater(len(ended), 3)
        self.assertGreater(answered, 20)

    # A client that is not this one.

    def curl(self, relay, *args):
        out = os.path.join(self.directory, "body")
        done = subprocess.run(["curl", "-sS", "--http3-only", "--cacert", self.certificate, "--resolve",
                               "example.test:%d:127.0.0.1" % relay.port, "-o", out, "-w", "%{http_code} %{http_version}", *args],
                              capture_output=True, timeout=60)
        self.assertEqual(relay.failure, None)
        self.assertEqual((done.returncode, done.stderr), (0, b""))
        with open(out, "rb") as source:
            return done.stdout, source.read()

    @unittest.skipUnless(shutil.which("curl") and b"HTTP3" in subprocess.run(["curl", "-V"], capture_output=True).stdout,
                         "needs a curl that speaks HTTP/3")
    def test_requests_from_curl(self):
        relay = Relay(self.command("http", {}))
        self.addCleanup(relay.close)
        relay.start()
        url = "https://example.test:%d" % relay.port
        said, content = self.curl(relay, url + "/a?b=c", "-H", "X-Mixed: Case")
        self.assertEqual(said, b"200 3")
        lines = content.split(b"\r\n")
        self.assertEqual(lines[:2], [b"GET /a?b=c HTTP/1.1", b"host: example.test:%d" % relay.port])
        self.assertIn(b"x-mixed: Case", lines)
        self.assertIn(b"accept: */*", lines)
        self.assertEqual(lines[-2:], [b"", b""])

    @unittest.skipUnless(shutil.which("curl") and b"HTTP3" in subprocess.run(["curl", "-V"], capture_output=True).stdout,
                         "needs a curl that speaks HTTP/3")
    def test_content_to_and_from_curl(self):
        content = pattern(1500000)
        source = os.path.join(self.directory, "upload")
        with open(source, "wb") as out:
            out.write(content)
        for path, args, wanted in (
            ("/bytes/3000000", [], pattern(3000000)),
            ("/count", ["--data-binary", "@" + source], b"%d %d\n" % (len(content), sum(content))),
            ("/count", ["-T", source, "-X", "POST"], b"%d %d\n" % (len(content), sum(content))),
            ("/head", ["-I"], b""),
        ):
            with self.subTest(path=path, args=args[:1]):
                relay = Relay(self.command("http", {}))
                self.addCleanup(relay.close)
                relay.start()
                said, got = self.curl(relay, "https://example.test:%d%s" % (relay.port, path), *args)
                self.assertEqual(said, b"200 3")
                if "-I" in args:
                    # The head that answers HEAD, as curl saw it.
                    self.assertTrue(got.startswith(b"HTTP/3 200"), got)
                    self.assertIn(b"\r\nserver: ratgnix\r\n", got)
                    self.assertRegex(got, rb"\r\ncontent-length: [1-9][0-9]*\r\n")
                else:
                    self.assertEqual(got, wanted)
                relay.close()

    @unittest.skipUnless(shutil.which("curl") and b"HTTP3" in subprocess.run(["curl", "-V"], capture_output=True).stdout,
                         "needs a curl that speaks HTTP/3")
    def test_the_static_table_is_the_one_curl_has(self):
        # The tests' table is read from the crate's, so a row that is wrong
        # there is wrong here too. curl has a table of its own.
        rows = [(name, value) for name, value in h3lib.STATIC if not name.startswith(b":")]
        self.assertEqual(len(rows), 74)
        names = []
        for name, _ in rows:
            if name not in names and name != b"content-length":
                names.append(name)

        def served(*args):
            relay = Relay(self.command("http", {}))
            self.addCleanup(relay.close)
            relay.start()
            head = os.path.join(self.directory, "head")
            found = self.curl(relay, *[arg.replace("URL", "https://example.test:%d" % relay.port) if isinstance(arg, str) else arg
                                       for arg in args], "-D", head)
            relay.close()
            with open(head, "rb") as source:
                return found, source.read()

        def answer(given):
            source = os.path.join(self.directory, "given")
            with open(source, "wb") as out:
                out.write(given)
            (said, content), head = served("URL/respond", "--data-binary", "@" + source)
            self.assertEqual((said, content), (b"200 3", b""))
            lines = head.split(b"\r\n")
            self.assertEqual((lines[0].strip(), lines[-2:]), (b"HTTP/3 200", [b"", b""]))
            return [(name, value.strip()) for name, _, value in (line.partition(b":") for line in lines[1:-2])]

        # What the server writes as a row of the table, curl reads as that
        # row: every row that is a field with its value.
        fields = [row for row in rows if row[0] != b"content-length"] + [(b"content-length", b"0")]
        given = b"HTTP/1.1 200 OK\r\n" + b"".join(name + b": " + value + b"\r\n" for name, value in fields) + b"\r\n"
        self.assertEqual(answer(given), fields)
        # And every name, with a value the table has not.
        fields = [(name, b"zz9") for name in names] + [(b"content-length", b"0")]
        given = b"HTTP/1.1 200 OK\r\n" + b"".join(name + b": " + value + b"\r\n" for name, value in fields) + b"\r\n"
        self.assertEqual(answer(given), fields)
        # Every status the table has that can be the last word.
        statuses = sorted(int(value) for name, value in h3lib.STATIC if name == b":status" and int(value) >= 200)
        self.assertEqual(statuses, [200, 204, 206, 302, 304, 400, 403, 404, 421, 425, 500, 503])
        for status in statuses:
            source = os.path.join(self.directory, "given")
            with open(source, "wb") as out:
                # A 204 with a length is no response to the proxy.
                out.write(b"HTTP/1.1 %d Said\r\n%s\r\n" % (status, b"" if status in (204, 304) else b"Content-Length: 0\r\n"))
            (said, content), head = served("URL/respond", "--data-binary", "@" + source)
            self.assertEqual((said, content), (b"%d 3" % status, b""))
        # What curl writes as a row, the server reads as that row. curl
        # chooses how to write a field, so this shows the rows it uses.
        args = []
        for name, value in rows:
            args += ["-H", (name + (b": " + value if value else b";")).decode()]
        (said, content), head = served("URL/", *args)
        self.assertEqual(said, b"200 3")
        lines = content.split(b"\r\n")
        self.assertEqual((lines[0], lines[-2:]), (b"GET / HTTP/1.1", [b"", b""]))
        got = [(name, value.strip()) for name, _, value in (line.partition(b":") for line in lines[1:-2])]
        self.assertEqual(got[0][0], b"host")
        self.assertEqual(sorted(got[1:]), sorted(rows))
        for method in ("DELETE", "OPTIONS", "PUT", "POST"):
            (said, content), head = served("URL/", "-X", method)
            self.assertEqual((said, content.split(b"\r\n")[0]), (b"200 3", b"%s / HTTP/1.1" % method.encode()))


if __name__ == "__main__":
    unittest.main()
