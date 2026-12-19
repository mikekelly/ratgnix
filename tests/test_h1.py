"""Tests of the HTTP/1 core alone, through tools/h1check.

These run without sockets, so they can try far more inputs than the
end-to-end tests: every answer here is one call into the `http` crate.
"""

import itertools
import random
import re
import struct
import subprocess
import unittest

from cases import BAD_BODY, BAD_PATH, REJECTED
from harness import H1CHECK, chunked, request

TOKEN = re.compile(rb"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")


def unescape(text):
    return re.sub(rb"\\x([0-9a-f]{2})", lambda found: bytes([int(found.group(1), 16)]), text)


def facts(output):
    found = {"fields": []}
    for line in output.split(b"\n"):
        if not line:
            continue
        key, value = line.split(b"=", 1)
        if key.startswith(b"field"):
            name, value = value.split(b"=", 1)
            found["fields"].append((int(key[5:]), unescape(name), unescape(value)))
        else:
            found[key.decode()] = unescape(value)
    return found


def check(mode, data, *args):
    done = subprocess.run([H1CHECK, mode, *args], input=data, capture_output=True)
    assert done.returncode == 0, (done.returncode, mode, data[:200])
    return facts(done.stdout)


def check_requests(inputs):
    packed = b"".join(struct.pack("<I", len(data)) + data for data in inputs)
    done = subprocess.run([H1CHECK, "requests"], input=packed, capture_output=True)
    assert done.returncode == 0, done.returncode
    blocks = done.stdout.split(b"\n--\n")
    assert len(blocks) == len(inputs) + 1, (len(blocks), len(inputs))
    return [facts(block) for block in blocks[:-1]]


def strict_head(head):
    """An independent reading of a request head the proxy wrote: the method,
    the target and the fields, or an AssertionError."""
    assert head.endswith(b"\r\n\r\n"), head[-20:]
    lines = head[:-4].split(b"\r\n")
    method, target, version = lines[0].split(b" ")
    assert TOKEN.fullmatch(method) and re.fullmatch(rb"/[\x21-\x7e]*", target) and version == b"HTTP/1.1", lines[0]
    fields = []
    for line in lines[1:]:
        assert b"\r" not in line and b"\n" not in line and b"\0" not in line, line
        name, value = line.split(b":", 1)
        assert TOKEN.fullmatch(name), line
        assert re.fullmatch(rb"[\t\x20-\x7e\x80-\xff]*", value), line
        fields.append((name.lower(), value.strip(b" \t")))
    return method, target, fields


class HeadScanner(unittest.TestCase):
    def verify(self, cases):
        packed = bytearray()
        expected = []
        for data, start in cases:
            packed += struct.pack("<II", len(data), start) + data
            index = data.find(b"\r\n\r\n", start)
            bare = re.compile(rb"(?<!\r)\n").search(data, start)
            expected.append((index + 4 if index >= 0 else 0, bool(bare)))
        output = subprocess.check_output([H1CHECK, "scans"], input=packed, timeout=15)
        self.assertEqual(len(output), 5 * len(expected))
        for i, result in enumerate(struct.iter_unpack("<IB", output)):
            self.assertEqual(result, expected[i], cases[i])

    def test_exhaustive_short_inputs_at_every_offset(self):
        # These are the three distinct behavior classes of a scanned byte.
        self.verify([(bytes(text), offset) for n in range(8)
                     for text in itertools.product(b"\r\nX", repeat=n) for offset in range(n + 2)])

    def test_resume_at_every_split(self):
        cases = []
        for text in (request() + b"\n", request() + request(), b"a\r\r\n\r\n\r\n",
                     b"GET / HTTP/1.1\nHost: x\r\n\r\n", b"abc\r\nx\r", bytes(range(256)) + request()):
            for cut in range(len(text) + 1):
                cases.append((text[:cut], 0))
                if b"\r\n\r\n" not in text[:cut]:
                    cases.append((text, max(0, cut - 3)))
        self.verify(cases)


class Requests(unittest.TestCase):
    def test_authority_forms(self):
        hosts = ["[::]", "[::1]:65535", "[2001:db8:1:2:3:4:5:6]:80",
                 "[::ffff:192.0.2.1]", "example.test:00080", "ex%41mple.test", "example.test:0"]
        for host, found in zip(hosts, check_requests([request(host=h) for h in hosts])):
            self.assertEqual(found["status"], b"0", host)
            self.assertEqual(found["authority"], host.encode(), host)

    def test_accepted(self):
        found = check("request", b"POST /a/b?c=d HTTP/1.1\r\nhOsT: Example.test:8080\r\nContent-Length: 0012\r\nX-A:  padded \t\r\n\r\nrest")
        self.assertEqual(found["status"], b"0")
        self.assertEqual(found["method"], b"POST")
        self.assertEqual(found["target"], b"/a/b?c=d")
        self.assertEqual(found["path"], b"/a/b")
        self.assertEqual(found["authority"], b"Example.test:8080")
        self.assertEqual((found["has_length"], found["length"], found["chunked"]), (b"1", b"12", b"0"))
        self.assertIn((0, b"X-A", b"padded"), found["fields"])
        method, target, fields = strict_head(found["out"])
        self.assertEqual((method, target), (b"POST", b"/a/b?c=d"))
        self.assertEqual([value for name, value in fields if name == b"host"], [b"example.test"])
        self.assertEqual([value for name, value in fields if name == b"content-length"], [b"12"])

    def test_versions_and_closing(self):
        for head, minor, close in (
            (b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", b"1", b"0"),
            (b"GET / HTTP/1.1\r\nHost: a\r\nConnection: Close\r\n\r\n", b"1", b"1"),
            (b"GET / HTTP/1.1\r\nHost: a\r\nConnection: keep-alive, CLOSE\r\n\r\n", b"1", b"1"),
            (b"GET / HTTP/1.0\r\n\r\n", b"0", b"1"),
            (b"GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n", b"0", b"1"),
        ):
            found = check("request", head)
            self.assertEqual((found["status"], found["minor"], found["close"]), (b"0", minor, close), head)

    def test_rejected(self):
        inputs = [data for _, data, _ in REJECTED]
        for (what, data, status), found in zip(REJECTED, check_requests(inputs)):
            if what in BAD_BODY:
                # The head is fine. The body is what gets refused.
                body = data.split(b"\r\n\r\n", 1)[1]
                self.assertEqual(found["status"], b"0", what)
                self.assertEqual(check("body", body, "chunked", "0", "3")["state"], b"2", what)
            elif what in BAD_PATH:
                self.assertEqual(found["status"], b"0", what)
                self.assertEqual(check("normalize", found["path"])["path"], b"refused", what)
            else:
                self.assertEqual(found["status"], str(status).encode(), what)

    def test_incomplete(self):
        self.assertEqual(check("request", b"GET / HTTP/1.1\r\nHost: a\r\n")["status"], b"incomplete")
        self.assertEqual(check("request", b"")["status"], b"incomplete")
        self.assertEqual(check("request", b"GET / HTTP/1.1\r\nX: " + b"a" * 17000)["status"], b"431")

    def test_every_single_byte_change(self):
        """Changing any one byte of a request to any value gives either a
        refusal or a request that an independent parser reads the same way."""
        seed = b"POST /a/b?c=d HTTP/1.1\r\nHost: a.test\r\nContent-Length: 5\r\nConnection: x-y\r\nX-Y: 1\r\n\r\n"
        inputs = []
        for at in range(len(seed)):
            for value in range(256):
                if value != seed[at]:
                    inputs.append(seed[:at] + bytes([value]) + seed[at + 1:])
        accepted = 0
        for data, found in zip(inputs, check_requests(inputs)):
            if found["status"] == b"0":
                accepted += 1
                self.assert_faithful(data, found)
            else:
                self.assertIn(found["status"], (b"400", b"405", b"414", b"417", b"431", b"501", b"505", b"incomplete"), data)
        self.assertGreater(accepted, 1000)

    def assert_faithful(self, data, found):
        """What was written out says what was read in, and nothing else."""
        self.assertEqual(found["full"], b"0", data)
        method, target, fields = strict_head(found["out"])
        self.assertEqual(method, found["method"], data)
        original = found["target"]
        self.assertEqual(target, original if original.startswith(b"/") else b"/" + original, data)
        names = [name for name, _ in fields]
        self.assertEqual(names.count(b"host"), 1, data)
        lengths = [value for name, value in fields if name == b"content-length"]
        codings = [value for name, value in fields if name == b"transfer-encoding"]
        if found["chunked"] == b"1":
            self.assertEqual((lengths, codings), ([], [b"chunked"]), data)
        elif found["has_length"] == b"1":
            self.assertEqual((lengths, codings), ([found["length"]], []), data)
        else:
            self.assertEqual((lengths, codings), ([], []), data)
        for gone in (b"connection", b"keep-alive", b"proxy-connection", b"proxy-authorization",
                     b"te", b"upgrade", b"trailer", b"expect"):
            self.assertNotIn(gone, names, data)
        # Mirror only the configured transformations in h1check. Comparing
        # lists also catches dropped, reordered and repeated fields.
        expected = [(name.lower(), value) for kind, name, value in found["fields"]
                    if kind == 0 and name.lower() not in (b"x-fixed", b"host", b"x-forwarded-for")]
        authority = found["authority"].lower()
        if authority.startswith(b"["):
            host = authority[:authority.index(b"]") + 1]
        else:
            host = authority.split(b":", 1)[0]
        chain = [value for kind, _, value in found["fields"] if kind == 3 and value]
        expected.extend([(b"host", host or b"backend:1"),
                         (b"x-forwarded-for", b", ".join(chain + [b"192.0.2.7"])),
                         (b"x-fixed", b"yes")])
        if lengths:
            expected.append((b"content-length", lengths[0]))
        elif codings:
            expected.append((b"transfer-encoding", codings[0]))
        self.assertEqual(fields, expected, data)

    def test_round_trip_preserves_duplicates_and_treats_the_query_separately(self):
        inputs = [request(target=target, headers=[("X-T", "a--"), ("X-t", "b"), ("X-T", "a--"),
                                                 ("X-Fixed", "ignore"), ("X-Forwarded-For", "")])
                  for target in ("/echo?", "http://[::1]:8080", "https://Example.test?q=/path", "//a")]
        for data, found in zip(inputs, check_requests(inputs)):
            self.assertEqual(found["status"], b"0")
            self.assert_faithful(data, found)

    def test_mutated_requests(self):
        seeds = [
            request(target="/echo?a=b", headers=[("Accept", "*/*"), ("X-Forwarded-For", "1.2.3.4")]),
            request("POST", "/echo", headers=[("Content-Type", "text/plain"), ("Content-Length", "11")]),
            request("POST", "/echo", headers=[("Transfer-Encoding", "chunked"), ("Trailer", "X-Sum")]),
            request("HEAD", "/bytes/100", headers=[("Connection", "close, X-Y"), ("X-Y", "1"), ("Keep-Alive", "1")]),
            b"GET http://example.test:8080/chunked/100/7?q#x HTTP/1.1\r\nHost: example.test\r\n\r\n",
            request("PUT", "/pool/echo", headers=[("Expect", "100-continue"), ("Content-Length", "3")]),
            b"OPTIONS /x HTTP/1.0\r\nConnection: keep-alive\r\n\r\n",
        ]
        spice = [b"\r", b"\n", b"\r\n", b"\0", b" ", b"\t", b":", b",", b";", b"%", b"/", b"..", b"chunked", b"Content-Length: 3\r\n", b"Transfer-Encoding: chunked\r\n", b"Host: x\r\n", b"\r\n\r\n", b"\xff", b"HTTP/1.1", b"Connection: ", b"99999999999999999999", b"[::1]", b"@", b"%2e%2e/", b"%00"]
        rng = random.Random(20261218)
        inputs = []
        for _ in range(60000):
            data = bytearray(rng.choice(seeds))
            for _ in range(rng.randint(1, 5)):
                kind = rng.randint(0, 5)
                at = rng.randrange(len(data) + 1)
                if kind == 0 and at < len(data):
                    data[at] = rng.randrange(256)
                elif kind == 1:
                    data[at:at] = rng.choice(spice)
                elif kind == 2:
                    del data[at:at + rng.randint(1, 8)]
                elif kind == 3:
                    end = rng.randrange(at, len(data) + 1)
                    data[at:at] = data[at:end]
                elif kind == 4:
                    data[at:at] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 6)))
                else:
                    other = rng.choice(seeds)
                    cut = rng.randrange(len(other))
                    data[at:at] = other[cut:cut + rng.randint(1, 30)]
            inputs.append(bytes(data))
        accepted = 0
        for data, found in zip(inputs, check_requests(inputs)):
            if found["status"] == b"0":
                accepted += 1
                self.assert_faithful(data, found)
        self.assertGreater(accepted, 2000)
        self.assertLess(accepted, 55000)


class Bodies(unittest.TestCase):
    def test_chunked_bodies_in_any_fragments(self):
        rng = random.Random(7)
        for round in range(60):
            body = bytes(rng.randrange(256) for _ in range(rng.choice((0, 1, 2, 15, 16, 17, 255, 1000, 5000))))
            encoded = []
            at = 0
            while at < len(body):
                size = rng.randint(1, 700)
                piece = body[at:at + size]
                at += size
                digits = ("%x" if rng.random() < 0.5 else "%X") % len(piece)
                digits = "0" * rng.randint(0, 16 - len(digits)) + digits if rng.random() < 0.2 else digits
                extension = b";" + bytes(rng.choice(b"abc=;\"\t ") for _ in range(rng.randint(0, 20))) if rng.random() < 0.3 else b""
                encoded.append(digits.encode() + extension + b"\r\n" + piece + b"\r\n")
            trailer = b"X-Sum: 1\r\nX-Other: 2\r\n" if rng.random() < 0.3 else b""
            encoded = b"".join(encoded) + b"0\r\n" + trailer + b"\r\n"
            after = b"GET / HTTP/1.1\r\n"
            for step in (1, 2, 3, 7, 61, 100000):
                found = check("body", encoded + after, "chunked", "0", str(step))
                self.assertEqual(found["state"], b"1", (round, step, encoded[:80]))
                self.assertEqual(found["data"], body, (round, step))
                self.assertEqual(int(found["consumed"]), len(encoded), (round, step))
                self.assertEqual(int(found["total"]), len(body), (round, step))

    def test_bad_chunked_bodies(self):
        for body in (
            b"zz\r\n",
            b"\r\n",
            b" 5\r\nhello\r\n0\r\n\r\n",
            b"5 \r\nhello\r\n0\r\n\r\n",
            b"5\rhello\r\n0\r\n\r\n",
            b"5\nhello\r\n0\r\n\r\n",
            b"5\r\nhello\n0\r\n\r\n",
            b"5\r\nhello\r\r0\r\n\r\n",
            b"5\r\nhelloX\r\n0\r\n\r\n",
            b"00000000000000005\r\nhello\r\n0\r\n\r\n",
            b"5;" + b"x" * 65 + b"\r\nhello\r\n0\r\n\r\n",
            b"5;a\0b\r\nhello\r\n0\r\n\r\n",
            b"0\r\nbad trailer\r\n\r\n",
            b"0\r\nX : 1\r\n\r\n",
            b"0\r\nX: 1\n\r\n",
            b"0\r\n" + b"X-Pad: " + b"a" * 5000 + b"\r\n\r\n",
            b"0\r\n" + b"X: 1\r\n" * 800 + b"\r\n",
        ):
            for step in (1, 5, 100000):
                self.assertEqual(check("body", body, "chunked", "0", str(step))["state"], b"2", (body[:40], step))

    def test_unfinished_chunked_bodies_ask_for_more(self):
        whole = b"5\r\nhello\r\n3;x=y\r\nabc\r\n0\r\nX-T: 1\r\n\r\n"
        for cut in range(len(whole)):
            found = check("body", whole[:cut], "chunked", "0", "4")
            self.assertEqual(found["state"], b"0", cut)
            self.assertTrue(b"helloabc".startswith(found["data"]), cut)

    def test_body_by_length(self):
        data = bytes(range(256)) * 4
        for length in (0, 1, 100, 1024):
            for step in (1, 7, 100000):
                found = check("body", data, "length", str(length), str(step))
                self.assertEqual((found["state"], found["data"]), (b"1", data[:length]), (length, step))
                self.assertEqual(int(found["consumed"]), length)
        self.assertEqual(check("body", data, "length", "2000", "7")["state"], b"0")

    def test_largest_chunk_size(self):
        found = check("body", b"ffffffffffffffff\r\nhello", "chunked", "0", "2")
        self.assertEqual((found["state"], found["data"], found["total"]), (b"0", b"hello", b"5"))

    def test_body_until_close(self):
        found = check("body", b"anything at all", "close", "0", "4")
        self.assertEqual((found["state"], found["data"]), (b"0", b"anything at all"))

    def test_chunked_length_is_independent_of_unused_argument(self):
        raw = b"3\r\nhey\r\n0\r\n\r\nnext"
        for length in ("0", "1", "18446744073709551615"):
            found = check("body", raw, "chunked", length, "1")
            self.assertEqual((found["state"], found["data"], int(found["consumed"])),
                             (b"1", b"hey", len(raw) - 4), length)


class Paths(unittest.TestCase):
    def test_normalize(self):
        for path, expected in (
            (b"/", b"/"),
            (b"/a/b", b"/a/b"),
            (b"/a/./b/../c//d/%2e%2E/e%41", b"/a/c/eA"),
            (b"/a/..", b"/"),
            (b"/a/../", b"/"),
            (b"/a/b/.", b"/a/b/"),
            (b"//a", b"/a"),
            (b"/a%2Fb", b"/a/b"),
            (b"/a%2f..%2f..%2fb", b"refused"),
            (b"/..", b"refused"),
            (b"/../a", b"refused"),
            (b"/a/../../b", b"refused"),
            (b"/%2e%2e", b"refused"),
            (b"/%2E./a", b"refused"),
            (b"/a%00", b"refused"),
            (b"/a%1f", b"refused"),
            (b"/a%20b", b"/a b"),
            (b"/a%7f", b"refused"),
            (b"/a%5Cb", b"refused"),
            (b"/a\\b", b"refused"),
            (b"/a%", b"refused"),
            (b"/a%4", b"refused"),
            (b"/a%zz", b"refused"),
            (b"/...", b"/..."),
            (b"/.a/..b", b"/.a/..b"),
            (b"/a%25b", b"/a%b"),
        ):
            self.assertEqual(check("normalize", path)["path"], expected, path)

    def test_normalized_paths_never_climb(self):
        rng = random.Random(3)
        parts = [b"a", b"..", b".", b"", b"%2e", b"%2E%2e", b"b%2f", b"%2f..", b"c", b".%2e", b"%5c", b"..%2f"]
        for _ in range(400):
            path = b"/" + b"/".join(rng.choice(parts) for _ in range(rng.randint(0, 8)))
            found = check("normalize", path)["path"]
            if found != b"refused":
                self.assertTrue(found.startswith(b"/"), path)
                self.assertNotIn(b"..", found.split(b"/"), path)
                self.assertNotIn(b".", found.split(b"/"), path)
                self.assertNotIn(b"//", found, path)


class Responses(unittest.TestCase):
    def test_framing(self):
        NO_BODY, BY_LENGTH, BY_CHUNKS, BY_CLOSE = b"0", b"1", b"2", b"3"
        for head, to_head, body in (
            (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", False, BY_LENGTH),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", False, BY_LENGTH),
            (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", False, BY_CHUNKS),
            (b"HTTP/1.1 200 OK\r\n\r\n", False, BY_CLOSE),
            (b"HTTP/1.0 200 OK\r\n\r\n", False, BY_CLOSE),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", True, NO_BODY),
            (b"HTTP/1.1 204 No Content\r\n\r\n", False, NO_BODY),
            (b"HTTP/1.1 205 Reset Content\r\nContent-Length: 0\r\n\r\n", False, BY_LENGTH),
            (b"HTTP/1.1 205 Reset Content\r\nTransfer-Encoding: chunked\r\n\r\n", False, BY_CHUNKS),
            (b"HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked\r\n\r\n", False, NO_BODY),
            (b"HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n", False, NO_BODY),
            (b"HTTP/1.1 200 \r\nContent-Length: 5\r\n\r\n", False, BY_LENGTH),
        ):
            found = check("response", head, *(["head"] if to_head else []))
            self.assertEqual(found["ok"], b"1", head)
            self.assertEqual(found["body"], body, head)

    def test_refused(self):
        for head in (
            b"HTTP/1.1 205 Reset Content\r\nContent-Length: 1\r\n\r\n",
            b"HTTP/1.1 200 OK\nContent-Length: 5\n\n\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
            b"HTTP/1.1 20 OK\r\n\r\n",
            b"HTTP/1.1 2000 OK\r\n\r\n",
            b"HTTP/1.1 099 OK\r\n\r\n",
            b"HTTP/1.2 200 OK\r\n\r\n",
            b"HTTP/1.1 200\r\n\r\n",
            b"HTTP/1.1 100 Continue\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 103 Early Hints\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"HTTP/2.0 200 OK\r\n\r\n",
            b"HTTP/1.1  200 OK\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nX : 1\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nX: 1\r\n folded\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nX: a\0b\r\n\r\n",
            b"ICY 200 OK\r\n\r\n",
        ):
            self.assertEqual(check("response", head)["ok"], b"0", head)


if __name__ == "__main__":
    unittest.main()
