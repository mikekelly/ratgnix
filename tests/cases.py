"""Requests a proxy must refuse, shared by the unit and end-to-end tests."""

# The cases whose head is fine and whose body is refused. The backend may
# already have been sent the head by then.
BAD_BODY = {
    "bad chunk size",
    "chunk size with a sign",
    "chunk size with a prefix",
    "chunk size overflow",
    "chunk with bare LF",
    "chunk longer than its size",
    "bad trailer",
}

# The cases whose head parses and whose path is refused when it is normalized.
BAD_PATH = {"above the root", "encoded above the root", "encoded NUL", "bad escape"}

REJECTED = [
    # (what, request bytes, status)
    ("length and chunked", b"POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 400),
    ("chunked and length", b"POST /echo HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\n", 400),
    ("two lengths", b"POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\nabcd", 400),
    ("length list", b"POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: 4, 4\r\n\r\nabcd", 400),
    ("signed length", b"POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: +4\r\n\r\nabcd", 400),
    ("hex length", b"POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: 0x4\r\n\r\nabcd", 400),
    ("huge length", b"POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: 99999999999999999999\r\n\r\n", 400),
    ("empty length", b"POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length:\r\n\r\n", 400),
    ("two codings", b"POST /echo HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n", 501),
    ("coding in odd case with junk", b"POST /echo HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: \x0bchunked\r\n\r\n0\r\n\r\n", 400),
    ("two coding fields", b"POST /echo HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 400),
    ("chunked in HTTP/1.0", b"POST /echo HTTP/1.0\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 400),
    ("space before colon", b"GET /echo HTTP/1.1\r\nHost: a\r\nContent-Length : 0\r\n\r\n", 400),
    ("folded line", b"GET /echo HTTP/1.1\r\nHost: a\r\nX-A: 1\r\n folded\r\n\r\n", 400),
    ("bare LF", b"GET /echo HTTP/1.1\nHost: a\n\n", 400),
    ("bare LF in a field", b"GET /echo HTTP/1.1\r\nHost: a\r\nX-A: 1\nX-B: 2\r\n\r\n", 400),
    ("bare CR in a field", b"GET /echo HTTP/1.1\r\nHost: a\r\nX-A: 1\rX-B: 2\r\n\r\n", 400),
    ("NUL in a field", b"GET /echo HTTP/1.1\r\nHost: a\r\nX-A: 1\x002\r\n\r\n", 400),
    ("no colon", b"GET /echo HTTP/1.1\r\nHost: a\r\nnocolon\r\n\r\n", 400),
    ("empty name", b"GET /echo HTTP/1.1\r\nHost: a\r\n: value\r\n\r\n", 400),
    ("no host", b"GET /echo HTTP/1.1\r\n\r\n", 400),
    ("two hosts", b"GET /echo HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", 400),
    ("bad host", b"GET /echo HTTP/1.1\r\nHost: a/b\r\n\r\n", 400),
    ("host with userinfo", b"GET /echo HTTP/1.1\r\nHost: user@a\r\n\r\n", 400),
    ("HTTP/2.0", b"GET /echo HTTP/2.0\r\nHost: a\r\n\r\n", 505),
    ("HTTP/1.2", b"GET /echo HTTP/1.2\r\nHost: a\r\n\r\n", 505),
    ("lowercase version", b"GET /echo http/1.1\r\nHost: a\r\n\r\n", 400),
    ("two spaces", b"GET  /echo HTTP/1.1\r\nHost: a\r\n\r\n", 400),
    ("tab in request line", b"GET\t/echo HTTP/1.1\r\nHost: a\r\n\r\n", 400),
    ("no version", b"GET /echo\r\nHost: a\r\n\r\n", 400),
    ("connect", b"CONNECT a:443 HTTP/1.1\r\nHost: a\r\n\r\n", 405),
    ("asterisk", b"OPTIONS * HTTP/1.1\r\nHost: a\r\n\r\n", 400),
    ("fragment", b"GET /echo#frag HTTP/1.1\r\nHost: a\r\n\r\n", 400),
    ("high byte in target", b"GET /ech\xc3\xb6 HTTP/1.1\r\nHost: a\r\n\r\n", 400),
    ("other scheme", b"GET ftp://a/echo HTTP/1.1\r\nHost: a\r\n\r\n", 400),
    ("above the root", b"GET /../echo HTTP/1.1\r\nHost: a\r\n\r\n", 400),
    ("encoded above the root", b"GET /a/%2e%2e/%2E%2E/echo HTTP/1.1\r\nHost: a\r\n\r\n", 400),
    ("encoded NUL", b"GET /echo%00 HTTP/1.1\r\nHost: a\r\n\r\n", 400),
    ("bad escape", b"GET /echo%zz HTTP/1.1\r\nHost: a\r\n\r\n", 400),
    ("long target", b"GET /" + b"a" * 8200 + b" HTTP/1.1\r\nHost: a\r\n\r\n", 414),
    ("long head", b"GET /echo HTTP/1.1\r\nHost: a\r\n" + b"X-Pad: " + b"a" * 4000 + b"\r\n" + (b"X-Pad: " + b"b" * 4000 + b"\r\n") * 4 + b"\r\n", 431),
    ("many fields", b"GET /echo HTTP/1.1\r\nHost: a\r\n" + b"X-N: 1\r\n" * 100 + b"\r\n", 431),
    ("bad chunk size", b"POST /echo HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nhello\r\n0\r\n\r\n", 400),
    ("chunk size with a sign", b"POST /echo HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n-5\r\nhello\r\n0\r\n\r\n", 400),
    ("chunk size with a prefix", b"POST /echo HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0x5\r\nhello\r\n0\r\n\r\n", 400),
    ("chunk size overflow", b"POST /echo HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n10000000000000005\r\nhello\r\n0\r\n\r\n", 400),
    ("chunk with bare LF", b"POST /echo HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n5\nhello\n0\n\n", 400),
    ("chunk longer than its size", b"POST /echo HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloX\r\n0\r\n\r\n", 400),
    ("bad trailer", b"POST /echo HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nbad trailer\r\n\r\n", 400),
]
