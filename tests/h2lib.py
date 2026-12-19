"""HTTP/2 for tests, written apart from the proxy's own: HPACK both ways,
frames, and a client that says exactly what a test tells it to."""

import pathlib
import re
import socket
import struct
import time

SOURCE = (pathlib.Path(__file__).resolve().parent.parent / "crates" / "h2" / "src" / "tables.rt").read_text()


def _array(name):
    body = re.search(r"pub static %s: \[\w+; \d+\] = \[(.*?)\];" % name, SOURCE, re.S).group(1)
    return [int(text, 0) for text in re.findall(r"0x[0-9a-f]+|\d+", body)]


def _arms(name):
    body = re.search(r"pub fn %s\(.*?\{\n    match index \{(.*?)\n    \}" % name, SOURCE, re.S).group(1)
    return {int(index): text.encode() for index, text in re.findall(r'(\d+) => b"([^"]*)",', body)}


# The Huffman code and the static table come from the file the proxy is built
# from. test_h2.py checks them against what the RFC fixes about them.
CODE = _array("CODE")
BITS = _array("CODE_BITS")
_names = _arms("static_name")
_values = _arms("static_value")
STATIC = [(_names[index], _values.get(index, b"")) for index in range(1, 62)]
_SYMBOL = {(BITS[symbol], CODE[symbol]): symbol for symbol in range(256)}

MAX_TABLE = 4096
MAX_LIST = 16384
MAX_LIST_FIELDS = 128
MAX_INTEGER = 1 << 24

DECODED, MALFORMED, TOO_LARGE = 0, 1, 2


class Malformed(Exception):
    pass


class TooLarge(Exception):
    pass


def huffman(text):
    bits = 0
    count = 0
    for byte in text:
        bits = bits << BITS[byte] | CODE[byte]
        count += BITS[byte]
    pad = -count % 8
    bits = bits << pad | (1 << pad) - 1
    return bits.to_bytes((count + pad) // 8, "big")


def integer(first, bits, value):
    mask = (1 << bits) - 1
    if value < mask:
        return bytes([first | value])
    out = [first | mask]
    value -= mask
    while value >= 128:
        out.append(value & 0x7F | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def string(text, coded=False):
    if coded:
        text = huffman(text)
        return integer(0x80, 7, len(text)) + text
    return integer(0, 7, len(text)) + text


class Table:
    """A dynamic table, newest entry first."""

    def __init__(self):
        self.entries = []
        self.limit = MAX_TABLE

    def size(self):
        return sum(len(name) + len(value) + 32 for name, value in self.entries)

    def resize(self, limit):
        self.limit = limit
        while self.size() > self.limit:
            self.entries.pop()

    def insert(self, name, value):
        self.entries.insert(0, (name, value))
        while self.size() > self.limit:
            self.entries.pop()

    def get(self, index):
        """The field at an index of the whole address space, or None."""
        if 1 <= index <= len(STATIC):
            return STATIC[index - 1]
        index -= len(STATIC) + 1
        if 0 <= index < len(self.entries):
            return self.entries[index]
        return None


def _read_integer(block, at, bits):
    if at >= len(block):
        raise Malformed("an integer is missing")
    mask = (1 << bits) - 1
    value = block[at] & mask
    at += 1
    if value < mask:
        return value, at
    shift = 0
    while True:
        if at >= len(block) or shift > 21:
            raise Malformed("an integer has no end")
        byte = block[at]
        at += 1
        value += (byte & 0x7F) << shift
        shift += 7
        if value > MAX_INTEGER:
            raise Malformed("an integer is too large")
        if not byte & 0x80:
            return value, at


def _read_string(block, at, room):
    if at >= len(block):
        raise Malformed("a string is missing")
    coded = block[at] & 0x80
    length, at = _read_integer(block, at, 7)
    if length > len(block) - at:
        raise Malformed("a string is cut short")
    source = block[at : at + length]
    at += length
    if not coded:
        if length > room:
            raise TooLarge()
        return source, at
    out = bytearray()
    code = 0
    count = 0
    for byte in source:
        for shift in range(7, -1, -1):
            code = code << 1 | byte >> shift & 1
            count += 1
            if (count, code) in _SYMBOL:
                if len(out) >= room:
                    raise TooLarge()
                out.append(_SYMBOL[(count, code)])
                code = 0
                count = 0
            elif count == 30:
                raise Malformed("the end-of-string symbol")
    if count > 7 or code != (1 << count) - 1:
        raise Malformed("bad padding")
    return bytes(out), at


def decode(block, table):
    """The header list of a block, as (name, value) pairs. Raises Malformed
    or TooLarge at the same point the proxy is meant to stop."""
    fields = []
    size = 0
    length = 0
    at = 0
    seen = False
    updates = 0
    while at < len(block):
        first = block[at]
        if first & 0xE0 == 0x20:
            limit, at = _read_integer(block, at, 5)
            updates += 1
            if seen or limit > MAX_TABLE or updates > 2:
                raise Malformed("a table size update")
            table.resize(limit)
            continue
        seen = True
        if len(fields) >= MAX_LIST_FIELDS:
            raise TooLarge()
        room = MAX_LIST - length
        adds = first & 0xC0 == 0x40
        if first & 0x80:
            index, at = _read_integer(block, at, 7)
            found = table.get(index)
            if found is None:
                raise Malformed("an index")
            name, value = found
            if len(name) + len(value) > room:
                raise TooLarge()
        else:
            index, at = _read_integer(block, at, 6 if adds else 4)
            if index == 0:
                name, at = _read_string(block, at, room)
            else:
                found = table.get(index)
                if found is None:
                    raise Malformed("an index")
                name = found[0]
                if len(name) > room:
                    raise TooLarge()
            value, at = _read_string(block, at, room - len(name))
        size += len(name) + len(value) + 32
        if size > MAX_LIST:
            raise TooLarge()
        if adds:
            table.insert(name, value)
        fields.append((name, value))
        length += len(name) + len(value)
    return fields


def encode(fields, coded=False):
    """A header block of literals that leave the table alone."""
    return b"".join(b"\x00" + string(name, coded) + string(value, coded) for name, value in fields)


# Frames.

DATA, HEADERS, PRIORITY, RST_STREAM, SETTINGS, PUSH_PROMISE, PING, GOAWAY, WINDOW_UPDATE, CONTINUATION = range(10)
END_STREAM, ACK, END_HEADERS, PADDED, HAS_PRIORITY = 0x1, 0x1, 0x4, 0x8, 0x20
NO_ERROR, PROTOCOL_ERROR, INTERNAL_ERROR, FLOW_CONTROL_ERROR, SETTINGS_TIMEOUT = 0, 1, 2, 3, 4
STREAM_CLOSED, FRAME_SIZE_ERROR, REFUSED_STREAM, CANCEL, COMPRESSION_ERROR = 5, 6, 7, 8, 9
ENHANCE_YOUR_CALM = 11
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def frame(kind, flags, stream, payload=b""):
    return struct.pack(">I", len(payload))[1:] + bytes([kind, flags]) + struct.pack(">I", stream) + payload


def settings(pairs=(), ack=False):
    return frame(SETTINGS, ACK if ack else 0, 0, b"".join(struct.pack(">HI", key, value) for key, value in pairs))


def window_update(stream, increment):
    return frame(WINDOW_UPDATE, 0, stream, struct.pack(">I", increment))


def rst_stream(stream, code):
    return frame(RST_STREAM, 0, stream, struct.pack(">I", code))


def parse_frames(data):
    """The complete frames at the start of `data`, and what is left."""
    frames = []
    at = 0
    while len(data) - at >= 9:
        length = int.from_bytes(data[at : at + 3], "big")
        if len(data) - at - 9 < length:
            break
        kind, flags = data[at + 3], data[at + 4]
        stream = int.from_bytes(data[at + 5 : at + 9], "big") & 0x7FFFFFFF
        frames.append((kind, flags, stream, data[at + 9 : at + 9 + length]))
        at += 9 + length
    return frames, data[at:]


class Closed(Exception):
    """The proxy closed the connection."""


class Response:
    def __init__(self):
        self.heads = []
        self.body = b""
        self.trailers = None
        self.ended = False
        self.reset = None

    @property
    def fields(self):
        return self.heads[-1] if self.heads else []

    @property
    def status(self):
        return int(dict(self.fields)[b":status"]) if self.heads else None

    def get(self, name):
        return [value for key, value in self.fields if key == name]


class Connection:
    """One HTTP/2 connection to the proxy. Nothing is sent that a test did
    not ask for, except the answers that keep a connection alive: settings
    and ping acknowledgements and, unless `credit` is off, window updates."""

    def __init__(self, port, preface=True, own_settings=(), credit=True, timeout=5, sock=None):
        self.socket = sock or socket.create_connection(("127.0.0.1", port), timeout=timeout)
        self.socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.timeout = timeout
        self.pending = b""
        self.table = Table()
        self.credit = credit
        self.frames = []
        self.responses = {}
        self.settings = {}
        self.settings_acked = False
        self.goaway = None
        self.block = None
        self.window = 65535
        self.windows = {}
        self.next_stream = 1
        self.closed = False
        if preface:
            self.send(PREFACE + settings(own_settings))

    def close(self):
        self.socket.close()

    def send(self, data):
        try:
            self.socket.sendall(data)
        except OSError:
            self.closed = True

    def response(self, stream):
        return self.responses.setdefault(stream, Response())

    def headers(self, fields, end_stream=True, stream=None, coded=False, flags=None, block=None):
        """Sends a request head in one frame. Returns the stream."""
        if stream is None:
            stream = self.next_stream
            self.next_stream += 2
        if block is None:
            block = encode(fields, coded)
        if flags is None:
            flags = END_HEADERS | (END_STREAM if end_stream else 0)
        self.send(frame(HEADERS, flags, stream, block))
        return stream

    def get(self, path=b"/", authority=b"example.test", extra=(), **more):
        fields = [(b":method", b"GET"), (b":scheme", b"http"), (b":path", path), (b":authority", authority)]
        return self.headers(fields + list(extra), **more)

    def post(self, path, body, authority=b"example.test", extra=(), length=True, pieces=16384):
        fields = [(b":method", b"POST"), (b":scheme", b"http"), (b":path", path), (b":authority", authority)]
        if length:
            fields.append((b"content-length", b"%d" % len(body)))
        stream = self.headers(fields + list(extra), end_stream=False)
        self.data(stream, body, pieces=pieces)
        return stream

    def data(self, stream, body, end_stream=True, pieces=16384):
        """Sends a body, waiting for the proxy's window when it runs out."""
        at = 0
        while True:
            size = min(pieces, len(body) - at)
            last = at + size == len(body)
            if size > 0:
                deadline = time.monotonic() + self.timeout
                while min(self.window, self.windows.get(stream, self.settings.get(4, 65535))) < size:
                    if time.monotonic() > deadline:
                        raise TimeoutError("no window for stream %d" % stream)
                    self.read_some()
                    if self.response(stream).reset is not None or self.response(stream).ended:
                        return
                self.window -= size
                self.windows[stream] = self.windows.get(stream, self.settings.get(4, 65535)) - size
            self.send(frame(DATA, END_STREAM if last and end_stream else 0, stream, body[at : at + size]))
            at += size
            if last:
                return

    def read_some(self, wait=None):
        """Reads once and handles whatever frames are complete. Returns
        False when nothing came in time."""
        if self.closed:
            raise Closed()
        self.socket.settimeout(self.timeout if wait is None else wait)
        try:
            data = self.socket.recv(65536)
        except socket.timeout:
            return False
        except OSError:
            data = b""
        if not data:
            self.closed = True
            raise Closed()
        frames, self.pending = parse_frames(self.pending + data)
        for one in frames:
            self.handle(*one)
        return True

    def handle(self, kind, flags, stream, payload):
        self.frames.append((kind, flags, stream, payload))
        assert len(payload) <= 16384, "a frame larger than the default limit"
        if self.block is not None:
            assert kind == CONTINUATION and stream == self.block[0], "a header block was interrupted"
        if kind == SETTINGS:
            assert stream == 0
            if flags & ACK:
                assert payload == b""
                self.settings_acked = True
            else:
                assert len(payload) % 6 == 0
                for at in range(0, len(payload), 6):
                    key, value = struct.unpack(">HI", payload[at : at + 6])
                    if key == 4:
                        for other in self.windows:
                            self.windows[other] += value - self.settings.get(4, 65535)
                    self.settings[key] = value
                self.send(settings(ack=True))
        elif kind == PING:
            assert stream == 0 and len(payload) == 8
            if not flags & ACK:
                self.send(frame(PING, ACK, 0, payload))
        elif kind == GOAWAY:
            assert stream == 0 and len(payload) >= 8
            self.goaway = struct.unpack(">II", payload[:8])
        elif kind == WINDOW_UPDATE:
            assert len(payload) == 4
            increment = struct.unpack(">I", payload)[0] & 0x7FFFFFFF
            assert increment > 0
            if stream == 0:
                self.window += increment
            else:
                self.windows[stream] = self.windows.get(stream, self.settings.get(4, 65535)) + increment
        elif kind == RST_STREAM:
            assert stream != 0 and len(payload) == 4
            if self.response(stream).reset is None:
                self.response(stream).reset = struct.unpack(">I", payload)[0]
        elif kind in (HEADERS, CONTINUATION):
            assert stream != 0 and not flags & (PADDED | HAS_PRIORITY)
            if kind == HEADERS:
                self.block = [stream, b"", flags & END_STREAM]
            else:
                assert self.block is not None, "a continuation of nothing"
            self.block[1] += payload
            if flags & END_HEADERS:
                stream, block, ends = self.block
                self.block = None
                fields = decode(block, self.table)
                for name, value in fields:
                    assert name == name.lower(), name
                    assert name not in (b"connection", b"transfer-encoding", b"keep-alive", b"upgrade"), name
                response = self.response(stream)
                assert not response.ended, "a head after the end of a stream"
                if response.heads and not dict(response.heads[-1]).get(b":status", b"").startswith(b"1"):
                    response.trailers = fields
                    assert ends, "trailers that don't end the stream"
                else:
                    assert fields and fields[0][0] == b":status", fields[:1]
                    response.heads.append(fields)
                if ends:
                    response.ended = True
        elif kind == DATA:
            assert stream != 0 and not flags & PADDED
            response = self.response(stream)
            assert response.heads and not response.ended, "data outside a response"
            response.body += payload
            if flags & END_STREAM:
                response.ended = True
            if self.credit and payload:
                self.send(window_update(0, len(payload)))
                if not flags & END_STREAM:
                    self.send(window_update(stream, len(payload)))
        else:
            raise AssertionError("an unexpected frame of type %d" % kind)

    def wait(self, stream, timeout=None):
        """The response on a stream, once it has ended or been reset."""
        deadline = time.monotonic() + (self.timeout if timeout is None else timeout)
        response = self.response(stream)
        while not response.ended and response.reset is None:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("stream %d never ended" % stream)
            try:
                self.read_some(left)
            except Closed:
                if response.ended or response.reset is not None:
                    break
                raise
        return response

    def wait_goaway(self, timeout=None):
        """The error code of the GOAWAY the proxy sends, or None if it just
        closes or says nothing in time."""
        deadline = time.monotonic() + (self.timeout if timeout is None else timeout)
        while self.goaway is None:
            left = deadline - time.monotonic()
            if left <= 0:
                return None
            try:
                self.read_some(left)
            except Closed:
                break
        return None if self.goaway is None else self.goaway[1]

    def wait_closed(self, timeout=None):
        deadline = time.monotonic() + (self.timeout if timeout is None else timeout)
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                return False
            try:
                self.read_some(left)
            except Closed:
                return True

    def ping(self, payload=b"testping"):
        """Sends a ping and waits for its acknowledgement."""
        first = len(self.frames)
        self.send(frame(PING, 0, 0, payload))
        deadline = time.monotonic() + self.timeout
        while not any(kind == PING and flags & ACK and data == payload for kind, flags, _, data in self.frames[first:]):
            if time.monotonic() > deadline:
                raise TimeoutError("no ping acknowledgement")
            self.read_some(max(0.0, deadline - time.monotonic()))
