"""HTTP/3 for tests, written apart from the proxy's own: QPACK both ways
for a table that has no room, frames, and a client on quiclib's connection
that says exactly what a test tells it to."""

import pathlib
import re

import h2lib
from h2lib import Malformed, TooLarge
from quiclib import ONE, read_varint, reset_stream, stop_sending, stream as stream_frame, varint

SOURCE = (pathlib.Path(__file__).resolve().parent.parent / "crates" / "h3" / "src" / "tables.rt").read_text()


def _arms(name):
    body = re.search(r"pub fn %s\(.*?\{\n    match index \{(.*?)\n    \}" % name, SOURCE, re.S).group(1)
    return {int(index): text.encode() for index, text in re.findall(r'(\d+) => b"([^"]*)",', body)}


# The static table comes from the file the proxy is built from. test_h3.py
# checks it against what the RFC fixes about it.
_names = _arms("static_name")
_values = _arms("static_value")
STATIC = [(_names[index], _values.get(index, b"")) for index in range(len(_names))]

DATA, HEADERS, CANCEL_PUSH, SETTINGS, PUSH_PROMISE, GOAWAY, MAX_PUSH_ID = 0x0, 0x1, 0x3, 0x4, 0x5, 0x7, 0xD
CONTROL, PUSH, ENCODER, DECODER = 0, 1, 2, 3
NO_ERROR, GENERAL_PROTOCOL_ERROR, INTERNAL_ERROR, STREAM_CREATION_ERROR, CLOSED_CRITICAL_STREAM = range(0x100, 0x105)
FRAME_UNEXPECTED, FRAME_ERROR, EXCESSIVE_LOAD, ID_ERROR, SETTINGS_ERROR, MISSING_SETTINGS = range(0x105, 0x10B)
REQUEST_REJECTED, REQUEST_CANCELLED, REQUEST_INCOMPLETE, MESSAGE_ERROR = range(0x10B, 0x10F)
DECOMPRESSION_FAILED, ENCODER_STREAM_ERROR, DECODER_STREAM_ERROR = 0x200, 0x201, 0x202
TABLE_CAPACITY, MAX_FIELD_SECTION_SIZE, BLOCKED_STREAMS = 1, 6, 7

# What the proxy keeps of one field section, and of one request's fields.
MAX_SECTION = 16384
MAX_LIST_FIELDS = h2lib.MAX_LIST_FIELDS


# Frames.

def frame(kind, payload=b"", length=None, size=None):
    """A frame. `length` is what it says its payload's length is, if not
    the truth, and `size` how many bytes it says that in."""
    return varint(kind) + varint(len(payload) if length is None else length, size) + payload


def settings(pairs=()):
    return frame(SETTINGS, b"".join(varint(name) + varint(value) for name, value in pairs))


def read_frames(data):
    """The whole frames at the start of `data`, as (type, payload), and
    the bytes after them."""
    found, at = [], 0
    while at < len(data):
        try:
            kind, start = read_varint(data, at)
            length, start = read_varint(data, start)
        except IndexError:
            break
        if start + length > len(data):
            break
        found.append((kind, data[start:start + length]))
        at = start + length
    return found, data[at:]


# QPACK: field sections.

def prefix(required=0, base=0, sign=False):
    return h2lib.integer(0, 8, required) + h2lib.integer(0x80 if sign else 0, 7, base)


def indexed(index, static=True):
    return h2lib.integer(0x80 | (0x40 if static else 0), 6, index)


def named(index, value, coded=False, never=False, static=True):
    return h2lib.integer(0x40 | (0x20 if never else 0) | (0x10 if static else 0), 4, index) + h2lib.string(value, coded)


def literal(name, value, coded=False, never=False, coded_name=None):
    coded_name = coded if coded_name is None else coded_name
    text = h2lib.huffman(name) if coded_name else name
    return h2lib.integer(0x20 | (0x10 if never else 0) | (0x08 if coded_name else 0), 3, len(text)) + text + h2lib.string(value, coded)


def lines(fields, rng=None, coded=False):
    """Field lines. With `rng`, each field is written in one of the ways
    it can be, picked at random; without, as a literal."""
    out = b""
    for name, value in fields:
        ways = [lambda: literal(name, value, coded)]
        if rng is not None:
            ways = [lambda: literal(name, value, rng.random() < 0.5, rng.random() < 0.2, rng.random() < 0.5)]
            names = [index for index, (known, _) in enumerate(STATIC) if known == name]
            if names:
                index = rng.choice(names)
                ways.append(lambda: named(index, value, rng.random() < 0.5, rng.random() < 0.2))
            exact = [index for index, known in enumerate(STATIC) if known == (name, value)]
            if exact:
                ways.append(lambda: indexed(rng.choice(exact)))
                ways.append(lambda: indexed(rng.choice(exact)))
        out += (rng.choice(ways) if rng is not None else ways[0])()
    return out


def encode(fields, rng=None, coded=False):
    """A field section that needs nothing of the dynamic table."""
    return prefix() + lines(fields, rng, coded)


def _read_integer(block, at, bits):
    """An integer of up to 62 bits."""
    if at >= len(block):
        raise Malformed("an integer is missing")
    mask = (1 << bits) - 1
    value = block[at] & mask
    at += 1
    if value < mask:
        return value, at
    shift = 0
    while True:
        if at >= len(block) or shift > 56:
            raise Malformed("an integer has no end")
        byte = block[at]
        at += 1
        value += (byte & 0x7F) << shift
        shift += 7
        if value >= 1 << 62:
            raise Malformed("an integer is too large")
        if not byte & 0x80:
            return value, at


def _read_raw(block, at, bits):
    """A string as it lies in the block: whether it is coded, and its bytes."""
    if at >= len(block):
        raise Malformed("a string is missing")
    coded = bool(block[at] & 1 << bits)
    length, at = _read_integer(block, at, bits)
    if length > len(block) - at:
        raise Malformed("a string is cut short")
    return coded, block[at:at + length], at + length


def transcode(block, fields=MAX_LIST_FIELDS, room=None):
    """The HPACK block of literals that says what a field section says, as
    the proxy rewrites one. Raises Malformed for what is not a section,
    and TooLarge at the field after the last that is kept, or at the
    first that takes the block past `room` bytes."""
    required, at = _read_integer(block, 0, 8)
    if required != 0:
        raise Malformed("an entry is required of a table that has none")
    if at >= len(block) or block[at] & 0x80:
        raise Malformed("a base below nothing")
    _, at = _read_integer(block, at, 7)
    out = b""
    count = 0
    while at < len(block):
        if count >= fields:
            raise TooLarge()
        count += 1
        first = block[at]
        if first & 0x80:
            index, at = _read_integer(block, at, 6)
            if not first & 0x40 or index >= len(STATIC):
                raise Malformed("an index")
            out += b"\x00" + h2lib.string(STATIC[index][0]) + h2lib.string(STATIC[index][1])
        elif first & 0x40:
            index, at = _read_integer(block, at, 4)
            if not first & 0x10 or index >= len(STATIC):
                raise Malformed("an index")
            coded, value, at = _read_raw(block, at, 7)
            out += b"\x00" + h2lib.string(STATIC[index][0]) + h2lib.integer(0x80 if coded else 0, 7, len(value)) + value
        elif first & 0x20:
            coded_name, name, at = _read_raw(block, at, 3)
            coded, value, at = _read_raw(block, at, 7)
            out += (b"\x00" + h2lib.integer(0x80 if coded_name else 0, 7, len(name)) + name
                    + h2lib.integer(0x80 if coded else 0, 7, len(value)) + value)
        else:
            raise Malformed("the dynamic table")
        if room is not None and len(out) > room:
            raise TooLarge()
    return out


def decode(block):
    """The fields of a section, as (name, value) pairs. Raises Malformed or
    TooLarge where the proxy is meant to stop."""
    return h2lib.decode(transcode(block), h2lib.Table())


# A client.

class Response:
    def __init__(self):
        # Field sections in order: any interim responses, then the final
        # one, then trailers if there are any.
        self.sections = []
        self.content = b""
        self.rest = b""

    @property
    def fields(self):
        final = [fields for fields in self.sections if not dict(fields).get(b":status", b"").startswith(b"1")]
        return final[0] if final else []

    @property
    def status(self):
        return int(dict(self.fields).get(b":status", b"0"))

    def get(self, name):
        return [value for found, value in self.fields if found == name]


GET = [(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/"), (b":authority", b"example.test")]


class Client:
    """HTTP/3 on a quiclib.Connection that has shaken hands. The client's
    control stream is stream 2, and its requests are streams 0, 4, 8..."""

    def __init__(self, connection, greet=True):
        self.connection = connection
        self.next = 0
        self.sent = {}
        if greet:
            self.send(2, b"\x00" + settings(), fin=False)

    def send(self, stream, data, fin=False, piece=1100):
        """Sends bytes on a stream, after what was sent on it before."""
        offset = self.sent.get(stream, 0)
        self.sent[stream] = offset + len(data)
        self.connection.stream_send(stream, data, fin, offset, piece)

    def request(self, fields, content=None, fin=True, trailers=None, stream=None, rng=None, coded=False, piece=1100):
        """Sends a request and returns its stream. `content` of None is a
        request with no DATA frame at all."""
        if stream is None:
            stream = self.next
            self.next += 4
        data = frame(HEADERS, encode(fields, rng, coded))
        if content is not None:
            data += frame(DATA, content)
        if trailers is not None:
            data += frame(HEADERS, encode(trailers, rng, coded))
        self.send(stream, data, fin, piece)
        return stream

    def get(self, path=b"/", extra=(), **more):
        fields = [(b":method", b"GET"), (b":scheme", b"https"), (b":path", path), (b":authority", b"example.test")]
        return self.request(fields + list(extra), **more)

    def post(self, path, content, extra=(), length=True, **more):
        fields = [(b":method", b"POST"), (b":scheme", b"https"), (b":path", path), (b":authority", b"example.test")]
        if length:
            fields.append((b"content-length", b"%d" % len(content)))
        return self.request(fields + list(extra), content, **more)

    def response(self, stream, timeout=5):
        """Waits for a stream to end and reads the response on it."""
        self.connection.until(lambda: self.connection.complete(stream), timeout)
        return self.read(stream)

    def read(self, stream):
        """The response in what has come of a stream so far."""
        found = Response()
        frames, found.rest = read_frames(self.connection.streams.get(stream, b""))
        for kind, payload in frames:
            if kind == HEADERS:
                found.sections.append(decode(payload))
            elif kind == DATA:
                found.content += payload
            else:
                raise AssertionError("a frame of type %#x in a response" % kind)
        return found

    def reset(self, stream, error=REQUEST_CANCELLED):
        self.connection.send(ONE, reset_stream(stream, error, self.sent.get(stream, 0)))

    def stop(self, stream, error=REQUEST_CANCELLED):
        self.connection.send(ONE, stop_sending(stream, error))


__all__ = [name for name in dir() if not name.startswith("_")] + ["stream_frame"]
