"""QUIC version 1 (RFC 9000, 9001) as a client for tests: packets, their
protection, frames and the handshake, with nothing hidden so that a test
can send what a real client would not. It speaks the one suite ratgnix
has, TLS_CHACHA20_POLY1305_SHA256, and the AES-128-GCM that every Initial
packet needs."""

import collections
import os
import socket
import struct
import subprocess
import threading
import time

import tlslib
from tlslib import expand_label, hkdf_extract

VERSION = 1
SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
RETRY_KEY = bytes.fromhex("be0c690b9f66575a1d766b54e368c84e")
RETRY_NONCE = bytes.fromhex("461599d35d632bf2239825bb")

# Levels of protection, which are also the long header's packet types.
INITIAL, EARLY, HANDSHAKE, RETRY, ONE = 0, 1, 2, 3, 4
# The three spaces packet numbers are counted in.
SPACE = {INITIAL: 0, HANDSHAKE: 1, ONE: 2, EARLY: 2}

# Transport parameters (RFC 9000 section 18.2).
ORIGINAL_DESTINATION, IDLE_TIMEOUT, RESET_TOKEN, MAX_PAYLOAD, MAX_DATA = 0, 1, 2, 3, 4
MAX_STREAM_DATA_LOCAL, MAX_STREAM_DATA_REMOTE, MAX_STREAM_DATA_UNI, MAX_STREAMS_BIDI, MAX_STREAMS_UNI = 5, 6, 7, 8, 9
ACK_DELAY_EXPONENT, MAX_ACK_DELAY, NO_MIGRATION, PREFERRED_ADDRESS, CONNECTION_ID_LIMIT = 10, 11, 12, 13, 14
INITIAL_SOURCE, RETRY_SOURCE = 15, 16

# Transport errors (section 20.1).
NO_ERROR, INTERNAL_ERROR, CONNECTION_REFUSED, FLOW_CONTROL_ERROR, STREAM_LIMIT_ERROR, STREAM_STATE_ERROR = 0, 1, 2, 3, 4, 5
FINAL_SIZE_ERROR, FRAME_ENCODING_ERROR, TRANSPORT_PARAMETER_ERROR, CONNECTION_ID_LIMIT_ERROR = 6, 7, 8, 9
PROTOCOL_VIOLATION, INVALID_TOKEN, APPLICATION_ERROR, CRYPTO_BUFFER_EXCEEDED, KEY_UPDATE_ERROR = 10, 11, 12, 13, 14
AEAD_LIMIT_REACHED, NO_VIABLE_PATH, CRYPTO_ERROR = 15, 16, 0x100


def varint(value, size=None):
    """A variable-length integer (section 16), in the fewest bytes or in
    `size` of them."""
    for prefix, length in ((0, 1), (1, 2), (2, 4), (3, 8)):
        if (size is None and value < 1 << 8 * length - 2) or size == length:
            return (value | prefix << 8 * length - 2).to_bytes(length, "big")
    raise ValueError(value)


def read_varint(data, at):
    length = 1 << (data[at] >> 6)
    if at + length > len(data):
        raise IndexError("a variable-length integer runs past the end")
    return int.from_bytes(data[at:at + length], "big") & (1 << 8 * length - 2) - 1, at + length


def parameters(found):
    """Transport parameters from (id, value) pairs. A value is bytes, an
    integer, or None for a parameter with no value."""
    out = b""
    for kind, value in found:
        if value is None:
            value = b""
        elif isinstance(value, int):
            value = varint(value)
        out += varint(kind) + varint(len(value)) + value
    return out


def read_parameters(data):
    found, at = {}, 0
    while at < len(data):
        kind, at = read_varint(data, at)
        length, at = read_varint(data, at)
        assert kind not in found and at + length <= len(data), (kind, length)
        found[kind] = data[at:at + length]
        at += length
    return found


def number_of(found, kind, default=None):
    """A transport parameter that is an integer."""
    if kind not in found:
        return default
    value, end = read_varint(found[kind], 0)
    assert end == len(found[kind])
    return value


class Protection:
    """One direction's keys at one level (RFC 9001 section 5)."""

    def __init__(self, secret, aes=False, mask_key=None):
        self.secret, self.aes = secret, aes
        size = 16 if aes else 32
        self.key = expand_label(secret, b"quic key", b"", size)
        self.iv = expand_label(secret, b"quic iv", b"", 12)
        self.hp = mask_key or expand_label(secret, b"quic hp", b"", size)

    def next(self):
        """The keys after a key update, which leaves the header's alone."""
        return Protection(expand_label(self.secret, b"quic ku", b"", 32), self.aes, self.hp)

    def mask(self, sample):
        if self.aes:
            return tlslib.aes128_encrypt(self.hp, sample)[:5]
        return tlslib.chacha20(self.hp, struct.unpack("<I", sample[:4])[0], sample[4:16], bytes(5))

    def nonce(self, number):
        return (int.from_bytes(self.iv, "big") ^ number).to_bytes(12, "big")

    def seal(self, header, number, payload):
        if self.aes:
            return tlslib.gcm_seal(self.key, self.nonce(number), header, payload)
        return tlslib.seal(self.key, self.nonce(number), header, payload)

    def open(self, header, number, sealed):
        if self.aes:
            return tlslib.gcm_open(self.key, self.nonce(number), header, sealed)
        return tlslib.open_(self.key, self.nonce(number), header, sealed)

    def protect(self, header, number, size, payload):
        """A whole packet. `header` is everything before the packet number,
        whose low `size` bytes are written. The payload is padded so that
        there is enough to sample (section 5.4.2)."""
        payload += bytes(max(0, 4 - size - len(payload)))
        header += (number & (1 << 8 * size) - 1).to_bytes(size, "big")
        sealed = self.seal(header, number, payload)
        mask = self.mask(sealed[4 - size:20 - size])
        out = bytearray(header + sealed)
        out[0] ^= mask[0] & (0x0f if out[0] & 0x80 else 0x1f)
        for i in range(size):
            out[len(header) - size + i] ^= mask[1 + i]
        return bytes(out)


def initial_keys(destination):
    """The client's and the server's protection of Initial packets, from
    the connection ID the client first sent to (section 5.2)."""
    secret = hkdf_extract(SALT, destination)
    return (Protection(expand_label(secret, b"client in", b"", 32), aes=True),
            Protection(expand_label(secret, b"server in", b"", 32), aes=True))


def long_header(kind, destination, source, length, size=2, token=b"", version=VERSION, bits=0x40):
    """A long header up to the packet number. `length` is that of the
    payload as sent, with its tag, and `size` of the packet number."""
    out = bytes([0x80 | bits | kind << 4 | size - 1]) + struct.pack(">I", version)
    out += bytes([len(destination)]) + destination + bytes([len(source)]) + source
    if kind == INITIAL:
        out += varint(len(token)) + token
    return out + varint(length + size, 2)


def short_header(destination, size=2, phase=0, bits=0x40):
    return bytes([bits | phase << 2 | size - 1]) + destination


def retry_tag(original, packet):
    """The tag that ends a Retry (section 5.8). `packet` is all before it."""
    return tlslib.gcm_seal(RETRY_KEY, RETRY_NONCE, bytes([len(original)]) + original + packet, b"")


def full_number(largest, truncated, bits):
    """RFC 9000 appendix A.3."""
    expected, window = largest + 1, 1 << bits
    candidate = expected & ~(window - 1) | truncated
    if candidate <= expected - window // 2 and candidate < (1 << 62) - window:
        return candidate + window
    if candidate > expected + window // 2 and candidate >= window:
        return candidate - window
    return candidate


# Frames, as bytes to send.

def padding(count):
    return bytes(count)


PING = b"\x01"
HANDSHAKE_DONE = b"\x1e"


def ack(ranges, delay=0, ecn=None):
    """An ACK for packet numbers given as (first, last) pairs, in any
    order."""
    ranges = sorted(ranges, reverse=True)
    out = varint(3 if ecn else 2) + varint(ranges[0][1]) + varint(delay) + varint(len(ranges) - 1)
    out += varint(ranges[0][1] - ranges[0][0])
    for (first, _), (below_first, below_last) in zip(ranges, ranges[1:]):
        out += varint(first - below_last - 2) + varint(below_last - below_first)
    if ecn:
        out += b"".join(varint(count) for count in ecn)
    return out


def crypto(offset, data):
    return b"\x06" + varint(offset) + varint(len(data)) + data


def stream(number, data, offset=0, fin=False, length=True):
    kind = 0x08 | (4 if offset else 0) | (2 if length else 0) | (1 if fin else 0)
    out = bytes([kind]) + varint(number)
    if offset:
        out += varint(offset)
    if length:
        out += varint(len(data))
    return out + data


def reset_stream(number, error, size):
    return b"\x04" + varint(number) + varint(error) + varint(size)


def stop_sending(number, error):
    return b"\x05" + varint(number) + varint(error)


def max_data(limit):
    return b"\x10" + varint(limit)


def max_stream_data(number, limit):
    return b"\x11" + varint(number) + varint(limit)


def max_streams(limit, uni=False):
    return bytes([0x13 if uni else 0x12]) + varint(limit)


def new_connection_id(sequence, retire, identifier, token=bytes(16)):
    return b"\x18" + varint(sequence) + varint(retire) + bytes([len(identifier)]) + identifier + token


def retire_connection_id(sequence):
    return b"\x19" + varint(sequence)


def path_challenge(data):
    return b"\x1a" + data


def path_response(data):
    return b"\x1b" + data


def connection_close(error, reason=b"", frame=0, application=False):
    out = bytes([0x1d if application else 0x1c]) + varint(error)
    if not application:
        out += varint(frame)
    return out + varint(len(reason)) + reason


def read_frames(payload):
    """The frames of a packet as tuples: a name, then what the frame
    carries. Raises on anything that is not a frame."""
    found, at = [], 0
    def number():
        nonlocal at
        value, at = read_varint(payload, at)
        return value

    def take(count):
        nonlocal at
        assert at + count <= len(payload), "a frame runs past the end of its packet"
        data = payload[at:at + count]
        at += count
        return data

    while at < len(payload):
        kind = number()
        if kind == 0:
            start = at - 1
            while at < len(payload) and payload[at] == 0:
                at += 1
            found.append(("padding", at - start))
        elif kind == 1:
            found.append(("ping",))
        elif kind in (2, 3):
            largest, delay, count, first = number(), number(), number(), number()
            ranges = [(largest - first, largest)]
            for _ in range(count):
                gap, length = number(), number()
                last = ranges[-1][0] - gap - 2
                ranges.append((last - length, last))
            assert ranges[-1][0] >= 0, "an ACK range goes below zero"
            ecn = (number(), number(), number()) if kind == 3 else None
            found.append(("ack", ranges, delay, ecn))
        elif kind == 4:
            found.append(("reset_stream", number(), number(), number()))
        elif kind == 5:
            found.append(("stop_sending", number(), number()))
        elif kind == 6:
            offset, length = number(), number()
            found.append(("crypto", offset, take(length)))
        elif kind == 7:
            found.append(("new_token", take(number())))
        elif 8 <= kind <= 15:
            identifier = number()
            offset = number() if kind & 4 else 0
            data = take(number()) if kind & 2 else take(len(payload) - at)
            found.append(("stream", identifier, offset, data, bool(kind & 1)))
        elif kind == 0x10:
            found.append(("max_data", number()))
        elif kind == 0x11:
            found.append(("max_stream_data", number(), number()))
        elif kind in (0x12, 0x13):
            found.append(("max_streams", number(), kind == 0x13))
        elif kind == 0x14:
            found.append(("data_blocked", number()))
        elif kind == 0x15:
            found.append(("stream_data_blocked", number(), number()))
        elif kind in (0x16, 0x17):
            found.append(("streams_blocked", number(), kind == 0x17))
        elif kind == 0x18:
            sequence, retire = number(), number()
            found.append(("new_connection_id", sequence, retire, take(take(1)[0]), take(16)))
        elif kind == 0x19:
            found.append(("retire_connection_id", number()))
        elif kind == 0x1a:
            found.append(("path_challenge", take(8)))
        elif kind == 0x1b:
            found.append(("path_response", take(8)))
        elif kind in (0x1c, 0x1d):
            error = number()
            frame = number() if kind == 0x1c else None
            found.append(("connection_close", error, frame, take(number()), kind == 0x1d))
        elif kind == 0x1e:
            found.append(("handshake_done",))
        else:
            raise AssertionError("no frame has type %#x" % kind)
    return found


class Packet:
    """A packet as it was received."""

    def __init__(self, level, **fields):
        self.level = level
        self.number = self.frames = self.payload = None
        self.destination = self.source = self.token = b""
        self.versions = ()
        self.__dict__.update(fields)

    def __repr__(self):
        return "Packet(%s)" % ", ".join("%s=%r" % pair for pair in sorted(self.__dict__.items()) if pair[0] != "payload")


class Closed(Exception):
    """The server closed the connection."""

    def __init__(self, error, frame, reason, application):
        super().__init__("closed with %s error %#x: %r" % ("application" if application else "transport", error, reason))
        self.error, self.frame, self.reason, self.application = error, frame, reason, application


class Handshake(tlslib.Client):
    """The TLS handshake of tlslib's client, with its messages carried in
    CRYPTO frames and not in records."""

    def __init__(self, connection, private=None):
        self.connection = connection
        self.private = private or bytes(range(1, 33))
        self.share = tlslib.x25519(self.private, b"\x09" + bytes(31))
        self.transcript = self.pending = b""
        self.read = self.write = None
        self.messages = []
        self.level = INITIAL
        # A test that offers a hybrid group sets a key pair of it here
        # (tlslib.Hybrid), whose share goes in the hello.
        self.hybrid = None
        self.records = []

    def read_message(self):
        connection = self.connection
        while True:
            held = connection.crypto[self.level]
            if len(held) >= 4 and len(held) >= 4 + int.from_bytes(held[1:4], "big"):
                break
            connection.receive()
        end = 4 + int.from_bytes(held[1:4], "big")
        message, connection.crypto[self.level] = held[:end], held[end:]
        connection.crypto_read[self.level] += end
        self.messages.append(message)
        return message[0], message[4:], message


class Pipe:
    """Stands where a client's socket would be, in front of a server that
    has no socket and no clock: `quiccheck serve`, which is given each
    datagram and the time and answers with its own datagrams.

    Time is this object's to tell. It passes only when a client waits
    for a datagram and none is there: then it is at once the time the
    server asked to be woken at, and again until a datagram comes or
    the server asks for nothing within `patience` milliseconds. So a
    test runs the same way every time, and waits for nothing.

    `lose` is asked about every datagram, with "in" or "out" for the way
    it goes. One for which it says yes is lost, one for which it says
    "twice" comes twice, and one for which it says "late" comes after
    the next one that goes the same way."""

    START = 1000
    patience = 2000

    def __init__(self, command, lose=None):
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.now, self.due = self.START, 0
        self.queue = collections.deque()
        self.events = []
        self.lose = lose
        self.sent = self.taken = 0
        self.sizes = []
        self.held = {"in": [], "out": []}
        self.command(b"T", struct.pack("<Q", self.now))

    def fate(self, way, data):
        """The datagrams that come of one, in the order they come."""
        found = self.lose(way, data) if self.lose else False
        if found == "late":
            self.held[way].append(data)
            return []
        held, self.held[way] = self.held[way], []
        return ([] if found is True else [data, data] if found == "twice" else [data]) + held

    def command(self, kind, body):
        try:
            self.process.stdin.write(kind + struct.pack("<I", len(body)) + body)
            self.process.stdin.flush()
        except BrokenPipeError:
            raise AssertionError("the server ended: %s" % self.process.wait())
        while True:
            head = self.process.stdout.read(5)
            if len(head) < 5:
                raise AssertionError("the server ended: %s" % self.process.wait())
            length = struct.unpack("<I", head[1:])[0]
            body = self.process.stdout.read(length)
            if head[:1] == b".":
                return
            if head[:1] == b"d":
                self.taken += 1
                self.sizes.append(len(body))
                self.queue.extend(self.fate("out", body))
            elif head[:1] == b"e":
                self.events.append(body.decode("latin-1"))
            elif head[:1] == b"t":
                self.due = struct.unpack("<Q", body)[0]

    def wait(self, milliseconds):
        """Lets time pass."""
        self.now += milliseconds
        self.command(b"T", struct.pack("<Q", self.now))

    def wake(self, patience=None):
        """Lets time pass until the server's timer. False if it has none,
        or none that near."""
        if self.due == 0 or (patience is not None and self.due > self.now + patience):
            return False
        self.now = max(self.now + 1, self.due)
        self.command(b"T", struct.pack("<Q", self.now))
        return True

    # What a socket does.

    def connect(self, address):
        pass

    def settimeout(self, timeout):
        pass

    def send(self, data):
        self.sent += 1
        for found in self.fate("in", data):
            self.command(b"D", found)

    def address(self, address):
        """Says where the datagrams from now on come from."""
        self.command(b"C", address)

    def recv(self, size):
        while not self.queue and self.wake(self.patience):
            pass
        if not self.queue:
            raise socket.timeout()
        return self.queue.popleft()

    def close(self):
        if self.process.stdin.closed:
            return
        self.process.stdin.close()
        self.process.stdout.close()
        # A server that was stopped by a fault is not one that was done.
        code = self.process.wait()
        assert code == 0, "the server ended: %s" % code


class Relay(threading.Thread):
    """A UDP socket and the real clock in front of `quiccheck serve`, for
    clients that are programs of their own. It serves one connection."""

    def __init__(self, command):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.pipe = Pipe(command)
        self.stopped = False
        self.failure = None

    def run(self):
        pipe, peer, start = self.pipe, None, time.monotonic()
        try:
            while not self.stopped:
                now = Pipe.START + int((time.monotonic() - start) * 1000)
                self.sock.settimeout(0.05 if pipe.due == 0 else min(max((pipe.due - now) / 1000, 0.001), 0.05))
                try:
                    data, peer = self.sock.recvfrom(65536)
                except socket.timeout:
                    data = None
                pipe.now = max(pipe.now, Pipe.START + int((time.monotonic() - start) * 1000))
                pipe.command(b"T", struct.pack("<Q", pipe.now))
                if data is not None:
                    pipe.command(b"D", data)
                while pipe.queue:
                    self.sock.sendto(pipe.queue.popleft(), peer)
        except (AssertionError, OSError) as failure:
            self.failure = failure

    def close(self):
        self.stopped = True
        self.join(2)
        self.sock.close()
        self.pipe.close()


class Connection:
    """A client's side of one connection.

    `receive` reads a datagram and takes its packets apart. It keeps what
    arrived in order on the CRYPTO streams and on each stream, and by
    default acknowledges every packet at once. `send` puts frames in one
    packet of a level. Everything else is for a test to do by hand or
    with `handshake`."""

    def __init__(self, port, host="127.0.0.1", timeout=5, destination=None, source=None, version=VERSION):
        # `port` is a port of `host`, or something to use for a socket.
        if isinstance(port, int):
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.sock.connect((host, port))
        else:
            self.sock = port
        self.sock.settimeout(timeout)
        self.version = version
        self.original = self.destination = os.urandom(8) if destination is None else destination
        self.source = os.urandom(8) if source is None else source
        self.token = b""
        # The source of a Retry that a test has followed, if it says so.
        self.retry_source = None
        self.write, self.read = {}, {}
        self.write[INITIAL], self.read[INITIAL] = initial_keys(self.destination)
        self.next = [0, 0, 0]
        self.largest = [-1, -1, -1]
        # Packet numbers received in each space, and how many of them have
        # been acknowledged.
        self.received = [[], [], []]
        self.unacknowledged = [False, False, False]
        self.auto_ack = True
        self.crypto = {INITIAL: b"", HANDSHAKE: b"", ONE: b""}
        self.crypto_parts = {INITIAL: {}, HANDSHAKE: {}, ONE: {}}
        self.crypto_sent = {INITIAL: 0, HANDSHAKE: 0, ONE: 0}
        # How many bytes of each CRYPTO stream the handshake has read and
        # taken out of `crypto`.
        self.crypto_read = {INITIAL: 0, HANDSHAKE: 0, ONE: 0}
        # Streams: the bytes in order so far, the parts that wait for
        # earlier ones, and the final size once it is known.
        self.streams, self.stream_parts, self.finished = {}, {}, {}
        self.resets, self.stops = {}, {}
        self.packets, self.frames = [], []
        self.waiting, self.dropped = [], set()
        self.acked = [set(), set(), set()]
        self.closed = None
        self.done = False
        self.peer = {}
        self.tls = Handshake(self)
        self.datagrams_in = self.datagrams_out = 0
        self.bytes_in = self.bytes_out = 0
        self.phase = 0

    def close(self):
        self.sock.close()

    # Sending.

    def packet(self, level, frames, size=2, number=None, pad=0, destination=None, source=None, token=None, bits=0x40,
               keys=None, version=None, phase=None):
        """One protected packet. With no `number` the next one of the
        level's space is used and counted."""
        space = SPACE[level]
        if number is None:
            number = self.next[space]
            self.next[space] += 1
        # A packet is long enough to take a sample of.
        frames += bytes(max(0, 4 - size - len(frames)))
        frames = frames + bytes(pad)
        keys = keys or self.write[level]
        destination = self.destination if destination is None else destination
        if level == ONE:
            header = short_header(destination, size, self.phase if phase is None else phase, bits)
        else:
            length = max(len(frames), 4 - size) + 16
            header = long_header(level, destination, self.source if source is None else source, length, size,
                                 self.token if token is None else token, self.version if version is None else version, bits)
        return keys.protect(header, number, size, frames)

    def send_datagram(self, data):
        self.datagrams_out += 1
        self.bytes_out += len(data)
        self.sock.send(data)

    def send(self, level, frames, **options):
        """Sends frames as one packet in a datagram of its own. An Initial
        is padded to 1200 bytes, as a client's must be."""
        if level == INITIAL and "pad" not in options:
            trial = self.packet(level, frames, number=0, **{k: v for k, v in options.items() if k != "number"})
            options["pad"] = max(0, 1200 - len(trial))
        self.send_datagram(self.packet(level, frames, **options))

    def send_crypto(self, level, data, **options):
        offset = self.crypto_sent[level]
        self.crypto_sent[level] += len(data)
        self.send(level, crypto(offset, data), **options)

    def acknowledge(self, level=None):
        """Acknowledges what has arrived, at one level or at every level
        that has something new."""
        for space, at in ((0, INITIAL), (1, HANDSHAKE), (2, ONE)):
            if (level is None or level == at) and self.unacknowledged[space] and at in self.write:
                self.unacknowledged[space] = False
                self.send(at, ack(self.ranges(space)))

    def ranges(self, space):
        found = []
        for number in sorted(set(self.received[space])):
            if found and found[-1][1] == number - 1:
                found[-1] = (found[-1][0], number)
            else:
                found.append((number, number))
        return found[-32:]

    # Receiving.

    def unprotect(self, data, at):
        """The packet that starts at `at` in a datagram, and where the
        next one starts. None for a packet that cannot be read."""
        first = data[at]
        if first & 0x80:
            version = struct.unpack(">I", data[at + 1:at + 5])[0]
            cursor = at + 5
            destination = data[cursor + 1:cursor + 1 + data[cursor]]
            cursor += 1 + len(destination)
            source = data[cursor + 1:cursor + 1 + data[cursor]]
            cursor += 1 + len(source)
            if version == 0:
                versions = struct.unpack(">%dI" % ((len(data) - cursor) // 4), data[cursor:])
                return Packet("negotiation", destination=destination, source=source, versions=versions), len(data)
            level = first >> 4 & 3
            if level == RETRY:
                return Packet(RETRY, destination=destination, source=source, token=data[cursor:-16], tag=data[-16:],
                              raw=data[at:]), len(data)
            token = b""
            if level == INITIAL:
                length, cursor = read_varint(data, cursor)
                token = data[cursor:cursor + length]
                cursor += length
            length, cursor = read_varint(data, cursor)
            end = cursor + length
            assert end <= len(data), "a packet is longer than its datagram"
        else:
            level, destination, source, token = ONE, data[at + 1:at + 1 + len(self.source)], b"", b""
            cursor, end = at + 1 + len(self.source), len(data)
        keys = self.read.get(level)
        if keys is None:
            # A packet that came before its keys waits for them.
            if len(self.waiting) < 16 and level not in self.dropped:
                self.waiting.append(bytes(data[at:end]))
            return None, end
        packet = bytearray(data[at:end])
        offset = cursor - at
        mask = keys.mask(bytes(packet[offset + 4:offset + 20]))
        packet[0] ^= mask[0] & (0x0f if first & 0x80 else 0x1f)
        size = (packet[0] & 3) + 1
        for i in range(size):
            packet[offset + i] ^= mask[1 + i]
        space = SPACE[level]
        number = full_number(self.largest[space], int.from_bytes(packet[offset:offset + size], "big"), 8 * size)
        header = bytes(packet[:offset + size])
        phase = packet[0] >> 2 & 1 if level == ONE else 0
        if level == ONE and phase != self.phase and self.next_read is not None:
            keys = self.next_read
        payload = keys.open(header, number, bytes(packet[offset + size:]))
        if payload is None:
            return None, end
        if keys is not self.read[level]:
            # The server changed keys, and so does this side.
            self.read[ONE], self.next_read = keys, keys.next()
            self.write[ONE] = self.write[ONE].next()
            self.phase = phase
        return Packet(level, destination=destination, source=source, token=token, number=number, payload=payload,
                      first=packet[0], size=size, phase=phase, frames=read_frames(payload)), end

    next_read = None

    def receive(self, timeout=None):
        """Reads one datagram and returns its packets. Raises `Closed` if
        one of them closes the connection, and socket.timeout if nothing
        comes."""
        if timeout is not None:
            self.sock.settimeout(timeout)
        data = self.sock.recv(65536)
        self.datagrams_in += 1
        self.bytes_in += len(data)
        found, at = [], 0
        while at < len(data):
            if data[at] == 0 and found:
                # Padding after the last packet of a datagram.
                break
            begun = at
            packet, at = self.unprotect(data, at)
            if packet is None:
                continue
            packet.datagram = len(data)
            packet.length = at - begun
            found.append(packet)
            self.packets.append(packet)
            if packet.frames is not None:
                self.took(packet)
        if self.auto_ack and self.closed is None:
            self.acknowledge()
        if self.closed is not None:
            raise self.closed
        return found

    def retake(self):
        """Reads the packets that waited for keys this side now has."""
        waiting, self.waiting = self.waiting, []
        for data in waiting:
            packet, _ = self.unprotect(data, 0)
            if packet is not None:
                packet.datagram = len(data)
                packet.length = len(data)
                self.packets.append(packet)
                if packet.frames is not None:
                    self.took(packet)
        if self.auto_ack and self.closed is None:
            self.acknowledge()

    def took(self, packet):
        space = SPACE[packet.level]
        self.largest[space] = max(self.largest[space], packet.number)
        self.received[space].append(packet.number)
        if packet.level == INITIAL and self.destination in (self.original, self.retry_source) and not self.read.get(HANDSHAKE):
            # The server's own connection ID replaces the one made up, or
            # the one a Retry gave (RFC 9000 section 7.2).
            self.destination = packet.source
        for frame in packet.frames:
            self.frames.append((packet.level,) + frame)
            if frame[0] not in ("ack", "padding", "connection_close"):
                self.unacknowledged[space] = True
            if frame[0] == "crypto":
                start = frame[1] - self.crypto_read[packet.level]
                if start + len(frame[2]) > 0:
                    self.crypto[packet.level] = self.joined(self.crypto_parts[packet.level], self.crypto[packet.level],
                                                            max(start, 0), frame[2][max(-start, 0):])
            elif frame[0] == "stream":
                _, number, offset, data, fin = frame
                if fin:
                    self.finished[number] = offset + len(data)
                self.streams[number] = self.joined(self.stream_parts.setdefault(number, {}), self.streams.get(number, b""), offset, data)
            elif frame[0] == "ack":
                for first, last in frame[1]:
                    self.acked[space].update(range(first, last + 1))
            elif frame[0] == "reset_stream":
                self.resets[frame[1]] = frame[2]
            elif frame[0] == "stop_sending":
                self.stops[frame[1]] = frame[2]
            elif frame[0] == "handshake_done":
                self.done = True
            elif frame[0] == "connection_close":
                self.closed = Closed(frame[1], frame[2], frame[3], frame[4])

    @staticmethod
    def joined(parts, held, offset, data):
        """`held` with what `data` at `offset` adds to it in order. Parts
        that are ahead wait in `parts`."""
        parts[offset] = max(parts.get(offset, b""), data, key=len)
        while True:
            for start in sorted(parts):
                if start <= len(held):
                    piece = parts.pop(start)
                    held += piece[len(held) - start:]
                    break
            else:
                return held

    def until(self, done, timeout=5):
        """Receives until `done()` is true."""
        deadline = time.monotonic() + timeout
        while not done():
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("waited %s seconds" % timeout)
            try:
                self.receive(left)
            except socket.timeout:
                pass

    def complete(self, number):
        """Whether all of a stream has arrived."""
        return number in self.finished and len(self.streams.get(number, b"")) >= self.finished[number]

    # The handshake.

    def hello(self, alpn=(b"h3",), own=None, found=None, extra=(), **more):
        """The ClientHello, with this side's transport parameters, and
        then the extensions of `extra`."""
        if own is None:
            own = [(INITIAL_SOURCE, self.source), (MAX_DATA, 1 << 24), (MAX_STREAM_DATA_LOCAL, 1 << 20),
                   (MAX_STREAM_DATA_REMOTE, 1 << 20), (MAX_STREAM_DATA_UNI, 1 << 20), (MAX_STREAMS_BIDI, 16),
                   (MAX_STREAMS_UNI, 16), (IDLE_TIMEOUT, 30000), (CONNECTION_ID_LIMIT, 2)]
        if found is None:
            found = tlslib.extensions(shares=((0x1d, self.tls.share),), alpn=alpn, last=[(0x39, parameters(own))] + list(extra))
        message = tlslib.client_hello(found, **more)
        self.tls.transcript += message
        return message

    def handshake(self, public=None, **options):
        """A whole handshake: afterwards both sides can use streams."""
        self.send_crypto(INITIAL, self.hello(**options))
        return self.finish(public)

    def finish(self, public=None, before=None):
        """The handshake from the server's answer on. `before` is called
        when the server's flight is read and nothing has been said to it."""
        tls = self.tls
        if not tls.read_server_hello():
            # HelloRetryRequest: the same hello again, in the same space.
            raise AssertionError("the server asked for another hello")
        self.read[HANDSHAKE] = Protection(tls.server_secret)
        self.write[HANDSHAKE] = Protection(tls.client_secret)
        tls.level = HANDSHAKE
        self.retake()
        tls.read_flight(public)
        self.read[ONE] = Protection(tls.server_application)
        self.write[ONE] = Protection(tls.client_application)
        self.next_read = self.read[ONE].next()
        self.retake()
        self.peer = read_parameters(tls.encrypted_extensions.get(0x39, b""))
        self.protocol = tls.encrypted_extensions.get(16, b"")[3:]
        if before:
            before()
        self.send_crypto(HANDSHAKE, b"\x14" + tlslib.u24(tls.finished(tls.client_secret)))
        tls.level = ONE
        self.until(lambda: self.done)
        # The handshake is confirmed: its keys and the first ones are done.
        return self

    # An open connection.

    def stream_send(self, number, data, fin=True, offset=0, piece=1100):
        """Sends data on a stream, in as many packets as it takes."""
        at = 0
        while True:
            part = data[at:at + piece]
            last = at + piece >= len(data)
            self.send(ONE, stream(number, part, offset + at, fin and last))
            at += piece
            if last:
                break

    def update_keys(self):
        """Starts a key update from this side (RFC 9001 section 6)."""
        self.write[ONE] = self.write[ONE].next()
        self.read[ONE], self.next_read = self.next_read, self.next_read.next()
        self.phase ^= 1
