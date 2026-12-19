#!/usr/bin/env python3
"""Throws frame sequences at a running ratgnix HTTP/2 listener: mostly
well formed, with every kind of fault mixed in. It looks for one thing,
that the proxy is still there and still answers afterwards.

    h2fuzz.py PORT [ROUNDS] [SEED]
"""

import os
import random
import socket
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tests"))
import h2lib  # noqa: E402
from h2lib import frame  # noqa: E402

PATHS = [b"/hello", b"/echo", b"/bytes/70000", b"/bytes/5", b"/hang", b"/slow/30", b"/chunked/9000/100", b"/close/4000",
         b"/cut-length/4000", b"/garbage", b"/drop", b"/reset", b"/status/204", b"/interim/2", b"/early", b"/nothing", b"/none"]
METHODS = [b"GET", b"GET", b"POST", b"POST", b"HEAD", b"PUT", b"DELETE", b"CONNECT", b"bad method"]


def request(rng):
    fields = [(b":method", rng.choice(METHODS)), (b":scheme", rng.choice([b"http", b"http", b"https", b"ftp"])),
              (b":path", rng.choice(PATHS)), (b":authority", rng.choice([b"example.test", b"x", b"a b", b""]))]
    if rng.random() < 0.1:
        rng.shuffle(fields)
    if rng.random() < 0.1:
        fields.pop(rng.randrange(len(fields)))
    for _ in range(rng.choice([0, 0, 1, 3, 30])):
        fields.append((rng.choice([b"x-a", b"cookie", b"te", b"connection", b"content-length", b"expect", b"X-Upper", b"host", b"x" * 200]),
                       rng.choice([b"1", b"trailers", b"100-continue", b"5", b"70000", b"a\nb", b"v" * rng.choice([1, 300, 5000])])))
    return h2lib.encode(fields, rng.random() < 0.5)


def one(port, rng):
    out = bytearray()
    if rng.random() < 0.95:
        out += h2lib.PREFACE
    else:
        out += h2lib.PREFACE[: rng.randrange(24)] + bytes(rng.randrange(256) for _ in range(rng.randrange(30)))
    if rng.random() < 0.95:
        pairs = [(rng.choice([1, 2, 3, 4, 4, 4, 5, 6, 9]), rng.choice([0, 1, 100, 16384, 65535, 0x7FFFFFFF, 0xFFFFFFFF]))
                 for _ in range(rng.choice([0, 0, 1, 3]))]
        out += h2lib.settings(pairs)
    stream = 1
    opened = []
    for _ in range(rng.choice([1, 3, 10, 40, 200])):
        choice = rng.random()
        target = rng.choice(opened) if opened and rng.random() < 0.8 else rng.choice([0, 1, 2, 3, stream, stream + 2, 0x7FFFFFFF])
        if choice < 0.3:
            block = request(rng)
            flags = rng.choice([4, 5, 5, 5, 4, 1, 0, 0x2D, 0x0C])
            payload = block
            if flags & 0x20:
                payload = struct.pack(">IB", rng.choice([0, stream, 1]), rng.randrange(256)) + payload
            if flags & 0x08:
                padding = rng.randrange(256)
                payload = bytes([padding]) + payload + bytes(rng.choice([padding, padding, 0]))
            out += frame(h2lib.HEADERS, flags, stream, payload)
            if not flags & 4:
                for _ in range(rng.choice([0, 1, 1, 3, 70])):
                    out += frame(h2lib.CONTINUATION, rng.choice([0, 0, 4]), rng.choice([stream, stream, 1]), rng.choice([b"", b"\x82", block]))
                out += frame(h2lib.CONTINUATION, 4, stream, b"")
            opened.append(stream)
            stream += rng.choice([2, 2, 2, 4, 1, 0, 100])
        elif choice < 0.5:
            size = rng.choice([0, 1, 10, 1000, 16384, 16384, 16385])
            flags = rng.choice([0, 0, 1, 1, 8, 9])
            payload = bytes(size)
            if flags & 8:
                payload = bytes([rng.randrange(256)]) + payload
            out += frame(h2lib.DATA, flags, target, payload[:16384] if rng.random() < 0.97 else payload)
        elif choice < 0.6:
            out += frame(h2lib.WINDOW_UPDATE, 0, target, struct.pack(">I", rng.choice([0, 1, 1, 100, 65535, 0x7FFFFFFF, 0xFFFFFFFF])))
        elif choice < 0.7:
            out += frame(h2lib.RST_STREAM, 0, target, struct.pack(">I", rng.randrange(14))[: rng.choice([4, 4, 4, 3, 0])])
        elif choice < 0.75:
            out += frame(h2lib.PING, rng.choice([0, 0, 1]), rng.choice([0, 0, 0, 1]), bytes(rng.choice([8, 8, 8, 7, 9])))
        elif choice < 0.8:
            out += h2lib.settings([(rng.choice([1, 2, 3, 4, 4, 5, 6]), rng.choice([0, 1, 16384, 65535, 0x7FFFFFFF, 0x80000000]))], ack=rng.random() < 0.3) \
                if rng.random() < 0.9 else frame(h2lib.SETTINGS, rng.choice([0, 1]), rng.choice([0, 1]), bytes(rng.randrange(13)))
        elif choice < 0.85:
            out += frame(h2lib.PRIORITY, 0, target, struct.pack(">IB", rng.choice([0, target, 1]), 5)[: rng.choice([5, 5, 5, 4, 6])])
        elif choice < 0.88:
            out += frame(h2lib.GOAWAY, 0, rng.choice([0, 0, 1]), bytes(rng.choice([8, 8, 7, 20])))
        elif choice < 0.92:
            out += frame(rng.randrange(256), rng.randrange(256), target, bytes(rng.randrange(256) for _ in range(rng.choice([0, 4, 5, 8, 100]))))
        elif choice < 0.96:
            out += frame(h2lib.HEADERS, 5, stream, bytes(rng.randrange(256) for _ in range(rng.choice([1, 5, 50, 500]))))
            stream += 2
        else:
            out += bytes(rng.randrange(256) for _ in range(rng.randrange(40)))
    if rng.random() < 0.1:
        out = out[: rng.randrange(len(out) + 1)]
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            sock.settimeout(rng.choice([0.001, 0.01, 0.05, 0.3]))
            at = 0
            while at < len(out):
                size = rng.choice([1, 9, 100, 4096, 65536, len(out)])
                try:
                    sock.sendall(out[at : at + size])
                except OSError:
                    break
                at += size
                if rng.random() < 0.5:
                    try:
                        if not sock.recv(rng.choice([1, 100, 65536])):
                            break
                    except socket.timeout:
                        pass
                    except OSError:
                        break
            if rng.random() < 0.5:
                try:
                    while sock.recv(65536):
                        pass
                except OSError:
                    pass
            if rng.random() < 0.2:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    except OSError:
        pass


def alive(port):
    connection = h2lib.Connection(port, timeout=10)
    try:
        response = connection.wait(connection.get(b"/hello"))
        return response.status == 200 and response.body == b"hello\n"
    finally:
        connection.close()


def main():
    port = int(sys.argv[1])
    rounds = int(sys.argv[2]) if len(sys.argv) > 2 else 1000
    seed = int(sys.argv[3]) if len(sys.argv) > 3 else 1
    rng = random.Random(seed)
    for index in range(rounds):
        one(port, rng)
        if index % 100 == 99 and not alive(port):
            print("the proxy stopped answering by round %d of seed %d" % (index, seed))
            return 1
    if not alive(port):
        print("the proxy stopped answering after seed %d" % seed)
        return 1
    print("%d rounds of seed %d: still answering" % (rounds, seed))
    return 0


if __name__ == "__main__":
    sys.exit(main())
