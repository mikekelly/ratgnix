"""A scripted HTTP/1.1 origin on raw sockets.

The first path segment of a request (after an optional mount name) chooses
what the origin does, so a test asks for a cut-short or malformed response by
URL. The origin parses requests strictly and counts the ones it could not
parse: a proxy must never forward one.
"""

import functools
import hashlib
import json
import re
import socket
import struct
import threading
import time

# Path prefixes the proxy's test locations use. The origin ignores them.
MOUNTS = {"pool", "half", "backup", "nokeep", "added", "quick", "least", "small", "strict"}

TOKEN = re.compile(rb"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
TARGET = re.compile(rb"^[\x21-\x7e]+$")
VALUE = re.compile(rb"^[\t\x20-\x7e\x80-\xff]*$")


@functools.lru_cache(maxsize=32)
def pattern(count):
    """`count` bytes that encode their own position, so a gap, a repeat or a
    swap anywhere changes them."""
    words = count // 4 + 1
    return struct.pack(">%dI" % words, *range(words))[:count]


class Malformed(Exception):
    pass


class Origin:
    def __init__(self, name):
        self.name = name
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(512)
        self.port = self.listener.getsockname()[1]
        self.lock = threading.Lock()
        self.live = {}
        self.stopped = threading.Event()
        self.connections = 0
        self.requests = 0
        self.malformed = []
        self.heads = []
        self.accept_thread = threading.Thread(target=self._accept, daemon=True)
        self.accept_thread.start()

    def close(self):
        self.stopped.set()
        try:
            self.listener.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.listener.close()
        self.accept_thread.join(timeout=1)
        if self.accept_thread.is_alive():
            raise AssertionError("origin is still accepting")
        with self.lock:
            live = list(self.live.items())
        for thread, conn in live:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        for thread, _ in live:
            thread.join(timeout=2)
            if thread.is_alive():
                raise AssertionError("origin is still serving after shutdown")

    def heads_since(self, before):
        with self.lock:
            count = self.requests - before
            if count > len(self.heads):
                raise AssertionError("origin head log overflow")
            return self.heads[-count:] if count else []

    def _accept(self):
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            with self.lock:
                self.connections += 1
                number = self.connections
            thread = threading.Thread(target=self._track, args=(conn, number), daemon=True)
            with self.lock:
                self.live[thread] = conn
            thread.start()

    def _track(self, conn, number):
        try:
            self._serve(conn, number)
        finally:
            conn.close()
            with self.lock:
                del self.live[threading.current_thread()]

    # Reading

    def _head(self, conn, buffer):
        while b"\r\n\r\n" not in buffer:
            data = conn.recv(65536)
            if not data:
                if buffer:
                    raise Malformed("connection ended inside a head: %r" % buffer[:200])
                return None, buffer
            buffer += data
        head, buffer = buffer.split(b"\r\n\r\n", 1)
        return head, buffer

    def _parse(self, head):
        lines = head.split(b"\r\n")
        parts = lines[0].split(b" ")
        if len(parts) != 3:
            raise Malformed("request line: %r" % lines[0])
        method, target, version = parts
        if not TOKEN.fullmatch(method) or not TARGET.fullmatch(target) or not target.startswith(b"/") or version != b"HTTP/1.1":
            raise Malformed("request line: %r" % lines[0])
        headers = []
        for line in lines[1:]:
            if b"\r" in line or b"\n" in line or b"\0" in line or b":" not in line:
                raise Malformed("field line: %r" % line)
            name, value = line.split(b":", 1)
            value = value.strip(b" \t")
            if not TOKEN.fullmatch(name) or not VALUE.fullmatch(value):
                raise Malformed("field line: %r" % line)
            headers.append((name.decode("latin-1"), value.decode("latin-1")))
        return method.decode(), target.decode("latin-1"), headers

    def _framing(self, headers):
        lengths = [value for name, value in headers if name.lower() == "content-length"]
        codings = [value for name, value in headers if name.lower() == "transfer-encoding"]
        hosts = [value for name, value in headers if name.lower() == "host"]
        if len(hosts) != 1:
            raise Malformed("%d Host fields" % len(hosts))
        if lengths and codings:
            raise Malformed("both Content-Length and Transfer-Encoding")
        if len(lengths) > 1 or len(codings) > 1:
            raise Malformed("repeated framing field")
        if codings:
            if codings[0] != "chunked":
                raise Malformed("Transfer-Encoding: %r" % codings[0])
            return "chunked", 0
        if lengths:
            if not re.fullmatch(r"[0-9]{1,19}", lengths[0]):
                raise Malformed("Content-Length: %r" % lengths[0])
            return "length", int(lengths[0])
        return "none", 0

    def _take(self, conn, buffer, count, slow):
        while len(buffer) < count:
            if slow:
                time.sleep(0.002)
            data = conn.recv(16384 if slow else 262144)
            if not data:
                return None, buffer
            buffer += data
        return buffer[:count], buffer[count:]

    def _line(self, conn, buffer):
        while b"\r\n" not in buffer:
            data = conn.recv(65536)
            if not data:
                return None, buffer
            buffer += data
        line, buffer = buffer.split(b"\r\n", 1)
        return line, buffer

    def _body(self, conn, framing, length, buffer, slow):
        """The request body, or None if the connection ended inside it."""
        if framing == "length":
            return self._take(conn, buffer, length, slow)
        if framing == "none":
            return b"", buffer
        body = []
        while True:
            line, buffer = self._line(conn, buffer)
            if line is None:
                return None, buffer
            if not re.fullmatch(rb"[0-9a-fA-F]{1,16}", line):
                raise Malformed("chunk size: %r" % line)
            size = int(line, 16)
            if size == 0:
                break
            data, buffer = self._take(conn, buffer, size + 2, slow)
            if data is None:
                return None, buffer
            if data[-2:] != b"\r\n":
                raise Malformed("chunk does not end in CRLF")
            body.append(data[:-2])
        line, buffer = self._line(conn, buffer)
        if line is None:
            return None, buffer
        if line != b"":
            raise Malformed("trailer forwarded: %r" % line)
        return b"".join(body), buffer

    # Serving

    def _serve(self, conn, number):
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        conn.settimeout(30)
        buffer = b""
        served = 0
        try:
            while True:
                head, buffer = self._head(conn, buffer)
                if head is None:
                    return
                method, target, headers = self._parse(head)
                framing, length = self._framing(headers)
                with self.lock:
                    self.requests += 1
                    self.heads.append(head)
                    del self.heads[:-64]
                parts = [part for part in target.split("?")[0].split("/") if part]
                if parts and parts[0] in MOUNTS:
                    parts = parts[1:]
                action = parts[0] if parts else ""
                args = parts[1:]
                if action == "early":
                    # Answer before reading the body, then read what comes
                    # so the answer is not lost to a reset.
                    self._reply(conn, 403, [("Connection", "close")], b"early\n", reason="Forbidden")
                    conn.shutdown(socket.SHUT_WR)
                    conn.settimeout(2)
                    while conn.recv(65536):
                        pass
                    return
                if action == "early-keep":
                    # Answer before reading the body, and keep the connection.
                    self._reply(conn, 200, [("X-Origin", self.name)], b"early\n")
                body, buffer = self._body(conn, framing, length, buffer, action == "slow-read")
                if body is None:
                    return
                served += 1
                if action == "early-keep":
                    continue
                request = {
                    "origin": self.name,
                    "connection": number,
                    "served": served,
                    "method": method,
                    "target": target,
                    "headers": headers,
                    "framing": framing,
                    "body_length": len(body),
                    "body_sha256": hashlib.sha256(body).hexdigest(),
                }
                if not self._respond(conn, method, action, args, request):
                    return
        except Malformed as problem:
            with self.lock:
                self.malformed.append(str(problem))
        except (OSError, ValueError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _reply(self, conn, status, headers, body=b"", reason="OK", length=True, send_body=True):
        lines = ["HTTP/1.1 %d %s" % (status, reason)]
        lines += ["%s: %s" % pair for pair in headers]
        if length:
            lines.append("Content-Length: %d" % len(body))
        head = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
        conn.sendall(head + (body if send_body else b""))

    def _respond(self, conn, method, action, args, request):
        """Answers one request. Returns whether the connection goes on."""
        to_head = method == "HEAD"
        number = int(args[0]) if args and args[0].isdigit() else 0
        if action in ("echo", "slow-read"):
            body = json.dumps(request).encode()
            self._reply(conn, 200, [("Content-Type", "application/json"), ("X-Origin", self.name)], body, send_body=not to_head)
            return True
        if action == "bytes":
            self._reply(conn, 200, [("X-Origin", self.name)], pattern(number), send_body=not to_head)
            return True
        if action == "chunked":
            size = int(args[1]) if len(args) > 1 else 1000
            data = pattern(number)
            out = [b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Sum\r\n\r\n"]
            for at in range(0, len(data), size):
                piece = data[at:at + size]
                out.append(b"%x;note=1\r\n" % len(piece) + piece + b"\r\n")
            out.append(b"0\r\nX-Sum: 1\r\n\r\n")
            conn.sendall(b"".join(out))
            return True
        if action == "close":
            conn.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + pattern(number))
            return False
        if action == "cut-length":
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % number + pattern(number // 2))
            return False
        if action == "cut-chunked":
            conn.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n")
            return False
        if action == "bad-chunk":
            conn.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\nzz\r\nworld\r\n0\r\n\r\n")
            return False
        if action == "hang":
            try:
                conn.recv(1)
            except OSError:
                pass
            return False
        if action == "drop":
            return False
        if action == "reset":
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            return False
        if action == "status":
            if number in (204, 304):
                self._reply(conn, number, [("X-Origin", self.name)], reason="Status", length=False)
            else:
                self._reply(conn, number, [("X-Origin", self.name)], b"status %d\n" % number, reason="Status", send_body=not to_head)
            return True
        if action == "reset-content":
            head = b"HTTP/1.1 205 Reset Content\r\n"
            if number == 0:
                conn.sendall(head + b"Content-Length: 0\r\n\r\n")
                return True
            if number == 1:
                conn.sendall(head + b"Content-Length: 1\r\n\r\nX")
            elif number in (2, 3, 4):
                head += b"Transfer-Encoding: chunked\r\n\r\n"
                if number == 4:
                    conn.sendall(head)
                    head = b""
                    self.stopped.wait(0.08)
                conn.sendall(head + (b"" if number == 2 else b"1\r\nX\r\n") + b"0\r\n\r\n")
                return number == 2
            else:
                conn.sendall(head + b"Connection: close\r\n\r\n" + (b"" if number == 5 else b"X"))
            return False
        if action == "interim":
            conn.sendall(b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>\r\n\r\n" * number)
            self._reply(conn, 200, [], b"after interim\n")
            return True
        if action == "once-then-close":
            self._reply(conn, 200, [], b"once\n")
            return False
        if action == "slow":
            if self.stopped.wait(number / 1000.0):
                return False
            self._reply(conn, 200, [("X-Origin", self.name)], b"slow\n")
            return True
        if action == "dribble":
            data = pattern(number)
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % number)
            for at in range(0, len(data), 997):
                conn.sendall(data[at:at + 997])
                time.sleep(0.0005)
            return True
        if action == "garbage":
            conn.sendall(b"this is not http\r\n\r\n")
            return False
        if action == "huge-head":
            self._reply(conn, 200, [("X-Pad", "a" * 20000)], b"")
            return False
        if action == "te-cl":
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n")
            return False
        if action == "two-lengths":
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello!")
            return False
        if action == "lf-only":
            conn.sendall(b"HTTP/1.1 200 OK\nContent-Length: 5\n\nhello")
            return False
        if action == "hop-fields":
            self._reply(
                conn,
                200,
                [("Connection", "X-Hop"), ("X-Hop", "1"), ("Keep-Alive", "timeout=5"),
                 ("Proxy-Authenticate", "Basic"), ("Proxy-Authentication-Info", "test=value"),
                 ("WWW-Authenticate", "Basic"), ("X-Keep", "yes"), ("Set-Cookie", "a=1"), ("Set-Cookie", "b=2")],
                b"fields\n",
            )
            return True
        self._reply(conn, 404, [], b"no such action\n", reason="Not Found", send_body=not to_head)
        return True
