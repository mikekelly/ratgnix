"""Starts the proxy under test and talks to it over raw sockets."""

import os
import pathlib
import re
import shutil
import signal
import socket
import subprocess
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
BINARY = os.environ.get("RATGNIX", str(ROOT / "build" / "ratgnix-dev"))
H1CHECK = os.environ.get("H1CHECK", str(ROOT / "build" / "h1check"))
H2CHECK = os.environ.get("H2CHECK", str(ROOT / "build" / "h2check"))
H3CHECK = os.environ.get("H3CHECK", str(ROOT / "build" / "h3check"))
TLSCHECK = os.environ.get("TLSCHECK", str(ROOT / "build" / "tlscheck"))
QUICCHECK = os.environ.get("QUICCHECK", str(ROOT / "build" / "quiccheck"))
# With RATGNIX_REQUIRE_PQ=1 the post-quantum tests run whatever OpenSSL and
# curl are installed, so that a host without them fails them instead of
# skipping them.
REQUIRE_PQ = os.environ.get("RATGNIX_REQUIRE_PQ") == "1"


def free_port():
    """A port nothing listens on."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class Proxy:
    def __init__(self, config, port):
        self.port = port
        self.directory = tempfile.mkdtemp(prefix="ratgnix-test.")
        self.path = os.path.join(self.directory, "proxy.conf")
        with open(self.path, "w") as out:
            out.write(config)
        self.log = open(os.path.join(self.directory, "output"), "w+b")
        self.process = None
        try:
            self.process = subprocess.Popen([BINARY, "-c", self.path], stdout=self.log, stderr=subprocess.STDOUT)
            deadline = time.monotonic() + 10
            while True:
                if self.process.poll() is not None:
                    raise RuntimeError("the proxy exited with %s: %s" % (self.process.returncode, self.output()))
                try:
                    socket.create_connection(("127.0.0.1", port), timeout=1).close()
                    return
                except OSError:
                    if time.monotonic() > deadline:
                        raise RuntimeError("the proxy never listened: %s" % self.output())
                    time.sleep(0.02)
        except BaseException:
            if self.process and self.alive():
                self.process.kill()
                self.process.wait()
            self.log.close()
            shutil.rmtree(self.directory, ignore_errors=True)
            raise

    def output(self):
        self.log.flush()
        self.log.seek(0)
        return self.log.read().decode("latin-1")

    def alive(self):
        return self.process.poll() is None

    def signal(self, number=signal.SIGTERM):
        self.process.send_signal(number)

    def wait(self, timeout=15):
        try:
            return self.process.wait(timeout)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
            return "timeout"

    def stop(self):
        if self.alive():
            self.signal()
        status = self.wait()
        self.log.close()
        shutil.rmtree(self.directory, ignore_errors=True)
        return status


class Incomplete(Exception):
    """The connection ended inside a response. A timeout is a test failure."""

    def __init__(self, why, partial=b""):
        super().__init__(why)
        self.partial = partial


class Response:
    def __init__(self, status, reason, version, headers, body):
        self.status = status
        self.reason = reason
        self.version = version
        self.headers = headers
        self.body = body

    def all(self, name):
        return [value for field, value in self.headers if field.lower() == name.lower()]

    def get(self, name, default=None):
        values = self.all(name)
        return values[0] if values else default

    def __repr__(self):
        return "<Response %d %r %d bytes>" % (self.status, self.headers, len(self.body))


def request(method="GET", target="/echo", headers=(), body=b"", version="HTTP/1.1", host="example.test"):
    lines = ["%s %s %s" % (method, target, version)]
    if host is not None:
        lines.append("Host: %s" % host)
    lines += ["%s: %s" % pair for pair in headers]
    if body and not any(name.lower() in ("content-length", "transfer-encoding") for name, _ in headers):
        lines.append("Content-Length: %d" % len(body))
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body


def chunked(body, size=1000):
    out = []
    for at in range(0, len(body), size):
        piece = body[at:at + size]
        out.append(b"%x\r\n" % len(piece) + piece + b"\r\n")
    out.append(b"0\r\n\r\n")
    return b"".join(out)


class Client:
    def __init__(self, port, timeout=10, sock=None):
        """`sock` is a connection that is already made, in place of a new
        one to `port`."""
        self.sock = sock or socket.create_connection(("127.0.0.1", port), timeout=timeout)
        self.sock.settimeout(timeout)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.buffer = b""
        self.interim = []

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

    def send(self, data):
        self.sock.sendall(data)

    def _more(self):
        try:
            data = self.sock.recv(262144)
        except socket.timeout:
            raise
        except OSError as problem:
            raise Incomplete("connection failed: %s" % problem, self.buffer)
        if not data:
            return False
        self.buffer += data
        return True

    def _line(self):
        while b"\r\n" not in self.buffer:
            if not self._more():
                raise Incomplete("ended inside a line", self.buffer)
        line, self.buffer = self.buffer.split(b"\r\n", 1)
        return line

    def _take(self, count):
        while len(self.buffer) < count:
            if not self._more():
                raise Incomplete("ended inside a body", self.buffer)
        data, self.buffer = self.buffer[:count], self.buffer[count:]
        return data

    def response(self, to_head=False):
        """Reads one final response, checking its syntax strictly."""
        while True:
            while b"\r\n\r\n" not in self.buffer:
                if not self._more():
                    raise Incomplete("ended before a response" if not self.buffer else "ended inside a head", self.buffer)
            head, self.buffer = self.buffer.split(b"\r\n\r\n", 1)
            lines = head.split(b"\r\n")
            parts = lines[0].split(b" ", 2)
            assert len(parts) == 3 and parts[0] in (b"HTTP/1.1", b"HTTP/1.0"), "status line %r" % lines[0]
            assert len(parts[1]) == 3 and parts[1].isdigit(), "status line %r" % lines[0]
            status = int(parts[1])
            assert 100 <= status <= 599 and status != 101, "unexpected status %d" % status
            assert re.fullmatch(rb"[\t\x20-\x7e\x80-\xff]*", parts[2]), "reason %r" % parts[2]
            headers = []
            for line in lines[1:]:
                assert b":" in line and b"\n" not in line and b"\r" not in line, "field line %r" % line
                name, value = line.split(b":", 1)
                assert re.fullmatch(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name), "field name %r" % name
                assert re.fullmatch(rb"[\t\x20-\x7e\x80-\xff]*", value), "field value %r" % value
                headers.append((name.decode("latin-1"), value.strip(b" \t").decode("latin-1")))
            if status < 200 or status == 204:
                assert not any(name.lower() in ("content-length", "transfer-encoding") for name, _ in headers), headers
            if status < 200:
                self.interim.append(status)
                continue
            break
        found = Response(status, parts[2].decode("latin-1"), parts[0].decode(), headers, b"")
        lengths = found.all("Content-Length")
        codings = found.all("Transfer-Encoding")
        assert len(lengths) <= 1 and len(codings) <= 1, "repeated framing: %r" % headers
        assert not (lengths and codings), "both framings: %r" % headers
        assert not lengths or re.fullmatch(r"[0-9]{1,19}", lengths[0]), lengths
        assert not codings or codings == ["chunked"], codings
        if to_head or status in (204, 304):
            return found
        if codings:
            body = []
            while True:
                line = self._line()
                assert re.fullmatch(rb"[0-9a-fA-F]{1,16}", line), "proxy chunk size %r" % line
                size = int(line, 16)
                if size == 0:
                    break
                data = self._take(size + 2)
                assert data[-2:] == b"\r\n"
                body.append(data[:-2])
            assert self._line() == b"", "proxy emitted a trailer"
            found.body = b"".join(body)
        elif lengths:
            found.body = self._take(int(lengths[0]))
        else:
            while self._more():
                pass
            found.body, self.buffer = self.buffer, b""
        return found

    def ended(self, timeout=3):
        """Whether the proxy closes the connection, with nothing more sent,
        within `timeout`."""
        if self.buffer:
            return False
        original = self.sock.gettimeout()
        self.sock.settimeout(timeout)
        try:
            self.buffer = self.sock.recv(1)
            return self.buffer == b""
        except OSError:
            return False
        finally:
            self.sock.settimeout(original)

    def everything(self, timeout=5):
        """All bytes until the proxy closes. A quiet socket is still open."""
        self.sock.settimeout(timeout)
        try:
            while self._more():
                pass
        except Incomplete:
            pass
        data, self.buffer = self.buffer, b""
        return data


def once(port, data, timeout=5):
    """Sends `data` on a new connection, ends the sending side, and returns
    everything that comes back."""
    with Client(port, timeout) as client:
        client.send(data)
        try:
            client.sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        return client.everything(timeout)
