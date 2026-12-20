"""TLS 1.3 building blocks written a second time, in the plainest way
Python allows, to compare the proxy's own with. Nothing here is fit for
secrets: every step's timing depends on its data."""

import ctypes
import ctypes.util
import hashlib
import hmac
import struct

P25519 = 2 ** 255 - 19
X25519MLKEM768 = 0x11ec
SECP384R1MLKEM1024 = 0x11ed
MLDSA65 = 0x0905
MLDSA87 = 0x0906
# Each hybrid group's OpenSSL name and the sizes of its shares and secret.
HYBRIDS = {X25519MLKEM768: (b"X25519MLKEM768", 1216, 1120, 64), SECP384R1MLKEM1024: (b"SecP384r1MLKEM1024", 1665, 1665, 80)}


class Hybrid:
    """The client's half of X25519MLKEM768, or of SecP384r1MLKEM1024 (RFC
    10024), from OpenSSL's
    libcrypto (3.5 or later) through ctypes, the way OpenSSL's own TLS
    client uses it: a key pair from EVP_PKEY_generate, its share from
    EVP_PKEY_get1_encoded_public_key, and EVP_PKEY_decapsulate. Python has
    no ML-KEM of its own. None of it is available if `available` is
    false."""

    _c = None

    @classmethod
    def library(cls):
        if cls._c is None:
            path = ctypes.util.find_library("crypto") or "libcrypto.so.3"
            try:
                c = ctypes.CDLL(path)
            except OSError:
                cls._c = False
                return False
            vp, sz, cp = ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p
            for name, result, arguments in (
                    ("OpenSSL_version_num", ctypes.c_ulong, []),
                    ("EVP_PKEY_CTX_new_from_name", vp, [vp, cp, cp]),
                    ("EVP_PKEY_CTX_new_from_pkey", vp, [vp, vp, cp]),
                    ("EVP_PKEY_CTX_free", None, [vp]),
                    ("EVP_PKEY_free", None, [vp]),
                    ("EVP_PKEY_keygen_init", ctypes.c_int, [vp]),
                    ("EVP_PKEY_generate", ctypes.c_int, [vp, ctypes.POINTER(vp)]),
                    ("EVP_PKEY_get1_encoded_public_key", sz, [vp, ctypes.POINTER(ctypes.POINTER(ctypes.c_ubyte))]),
                    ("EVP_PKEY_decapsulate_init", ctypes.c_int, [vp, vp]),
                    ("EVP_PKEY_decapsulate", ctypes.c_int, [vp, cp, ctypes.POINTER(sz), cp, sz]),
                    ("CRYPTO_free", None, [vp, cp, ctypes.c_int])):
                function = getattr(c, name)
                function.restype, function.argtypes = result, arguments
            cls._c = c if c.OpenSSL_version_num() >= 0x30500000 else False
        return cls._c

    @classmethod
    def available(cls):
        return bool(cls.library())

    def __init__(self, group=X25519MLKEM768):
        c = self.library()
        assert c, "the hybrid groups need OpenSSL 3.5 or later"
        self.group = group
        name, client, self.answer, self.size = HYBRIDS[group]
        context = c.EVP_PKEY_CTX_new_from_name(None, name, None)
        key = ctypes.c_void_p()
        made = context and c.EVP_PKEY_keygen_init(context) == 1 and c.EVP_PKEY_generate(context, ctypes.byref(key)) == 1
        c.EVP_PKEY_CTX_free(context)
        assert made, "OpenSSL made no %s key" % name.decode()
        self.key = key.value
        pointer = ctypes.POINTER(ctypes.c_ubyte)()
        length = c.EVP_PKEY_get1_encoded_public_key(self.key, ctypes.byref(pointer))
        self.share = bytes(pointer[:length])
        c.CRYPTO_free(pointer, None, 0)
        assert len(self.share) == client, len(self.share)

    def secret(self, answer):
        """The shared secret from the server's share, or None if OpenSSL
        refuses it."""
        c = self.library()
        context = c.EVP_PKEY_CTX_new_from_pkey(None, self.key, None)
        assert context and c.EVP_PKEY_decapsulate_init(context, None) == 1
        size = ctypes.c_size_t(self.size)
        out = ctypes.create_string_buffer(self.size)
        done = c.EVP_PKEY_decapsulate(context, out, ctypes.byref(size), answer, len(answer))
        c.EVP_PKEY_CTX_free(context)
        return out.raw[:size.value] if done == 1 else None

    def __del__(self):
        if getattr(self, "key", None):
            self.library().EVP_PKEY_free(self.key)


def x25519(scalar, point):
    """RFC 7748 section 5."""
    k = int.from_bytes(scalar, "little")
    k &= ~7
    k &= (1 << 254) - 1
    k |= 1 << 254
    x1 = int.from_bytes(point, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in range(254, -1, -1):
        bit = (k >> t) & 1
        swap ^= bit
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a = (x2 + z2) % P25519
        aa = a * a % P25519
        b = (x2 - z2) % P25519
        bb = b * b % P25519
        e = (aa - bb) % P25519
        c = (x3 + z3) % P25519
        d = (x3 - z3) % P25519
        da = d * a % P25519
        cb = c * b % P25519
        x3 = (da + cb) ** 2 % P25519
        z3 = x1 * (da - cb) ** 2 % P25519
        x2 = aa * bb % P25519
        z2 = e * (aa + 121665 * e) % P25519
    if swap:
        x2, x3, z2, z3 = x3, x2, z3, z2
    return (x2 * pow(z2, P25519 - 2, P25519) % P25519).to_bytes(32, "little")


def _rotl(value, count):
    return ((value << count) | (value >> (32 - count))) & 0xffffffff


def chacha20_block(key, counter, nonce):
    """RFC 8439 section 2.3."""
    start = list(struct.unpack("<4I", b"expand 32-byte k")) + list(struct.unpack("<8I", key))
    start += [counter] + list(struct.unpack("<3I", nonce))
    s = list(start)

    def quarter(a, b, c, d):
        s[a] = (s[a] + s[b]) & 0xffffffff
        s[d] = _rotl(s[d] ^ s[a], 16)
        s[c] = (s[c] + s[d]) & 0xffffffff
        s[b] = _rotl(s[b] ^ s[c], 12)
        s[a] = (s[a] + s[b]) & 0xffffffff
        s[d] = _rotl(s[d] ^ s[a], 8)
        s[c] = (s[c] + s[d]) & 0xffffffff
        s[b] = _rotl(s[b] ^ s[c], 7)

    for _ in range(10):
        quarter(0, 4, 8, 12)
        quarter(1, 5, 9, 13)
        quarter(2, 6, 10, 14)
        quarter(3, 7, 11, 15)
        quarter(0, 5, 10, 15)
        quarter(1, 6, 11, 12)
        quarter(2, 7, 8, 13)
        quarter(3, 4, 9, 14)
    return struct.pack("<16I", *((s[i] + start[i]) & 0xffffffff for i in range(16)))


def chacha20(key, counter, nonce, data):
    out = bytearray()
    for at in range(0, len(data), 64):
        stream = chacha20_block(key, (counter + at // 64) & 0xffffffff, nonce)
        out += bytes(a ^ b for a, b in zip(data[at:at + 64], stream))
    return bytes(out)


def poly1305(key, message):
    """RFC 8439 section 2.5."""
    r = int.from_bytes(key[:16], "little") & 0x0ffffffc0ffffffc0ffffffc0fffffff
    s = int.from_bytes(key[16:], "little")
    total = 0
    for at in range(0, len(message), 16):
        total = (total + int.from_bytes(message[at:at + 16] + b"\x01", "little")) * r % (2 ** 130 - 5)
    return ((total + s) & (2 ** 128 - 1)).to_bytes(16, "little")


def _pad16(data):
    return b"\x00" * (-len(data) % 16)


def aead_tag(key, nonce, aad, ciphertext):
    one_time = chacha20_block(key, 0, nonce)[:32]
    lengths = struct.pack("<QQ", len(aad), len(ciphertext))
    return poly1305(one_time, aad + _pad16(aad) + ciphertext + _pad16(ciphertext) + lengths)


def seal(key, nonce, aad, plaintext):
    """RFC 8439 section 2.8: the ciphertext and then its tag."""
    ciphertext = chacha20(key, 1, nonce, plaintext)
    return ciphertext + aead_tag(key, nonce, aad, ciphertext)


def open_(key, nonce, aad, sealed):
    """The plaintext, or None if the tag is wrong."""
    ciphertext, tag = sealed[:-16], sealed[-16:]
    if len(sealed) < 16 or not hmac.compare_digest(tag, aead_tag(key, nonce, aad, ciphertext)):
        return None
    return chacha20(key, 1, nonce, ciphertext)


def _xtime(a):
    return (a << 1 ^ 0x1b) & 0xff if a & 0x80 else a << 1


def _aes_sbox():
    """FIPS 197 section 5.1.1: the inverse in the field, from the powers
    of 3, and then the affine map."""
    powers, value = [], 1
    for _ in range(255):
        powers.append(value)
        value ^= _xtime(value)
    box = []
    for x in range(256):
        inverse = powers[-powers.index(x) % 255] if x else 0
        out = 0x63
        for turn in (0, 4, 5, 6, 7):
            out ^= (inverse >> turn | inverse << 8 - turn) & 0xff
        box.append(out)
    return box


AES_SBOX = _aes_sbox()


def aes128_keys(key):
    """FIPS 197 section 5.2: the eleven round keys."""
    words, constant = [list(key[at:at + 4]) for at in range(0, 16, 4)], 1
    for number in range(4, 44):
        word = list(words[-1])
        if number % 4 == 0:
            word = [AES_SBOX[byte] for byte in word[1:] + word[:1]]
            word[0] ^= constant
            constant = _xtime(constant)
        words.append([a ^ b for a, b in zip(words[-4], word)])
    return [sum(words[4 * round:4 * round + 4], []) for round in range(11)]


def aes128_encrypt(key, block, keys=None):
    """FIPS 197 section 5.1, on one block."""
    keys = keys or aes128_keys(key)
    state = [a ^ b for a, b in zip(block, keys[0])]
    for round in range(1, 11):
        state = [AES_SBOX[byte] for byte in state]
        state = [state[(at + 4 * (at % 4)) % 16] for at in range(16)]
        if round < 10:
            mixed = []
            for column in range(0, 16, 4):
                a = state[column:column + 4]
                for row in range(4):
                    mixed.append(_xtime(a[row] ^ a[(row + 1) % 4]) ^ a[(row + 1) % 4] ^ a[(row + 2) % 4] ^ a[(row + 3) % 4])
            state = mixed
        state = [a ^ b for a, b in zip(state, keys[round])]
    return bytes(state)


def _ghash(h, aad, ciphertext):
    """NIST SP 800-38D sections 6.3 and 6.4, on blocks as integers whose
    first bit is the highest."""
    def times(x, y):
        z = 0
        for bit in range(127, -1, -1):
            if x >> bit & 1:
                z ^= y
            y = y >> 1 ^ 0xe1 << 120 if y & 1 else y >> 1
        return z

    data = aad + bytes(-len(aad) % 16) + ciphertext + bytes(-len(ciphertext) % 16)
    data += struct.pack(">QQ", 8 * len(aad), 8 * len(ciphertext))
    total = 0
    for at in range(0, len(data), 16):
        total = times(total ^ int.from_bytes(data[at:at + 16], "big"), h)
    return total


def _gcm(key, nonce, aad, data, sealing):
    assert len(key) == 16 and len(nonce) == 12
    keys = aes128_keys(key)
    out = bytearray()
    for at in range(0, len(data), 16):
        stream = aes128_encrypt(key, nonce + struct.pack(">I", at // 16 + 2), keys)
        out += bytes(a ^ b for a, b in zip(data[at:at + 16], stream))
    h = int.from_bytes(aes128_encrypt(key, bytes(16), keys), "big")
    mask = int.from_bytes(aes128_encrypt(key, nonce + b"\0\0\0\1", keys), "big")
    tag = _ghash(h, aad, bytes(out) if sealing else data) ^ mask
    return bytes(out), tag.to_bytes(16, "big")


def gcm_seal(key, nonce, aad, plaintext):
    """AEAD_AES_128_GCM (RFC 5116 section 5.1): the ciphertext and then
    its tag."""
    ciphertext, tag = _gcm(key, nonce, aad, plaintext, True)
    return ciphertext + tag


def gcm_open(key, nonce, aad, sealed):
    """The plaintext, or None if the tag is wrong."""
    if len(sealed) < 16:
        return None
    plaintext, tag = _gcm(key, nonce, aad, sealed[:-16], False)
    return plaintext if hmac.compare_digest(tag, sealed[-16:]) else None


def hkdf_extract(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk, info, length):
    out, block = b"", b""
    counter = 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def expand_label(secret, label, context, length):
    """RFC 8446 section 7.1."""
    full = b"tls13 " + label
    info = struct.pack(">H", length) + bytes([len(full)]) + full + bytes([len(context)]) + context
    return hkdf_expand(secret, info, length)


# P-256 (FIPS 186-4 D.1.2.3), the textbook way.
P256 = 2 ** 256 - 2 ** 224 + 2 ** 192 + 2 ** 96 - 1
N256 = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
B256 = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
G256 = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
        0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)


def p256_add(p, q):
    """The sum of two points, each a pair of coordinates or None for the
    point at infinity."""
    if p is None:
        return q
    if q is None:
        return p
    (x1, y1), (x2, y2) = p, q
    if x1 == x2 and (y1 + y2) % P256 == 0:
        return None
    if p == q:
        slope = (3 * x1 * x1 - 3) * pow(2 * y1, -1, P256) % P256
    else:
        slope = (y2 - y1) * pow(x2 - x1, -1, P256) % P256
    x3 = (slope * slope - x1 - x2) % P256
    return x3, (slope * (x1 - x3) - y1) % P256


def p256_multiply(k, point=G256):
    result = None
    while k:
        if k & 1:
            result = p256_add(result, point)
        point = p256_add(point, point)
        k >>= 1
    return result


def ecdsa_verify(public, digest, r, s):
    """FIPS 186-4 section 6.4.2, for a SHA-256 digest."""
    if not (0 < r < N256 and 0 < s < N256):
        return False
    z = int.from_bytes(digest, "big")
    w = pow(s, -1, N256)
    point = p256_add(p256_multiply(z * w % N256), p256_multiply(r * w % N256, public))
    return point is not None and point[0] % N256 == r


def rfc6979(private, digest):
    """The nonce of RFC 6979 section 3.2 for P-256 and SHA-256."""
    x = private.to_bytes(32, "big")
    h1 = (int.from_bytes(digest, "big") % N256).to_bytes(32, "big")
    v, k = b"\x01" * 32, b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        nonce = int.from_bytes(v, "big")
        if 0 < nonce < N256:
            return nonce
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def ecdsa_sign(private, digest):
    nonce = rfc6979(private, digest)
    r = p256_multiply(nonce)[0] % N256
    s = pow(nonce, -1, N256) * (int.from_bytes(digest, "big") + r * private) % N256
    return r, s


def der_signature(data):
    """The two integers of an ECDSA-Sig-Value, or None unless the encoding
    is the one and only DER encoding."""
    def integer(at):
        if at + 2 > len(data) or data[at] != 2 or not 0 < data[at + 1] < 0x80:
            return None, at
        end = at + 2 + data[at + 1]
        body = data[at + 2:end]
        if end > len(data) or body[0] & 0x80 or (len(body) > 1 and body[0] == 0 and not body[1] & 0x80):
            return None, at
        return int.from_bytes(body, "big"), end
    if len(data) < 2 or data[0] != 0x30 or data[1] >= 0x80 or data[1] != len(data) - 2:
        return None
    r, at = integer(2)
    if r is None:
        return None
    s, at = integer(at)
    if s is None or at != len(data):
        return None
    return r, s


# A TLS 1.3 client that does what a test tells it, right or wrong.

CHANGE, ALERT, HANDSHAKE, DATA = 20, 21, 22, 23
RETRY = hashlib.sha256(b"HelloRetryRequest").digest()
USUAL = object()


class Alerted(Exception):
    """The server sent an alert."""

    def __init__(self, level, code):
        super().__init__("alert %d at level %d" % (code, level))
        self.level, self.code = level, code


class Ended(Exception):
    """The server closed the connection without saying why."""


def u8(body):
    return bytes([len(body)]) + body


def u16(body):
    return struct.pack(">H", len(body)) + body


def u24(body):
    return struct.pack(">I", len(body))[1:] + body


def extension(kind, body):
    return struct.pack(">H", kind) + u16(body)


def shorts(values):
    return b"".join(struct.pack(">H", value) for value in values)


def extensions(name=b"example.test", versions=(0x0304,), groups=(0x1d,), shares=(), schemes=(0x0403,), alpn=(), early=False,
               first=(), last=()):
    """The extensions of an ordinary ClientHello as (kind, body) pairs,
    with room for a test to put others before and after."""
    found = list(first)
    if name is not None:
        found.append((0, u16(b"\x00" + u16(name))))
    if versions is not None:
        found.append((43, u8(shorts(versions))))
    if groups is not None:
        found.append((10, u16(shorts(groups))))
    if schemes is not None:
        found.append((13, u16(shorts(schemes))))
    if shares is not None:
        found.append((51, u16(b"".join(struct.pack(">H", group) + u16(key) for group, key in shares))))
    if alpn:
        found.append((16, u16(b"".join(u8(protocol) for protocol in alpn))))
    if early:
        found.append((42, b""))
    found.extend(last)
    if early:
        found.append((41, b""))
    return found


def client_hello(found, random=bytes(32), session=b"", suites=(0x1303,), compression=b"\x00", version=0x0303, kind=1):
    body = struct.pack(">H", version) + random + u8(session) + u16(shorts(suites)) + u8(compression)
    if found is not None:
        body += u16(b"".join(extension(kind, data) for kind, data in found))
    return bytes([kind]) + u24(body)


def record(kind, body, version=0x0303):
    return bytes([kind]) + struct.pack(">H", version) + u16(body)


class Keys:
    """One direction's record protection."""

    def __init__(self, secret):
        self.secret = secret
        self.key = expand_label(secret, b"key", b"", 32)
        self.iv = expand_label(secret, b"iv", b"", 12)
        self.sequence = 0

    def nonce(self):
        return (int.from_bytes(self.iv, "big") ^ self.sequence).to_bytes(12, "big")

    def seal(self, kind, body, pad=0):
        inner = body + bytes([kind]) + bytes(pad)
        header = b"\x17\x03\x03" + struct.pack(">H", len(inner) + 16)
        sealed = seal(self.key, self.nonce(), header, inner)
        self.sequence += 1
        return header + sealed

    def open(self, header, body):
        inner = open_(self.key, self.nonce(), header, body)
        if inner is None:
            raise AssertionError("the server sent a record that does not open")
        self.sequence += 1
        inner = inner.rstrip(b"\x00")
        return inner[-1], inner[:-1]

    def next(self):
        return Keys(expand_label(self.secret, b"traffic upd", b"", 32))


class Client:
    def __init__(self, sock, private=None, timeout=10, hybrid=False, group=X25519MLKEM768):
        self.sock = sock
        self.sock.settimeout(timeout)
        self.private = private or bytes(range(1, 33))
        self.share = x25519(self.private, b"\x09" + bytes(31))
        # With `hybrid`, a key pair of the hybrid `group` too, whose share is
        # `self.hybrid.share`.
        self.hybrid = Hybrid(group) if hybrid else None
        self.records = []
        self.transcript = b""
        self.pending = b""
        self.raw = b""
        self.read = self.write = None
        self.messages = []
        self.changes = 0

    # Sending.

    def send(self, data):
        self.sock.sendall(data)

    def send_hello(self, found=USUAL, pieces=None, **more):
        """Sends a ClientHello, by default one this server accepts, and
        returns the message. `pieces` cuts it into records of that size."""
        if found is USUAL:
            found = extensions(shares=((0x1d, self.share),))
        message = client_hello(found, **more)
        self.transcript += message
        self.send_message(message, pieces)
        return message

    def send_message(self, message, pieces=None):
        pieces = pieces or len(message)
        self.send(b"".join(record(HANDSHAKE, message[at:at + pieces], 0x0301) for at in range(0, len(message), pieces)))

    def send_sealed(self, kind, body, pad=0):
        self.send(self.write.seal(kind, body, pad))

    def send_finished(self, change=True, verify=None, pieces=None):
        if change:
            self.send(record(CHANGE, b"\x01"))
        if verify is None:
            verify = self.finished(self.client_secret)
        message = b"\x14" + u24(verify)
        pieces = pieces or len(message)
        for at in range(0, len(message), pieces):
            self.send_sealed(HANDSHAKE, message[at:at + pieces])
        self.write = Keys(self.client_application)

    # Receiving.

    def need(self, count):
        """Reads until `count` bytes are held. What came before a timeout
        is kept, so a record can be read again after one."""
        while len(self.raw) < count:
            more = self.sock.recv(65536)
            if not more:
                raise Ended()
            self.raw += more

    def exactly(self, count):
        self.need(count)
        data, self.raw = self.raw[:count], self.raw[count:]
        return data

    def read_record(self):
        """The next record's kind and contents, opened if keys are on. An
        alert is raised, not returned."""
        while True:
            self.need(5)
            self.need(5 + struct.unpack(">H", self.raw[3:5])[0])
            header = self.exactly(5)
            body = self.exactly(struct.unpack(">H", header[3:])[0])
            self.records.append((header[0], len(body)))
            kind = header[0]
            if kind == DATA and self.read is not None:
                kind, body = self.read.open(header, body)
            elif kind == CHANGE:
                assert body == b"\x01", body
                self.changes += 1
                continue
            if kind == ALERT:
                raise Alerted(body[0], body[1])
            return kind, body

    def read_message(self):
        """The next handshake message as (type, body), added to the
        transcript."""
        while len(self.pending) < 4 or len(self.pending) < 4 + int.from_bytes(self.pending[1:4], "big"):
            kind, body = self.read_record()
            assert kind == HANDSHAKE, kind
            self.pending += body
        end = 4 + int.from_bytes(self.pending[1:4], "big")
        message, self.pending = self.pending[:end], self.pending[end:]
        self.messages.append(message)
        return message[0], message[4:], message

    def expect_alert(self):
        """The alert the server answers with, or None if it only closes."""
        try:
            while True:
                self.read_record()
        except Alerted as alert:
            return alert.code
        except (Ended, ConnectionError, TimeoutError, OSError):
            return None

    # The handshake.

    def digest(self):
        return hashlib.sha256(self.transcript).digest()

    def finished(self, secret):
        return hmac.new(expand_label(secret, b"finished", b"", 32), self.digest(), hashlib.sha256).digest()

    def read_server_hello(self):
        kind, body, message = self.read_message()
        assert kind == 2 and body[:2] == b"\x03\x03", (kind, body[:2])
        self.server_random = body[2:34]
        length = body[34]
        self.session_echo = body[35:35 + length]
        at = 35 + length
        assert body[at:at + 3] == b"\x13\x03\x00", body[at:at + 3]
        self.server_extensions = self.parse_extensions(body[at + 3:])
        if self.server_random == RETRY:
            first = self.transcript
            self.transcript = b"\xfe\x00\x00\x20" + hashlib.sha256(first).digest() + message
            return False
        self.transcript += message
        assert self.server_extensions[43] == b"\x03\x04"
        group, length = struct.unpack(">HH", self.server_extensions[51][:4])
        self.group = group
        if group in HYBRIDS:
            assert self.hybrid is not None and self.hybrid.group == group, group
            assert length == self.hybrid.answer == len(self.server_extensions[51]) - 4, length
            shared = self.hybrid.secret(self.server_extensions[51][4:])
            assert shared is not None and len(shared) == self.hybrid.size
        else:
            assert (group, length) == (0x1d, 32)
            shared = x25519(self.private, self.server_extensions[51][4:])
        empty = hashlib.sha256(b"").digest()
        early = hkdf_extract(bytes(32), bytes(32))
        self.handshake_secret = hkdf_extract(expand_label(early, b"derived", empty, 32), shared)
        self.client_secret = expand_label(self.handshake_secret, b"c hs traffic", self.digest(), 32)
        self.server_secret = expand_label(self.handshake_secret, b"s hs traffic", self.digest(), 32)
        self.read = Keys(self.server_secret)
        self.write = Keys(self.client_secret)
        return True

    @staticmethod
    def parse_extensions(data):
        length = struct.unpack(">H", data[:2])[0]
        assert length == len(data) - 2, (length, len(data))
        found, at = {}, 2
        while at < len(data):
            kind, size = struct.unpack(">HH", data[at:at + 4])
            assert kind not in found
            found[kind] = data[at + 4:at + 4 + size]
            at += 4 + size
        assert at == len(data)
        return found

    def read_flight(self, public=None):
        """Reads and checks the server's protected flight. `public` is the
        point the certificate's key must be, for ECDSA. An ML-DSA-65
        signature is kept, with what it signs, in `self.signature` and
        `self.signed`, for the caller to check."""
        kind, body, message = self.read_message()
        assert kind == 8, kind
        self.encrypted_extensions = self.parse_extensions(body)
        self.transcript += message
        kind, body, message = self.read_message()
        assert kind == 11 and body[0] == 0, kind
        assert int.from_bytes(body[1:4], "big") == len(body) - 4
        self.certificates, at = [], 4
        while at < len(body):
            size = int.from_bytes(body[at:at + 3], "big")
            self.certificates.append(body[at + 3:at + 3 + size])
            at += 3 + size
            assert body[at:at + 2] == b"\x00\x00"
            at += 2
        self.transcript += message
        signed = b"\x20" * 64 + b"TLS 1.3, server CertificateVerify\x00" + self.digest()
        kind, body, message = self.read_message()
        assert kind == 15 and body[:2] in (b"\x04\x03", b"\x09\x05", b"\x09\x06"), (kind, body[:2])
        assert struct.unpack(">H", body[2:4])[0] == len(body) - 4
        self.scheme = struct.unpack(">H", body[:2])[0]
        self.signature, self.signed = body[4:], signed
        if public is not None:
            # A caller with an ECDSA key to check against gets ECDSA, checked.
            assert self.scheme == 0x0403, self.scheme
        if self.scheme in (MLDSA65, MLDSA87):
            assert len(body) - 4 == (3309 if self.scheme == MLDSA65 else 4627), len(body)
        else:
            pair = der_signature(body[4:])
            assert pair is not None, body[4:].hex()
            if public is not None:
                assert ecdsa_verify(public, hashlib.sha256(signed).digest(), *pair), "the signature does not verify"
        self.transcript += message
        expected = self.finished(self.server_secret)
        kind, body, message = self.read_message()
        assert kind == 20 and body == expected, (kind, body.hex(), expected.hex())
        self.transcript += message
        assert self.pending == b""
        master = hkdf_extract(expand_label(self.handshake_secret, b"derived", hashlib.sha256(b"").digest(), 32), bytes(32))
        self.client_application = expand_label(master, b"c ap traffic", self.digest(), 32)
        self.server_application = expand_label(master, b"s ap traffic", self.digest(), 32)
        # What the server sends after its Finished is under these.
        self.read = Keys(self.server_application)

    def handshake(self, public=None, found=USUAL, **more):
        self.send_hello(found, **more)
        assert self.read_server_hello()
        self.read_flight(public)
        self.send_finished()
        return self

    # An open connection.

    def write_data(self, data, pad=0):
        self.send_sealed(DATA, data, pad)

    def read_data(self, count):
        """Exactly `count` bytes of application data. A KeyUpdate from the
        server is followed on the way."""
        data = b""
        while len(data) < count:
            kind, body = self.read_record()
            if kind == HANDSHAKE:
                assert body == b"\x18\x00\x00\x01\x00", body
                self.read = self.read.next()
                self.updated = True
                continue
            assert kind == DATA, kind
            data += body
        assert len(data) == count, (len(data), count)
        return data

    def update(self, request):
        self.send_sealed(HANDSHAKE, b"\x18\x00\x00\x01" + bytes([request]))
        self.write = self.write.next()

    def close(self):
        """Says goodbye and returns whether the server said it back."""
        self.send_sealed(ALERT, b"\x01\x00")
        try:
            self.read_record()
        except Alerted as alert:
            return alert.code == 0
        except (Ended, ConnectionError, TimeoutError, OSError):
            return False
        return False


class Stream:
    """An open connection as the socket a test client expects: what is
    sent is sealed and what is received is opened. `recv` returns nothing
    at the end, and `ended` says how it came: "notify" for a close_notify,
    "cut" for a connection closed without one, or the alert's number."""

    def __init__(self, client, pieces=16384):
        self.client = client
        self.pieces = pieces
        self.buffer = b""
        self.ended = None
        self.updates = 0

    def sendall(self, data):
        for at in range(0, len(data), self.pieces):
            self.client.write_data(data[at:at + self.pieces])

    def recv(self, count):
        while not self.buffer and self.ended is None:
            try:
                kind, body = self.client.read_record()
            except Alerted as alert:
                self.ended = "notify" if alert.code == 0 else alert.code
                break
            except (Ended, ConnectionError):
                self.ended = "cut"
                break
            if kind == HANDSHAKE:
                assert body == b"\x18\x00\x00\x01\x00", body
                self.client.read = self.client.read.next()
                self.updates += 1
                continue
            assert kind == DATA, kind
            self.buffer += body
        data, self.buffer = self.buffer[:count], self.buffer[count:]
        return data

    def shutdown(self, how):
        """Ends the sending side as TLS does, and then as TCP does."""
        self.client.send_sealed(ALERT, b"\x01\x00")
        self.client.sock.shutdown(how)

    def settimeout(self, timeout):
        self.client.sock.settimeout(timeout)

    def gettimeout(self):
        return self.client.sock.gettimeout()

    def setsockopt(self, *arguments):
        self.client.sock.setsockopt(*arguments)

    def close(self):
        self.client.sock.close()
