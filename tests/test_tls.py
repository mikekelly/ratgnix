"""The TLS primitives against published vectors and against second
implementations: hashlib, tlslib and, where it is installed, openssl."""

import hashlib
import hmac
import random
import shutil
import struct
import subprocess
import tempfile
import unittest

import rfc9001
import tlslib
from harness import TLSCHECK


def pack(*parts):
    return b"".join(struct.pack("<I", len(part)) + part for part in parts)


def run(mode, data, *args):
    done = subprocess.run([TLSCHECK, mode, *args], input=data, capture_output=True)
    assert done.returncode == 0, (done.returncode, mode, done.stderr[:200])
    return done.stdout.decode().split("\n")[:-1]


def one(mode, *parts):
    answers = run(mode, pack(*parts))
    assert len(answers) == 1, answers
    return answers[0]


def h(text):
    return bytes.fromhex(text.replace(" ", "").replace("\n", ""))


def short(length):
    return struct.pack("<H", length)


SUNSCREEN = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, "
             b"sunscreen would be it.")


class Sha256(unittest.TestCase):
    def test_published_digests(self):
        cases = [
            (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
            (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
            (b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
             "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
            (b"a" * 1000000, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"),
        ]
        self.assertEqual(run("sha256", pack(*(message for message, _ in cases))), [digest for _, digest in cases])

    def test_every_length_around_the_block_boundaries(self):
        rng = random.Random(11)
        messages = [rng.randbytes(length) for length in list(range(0, 260)) + [511, 512, 513, 4095, 65537]]
        expected = [hashlib.sha256(message).hexdigest() for message in messages]
        self.assertEqual(run("sha256", pack(*messages)), expected)

    def test_any_way_of_cutting_the_input_gives_the_same_digest(self):
        rng = random.Random(12)
        messages = [rng.randbytes(length) for length in list(range(0, 200, 3)) + [1000, 4099]]
        expected = [hashlib.sha256(message).hexdigest() for message in messages]
        for pieces in (1, 3, 55, 56, 63, 64, 65, 127, 128, 1000):
            self.assertEqual(run("sha256", pack(*messages), str(pieces)), expected, pieces)


class Hmac(unittest.TestCase):
    def test_rfc_4231(self):
        cases = [
            (b"\x0b" * 20, b"Hi There", "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
            (b"Jefe", b"what do ya want for nothing?", "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
            (b"\xaa" * 20, b"\xdd" * 50, "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"),
            (bytes(range(1, 26)), b"\xcd" * 50, "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"),
            (b"\xaa" * 131, b"Test Using Larger Than Block-Size Key - Hash Key First",
             "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"),
            (b"\xaa" * 131, b"This is a test using a larger than block-size key and a larger than block-size data. "
             b"The key needs to be hashed before being used by the HMAC algorithm.",
             "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"),
        ]
        data = b"".join(pack(key, message) for key, message, _ in cases)
        self.assertEqual(run("hmac", data), [digest for _, _, digest in cases])

    def test_keys_and_messages_of_every_shape(self):
        rng = random.Random(13)
        cases = [(rng.randbytes(key), rng.randbytes(message))
                 for key in (0, 1, 31, 32, 33, 63, 64, 65, 100, 200) for message in (0, 1, 55, 56, 64, 119, 120, 500)]
        data = b"".join(pack(key, message) for key, message in cases)
        self.assertEqual(run("hmac", data), [hmac.new(key, message, "sha256").hexdigest() for key, message in cases])


class Hkdf(unittest.TestCase):
    def test_rfc_5869(self):
        cases = [
            (h("0b" * 22), bytes(range(13)), bytes(range(0xf0, 0xfa)), 42,
             "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
             "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"),
            (bytes(range(0x50)), bytes(range(0x60, 0xb0)), bytes(range(0xb0, 0x100)), 82,
             "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
             "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09"
             "da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87"),
            (h("0b" * 22), b"", b"", 42,
             "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
             "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"),
        ]
        for ikm, salt, info, length, prk, okm in cases:
            self.assertEqual(one("extract", salt, ikm), prk)
            self.assertEqual(one("expand", h(prk), info, short(length)), okm)

    def test_any_length_up_to_the_most_there_is(self):
        rng = random.Random(14)
        key, info = rng.randbytes(32), rng.randbytes(40)
        lengths = [0, 1, 31, 32, 33, 64, 65, 1000, 8159, 8160]
        data = b"".join(pack(key, info, short(length)) for length in lengths)
        self.assertEqual(run("expand", data), [tlslib.hkdf_expand(key, info, length).hex() for length in lengths])
        self.assertEqual(one("expand", key, info, short(8161)), "refused")
        self.assertEqual(one("expand", key, info, short(65535)), "refused")

    def test_labels_of_the_example_handshake(self):
        # RFC 8448 section 3.
        empty = hashlib.sha256(b"").digest()
        early = one("extract", bytes(32), bytes(32))
        self.assertEqual(early, "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a")
        derived = one("label", h(early), b"derived", empty, short(32))
        self.assertEqual(derived, "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba")
        handshake = one("extract", h(derived), h("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d"))
        self.assertEqual(handshake, "1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac")
        hello = h("860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8")
        self.assertEqual(one("label", h(handshake), b"c hs traffic", hello, short(32)),
                         "b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21")
        self.assertEqual(one("label", h(handshake), b"s hs traffic", hello, short(32)),
                         "b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38")
        self.assertEqual(one("label", h(handshake), b"derived", empty, short(32)),
                         "43de77e0c77713859a944db9db2590b53190a65b3ee2e4f12dd7a0bb7ce254b4")

    def test_labels_and_contexts_of_every_length(self):
        rng = random.Random(15)
        secret = rng.randbytes(32)
        cases = [(rng.randbytes(label), rng.randbytes(context), length)
                 for label in (0, 1, 12, 249) for context in (0, 32, 255) for length in (0, 12, 32, 100)]
        data = b"".join(pack(secret, label, context, short(length)) for label, context, length in cases)
        expected = [tlslib.expand_label(secret, label, context, length).hex() for label, context, length in cases]
        self.assertEqual(run("label", data), expected)
        self.assertEqual(one("label", secret, b"x" * 250, b"", short(32)), "refused")
        self.assertEqual(one("label", secret, b"", b"x" * 256, short(32)), "refused")


class ChaCha20Poly1305(unittest.TestCase):
    KEY = bytes(range(0x80, 0xa0))
    NONCE = h("070000004041424344454647")
    AAD = h("50515253c0c1c2c3c4c5c6c7")

    def test_the_cipher_of_rfc_8439(self):
        answer = one("chacha20", bytes(range(32)), h("000000000000004a00000000"), struct.pack("<I", 1), SUNSCREEN)
        self.assertEqual(answer, (
            "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593dabcd62b357"
            "1639d624e65152ab8f530c359f0861d807ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
            "5af90bbf74a35be6b40b8eedf2785e42874d"))

    def test_the_cipher_at_every_length_and_counter(self):
        rng = random.Random(16)
        cases = [(rng.randbytes(32), rng.randbytes(12), counter, rng.randbytes(length))
                 for counter in (0, 1, 7, 0xffffffff) for length in (0, 1, 63, 64, 65, 127, 128, 129, 1000)]
        data = b"".join(pack(key, nonce, struct.pack("<I", counter), text) for key, nonce, counter, text in cases)
        self.assertEqual(run("chacha20", data),
                         [tlslib.chacha20(key, counter, nonce, text).hex() for key, nonce, counter, text in cases])

    def test_the_cipher_where_eight_blocks_go_at_once(self):
        # Lengths around the eight blocks that are made together, and
        # block numbers that wrap around within such a group.
        rng = random.Random(21)
        cases = [(rng.randbytes(32), rng.randbytes(12), counter, rng.randbytes(length))
                 for counter in (0, 1, 0xfffffff8, 0xfffffffb, 0xffffffff)
                 for length in (448, 511, 512, 513, 575, 576, 1023, 1024, 1025, 4096 + 17, 16384)]
        data = b"".join(pack(key, nonce, struct.pack("<I", counter), text) for key, nonce, counter, text in cases)
        self.assertEqual(run("chacha20", data),
                         [tlslib.chacha20(key, counter, nonce, text).hex() for key, nonce, counter, text in cases])

    def test_the_authenticator_where_four_blocks_go_at_once(self):
        # From eight blocks on, four are taken at a time with powers of
        # the key. Keys and blocks at their extremes make every carry in
        # those sums as large as it gets.
        rng = random.Random(22)
        ones = b"\xff" * 16
        keys = [ones, h("fb" + "ff" * 15), bytes(16), h("ff" * 8 + "00" * 8), h("00" * 8 + "ff" * 8)]
        keys += [rng.randbytes(16) for _ in range(6)]
        cases = []
        for r in keys:
            for length in (112, 127, 128, 129, 143, 144, 176, 191, 192, 193, 255, 256, 257, 1024, 4099, 16384, 16384 + 15):
                for fill in (ones, h("fb" + "ff" * 15), None):
                    body = rng.randbytes(length) if fill is None else (fill * (length // 16 + 1))[:length]
                    cases.append((r + rng.choice([ones, bytes(16), rng.randbytes(16)]), body))
        data = b"".join(pack(key, message) for key, message in cases)
        self.assertEqual(run("poly1305", data), [tlslib.poly1305(key, message).hex() for key, message in cases])

    def test_what_the_timing_mode_times(self):
        # tools/tlsbench.py reads speeds from this mode, so what it runs is
        # checked too: the byte it prints comes from the real result.
        def timed(*args):
            return subprocess.run([TLSCHECK, "time", *args], capture_output=True)

        key, nonce, header = bytes([7]) * 32, bytes([9]) * 12, bytes([23, 3, 3, 0, 0])
        for size in (64, 1000, 16384):
            data = bytes(i * 7 & 255 for i in range(size))
            mixed = tlslib.chacha20(key, 1, nonce, data)
            sealed = tlslib.seal(key, nonce, header, data)
            closed = tlslib.gcm_seal(key[:16], nonce, header, data)
            for what, expected in (("chacha20", mixed[-1]), ("poly1305", tlslib.poly1305(key, data)[0] ^ data[-1]),
                                   ("seal", sealed[-16] ^ sealed[-17]), ("open", data[-1]),
                                   ("sha256", hashlib.sha256(data).digest()[0] ^ data[-1]),
                                   ("gcm-seal", closed[-16] ^ closed[-17])):
                with self.subTest(what=what, size=size):
                    done = timed(what, str(size), "1")
                    self.assertEqual((done.returncode, done.stdout), (0, b"%d\n" % expected))
        self.assertEqual(timed("chacha20", "16384", "0").stdout, b"%d\n" % (16383 * 7 & 255))
        for args in (["nothing", "64", "1"], ["chacha20", "many", "1"], ["chacha20", "64"], []):
            self.assertEqual(timed(*args).returncode, 2, args)

    def test_the_authenticator_of_rfc_8439(self):
        key = h("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
        self.assertEqual(one("poly1305", key, b"Cryptographic Forum Research Group"), "a8061dc1305136c6c22b8baf0c0127a9")

    def test_the_authenticator_where_carries_and_the_last_reduction_matter(self):
        # RFC 8439 appendix A.3, vectors 5 to 11, and a wider sweep of the
        # same kind against tlslib.
        ones = b"\xff" * 16
        cases = [
            (h("02" + "00" * 31), ones, "03000000000000000000000000000000"),
            (h("02" + "00" * 15) + ones, h("02" + "00" * 15), "03000000000000000000000000000000"),
            (h("01" + "00" * 31), ones + h("f0" + "ff" * 15) + h("11" + "00" * 15), "05000000000000000000000000000000"),
            (h("01" + "00" * 31), ones + h("fb" + "fe" * 15) + h("01" * 16), "00000000000000000000000000000000"),
            (h("02" + "00" * 31), h("fd" + "ff" * 15), "faffffffffffffffffffffffffffffff"),
            (h("01" + "00" * 7 + "04" + "00" * 23),
             h("e33594d7505e43b900000000000000003394d7505e4379cd01000000000000000000000000000000000000000000000001000000000000000000000000000000"),
             "14000000000000005500000000000000"),
            (h("01" + "00" * 7 + "04" + "00" * 23),
             h("e33594d7505e43b900000000000000003394d7505e4379cd010000000000000000000000000000000000000000000000"),
             "13000000000000000000000000000000"),
        ]
        data = b"".join(pack(key, message) for key, message, _ in cases)
        self.assertEqual(run("poly1305", data), [tag for _, _, tag in cases])
        rng = random.Random(17)
        extremes = [bytes(16), ones, h("fb" + "ff" * 15), h("fa" + "ff" * 15), h("00" * 15 + "80"), h("ff" * 8 + "00" * 8)]
        sweep = []
        for r in extremes + [rng.randbytes(16) for _ in range(20)]:
            for s in (bytes(16), ones, rng.randbytes(16)):
                for blocks in (0, 1, 2, 5):
                    for tail in (0, 1, 15):
                        body = b"".join(rng.choice(extremes + [rng.randbytes(16)]) for _ in range(blocks))
                        sweep.append((r + s, body + rng.choice([b"\xff", b"\x00"]) * tail))
        data = b"".join(pack(key, message) for key, message in sweep)
        self.assertEqual(run("poly1305", data), [tlslib.poly1305(key, message).hex() for key, message in sweep])

    def test_messages_cut_anywhere_authenticate_alike(self):
        rng = random.Random(18)
        cases = [(rng.randbytes(32), rng.randbytes(length)) for length in list(range(0, 70)) + [255, 256, 257, 4096]]
        data = b"".join(pack(key, message) for key, message in cases)
        self.assertEqual(run("poly1305", data), [tlslib.poly1305(key, message).hex() for key, message in cases])

    def test_sealing_as_in_rfc_8439(self):
        sealed = one("seal", self.KEY, self.NONCE, self.AAD, SUNSCREEN)
        self.assertEqual(sealed, (
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b"
            "1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
            "3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691"))
        raw = bytes.fromhex(sealed)
        self.assertEqual(one("open", self.KEY, self.NONCE, self.AAD, raw[:-16], raw[-16:]), SUNSCREEN.hex())

    def test_sealed_text_of_every_length_opens_elsewhere_and_here(self):
        rng = random.Random(19)
        cases = [(rng.randbytes(32), rng.randbytes(12), rng.randbytes(aad), rng.randbytes(length))
                 for aad in (0, 5, 16, 17) for length in (0, 1, 15, 16, 17, 63, 64, 65, 1000, 16385)]
        sealed = run("seal", b"".join(pack(*case) for case in cases))
        self.assertEqual(sealed, [tlslib.seal(*case).hex() for case in cases])
        back = b"".join(pack(key, nonce, aad, bytes.fromhex(text)[:-16], bytes.fromhex(text)[-16:])
                        for (key, nonce, aad, _), text in zip(cases, sealed))
        self.assertEqual(run("open", back), [case[3].hex() for case in cases])

    def test_nothing_altered_opens_and_nothing_is_decrypted_on_refusal(self):
        rng = random.Random(20)
        key, nonce, aad, text = rng.randbytes(32), rng.randbytes(12), rng.randbytes(13), rng.randbytes(90)
        sealed = bytearray(tlslib.seal(key, nonce, aad, text))
        attempts = []
        for bit in range(len(sealed) * 8):
            changed = bytearray(sealed)
            changed[bit // 8] ^= 1 << (bit % 8)
            attempts.append(pack(key, nonce, aad, bytes(changed[:-16]), bytes(changed[-16:])))
        for other in (bytes(13), aad[:-1], aad + b"\x00", b""):
            attempts.append(pack(key, nonce, other, bytes(sealed[:-16]), bytes(sealed[-16:])))
        attempts.append(pack(key, bytes(12), aad, bytes(sealed[:-16]), bytes(sealed[-16:])))
        attempts.append(pack(bytes(32), nonce, aad, bytes(sealed[:-16]), bytes(sealed[-16:])))
        for tag in (b"", bytes(sealed[-16:-1]), bytes(sealed[-16:]) + b"\x00"):
            attempts.append(pack(key, nonce, aad, bytes(sealed[:-16]), tag))
        self.assertEqual(run("open", b"".join(attempts)), ["refused"] * len(attempts))


class Aes128Gcm(unittest.TestCase):
    def test_the_cipher_of_fips_197(self):
        # Appendix C.1 and appendix B.
        self.assertEqual(one("aes", h("000102030405060708090a0b0c0d0e0f"), h("00112233445566778899aabbccddeeff")),
                         "69c4e0d86a7b0430d8cdb78070b4c55a")
        self.assertEqual(one("aes", h("2b7e151628aed2a6abf7158809cf4f3c"), h("3243f6a8885a308d313198a2e0370734")),
                         "3925841d02dc09fbdc118597196a0b32")
        self.assertEqual(one("aes", bytes(16), bytes(15)), "refused")
        self.assertEqual(one("aes", bytes(15), bytes(16)), "refused")

    def test_every_byte_in_every_place_of_a_block(self):
        # The S-box works on all the bytes of four blocks at once, each at
        # a bit of its own. With a key of zeros, the first round sees the
        # block as it is given: every value in every one of 64 places.
        rng = random.Random(30)
        blocks = b"".join(bytes((value + place) % 256 for place in range(64)) for value in range(256))
        for key in (bytes(16), b"\xff" * 16, rng.randbytes(16)):
            expected = b"".join(tlslib.aes128_encrypt(key, blocks[at:at + 16]) for at in range(0, len(blocks), 16))
            self.assertEqual(one("aes", key, blocks), expected.hex())

    def test_the_cipher_alone_and_in_fours(self):
        rng = random.Random(31)
        cases = [(rng.randbytes(16), rng.randbytes(16 * count)) for count in (1, 2, 3, 4, 5, 7, 8, 9, 13) for _ in range(6)]
        data = b"".join(pack(key, blocks) for key, blocks in cases)
        expected = [b"".join(tlslib.aes128_encrypt(key, blocks[at:at + 16]) for at in range(0, len(blocks), 16)).hex()
                    for key, blocks in cases]
        self.assertEqual(run("aes", data), expected)

    @unittest.skipUnless(shutil.which("openssl"), "needs openssl")
    def test_the_cipher_as_openssl_has_it(self):
        rng = random.Random(32)
        for _ in range(6):
            key, blocks = rng.randbytes(16), rng.randbytes(16 * 40)
            theirs = subprocess.run(["openssl", "enc", "-aes-128-ecb", "-nopad", "-K", key.hex()], input=blocks, capture_output=True)
            self.assertEqual(theirs.returncode, 0, theirs.stderr)
            self.assertEqual(one("aes", key, blocks), theirs.stdout.hex())

    def test_the_cases_of_the_gcm_specification(self):
        # McGrew and Viega, appendix B, test cases 1 to 4.
        key, nonce = h("feffe9928665731c6d6a8f9467308308"), h("cafebabefacedbaddecaf888")
        text = h("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                 "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255")
        sealed = h("42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
                   "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985")
        cases = [
            (bytes(16), bytes(12), b"", b"", "58e2fccefa7e3061367f1d57a4e7455a"),
            (bytes(16), bytes(12), b"", bytes(16), "0388dace60b6a392f328c2b971b2fe78" "ab6e47d42cec13bdf53a67b21257bddf"),
            (key, nonce, b"", text, sealed.hex() + "4d5c2af327cd64a62cf35abd2ba6fab4"),
            (key, nonce, h("feedfacedeadbeeffeedfacedeadbeefabaddad2"), text[:60], sealed[:60].hex() + "5bc94fbc3221a5db94fae95ae7121a47"),
        ]
        self.assertEqual(run("gcm-seal", b"".join(pack(*case[:4]) for case in cases)), [case[4] for case in cases])
        back = b"".join(pack(key, nonce, aad, bytes.fromhex(out)[:-16], bytes.fromhex(out)[-16:]) for key, nonce, aad, _, out in cases)
        self.assertEqual(run("gcm-open", back), [case[3].hex() for case in cases])

    def test_the_initial_packets_of_rfc_9001(self):
        # Appendix A.2 and A.3: the payloads as protected, and the masks
        # that hide the headers.
        def nonce(iv, number):
            return bytes(a ^ b for a, b in zip(iv, number.to_bytes(12, "big")))

        self.assertEqual(one("gcm-seal", rfc9001.CLIENT_KEY, nonce(rfc9001.CLIENT_IV, 2), rfc9001.CLIENT_HEADER, rfc9001.CLIENT_PAYLOAD),
                         rfc9001.CLIENT_PACKET[len(rfc9001.CLIENT_HEADER):].hex())
        self.assertEqual(one("gcm-seal", rfc9001.SERVER_KEY, nonce(rfc9001.SERVER_IV, 1), rfc9001.SERVER_HEADER, rfc9001.SERVER_PAYLOAD),
                         rfc9001.SERVER_PACKET[len(rfc9001.SERVER_HEADER):].hex())
        self.assertEqual(one("aes", rfc9001.CLIENT_HP, rfc9001.CLIENT_SAMPLE)[:10], rfc9001.CLIENT_MASK.hex())
        self.assertEqual(one("aes", rfc9001.SERVER_HP, rfc9001.SERVER_SAMPLE)[:10], rfc9001.SERVER_MASK.hex())
        # A.4: a Retry's tag is that of an empty text under a key and a
        # nonce that the RFC fixes, over the client's connection ID and
        # the packet (section 5.8).
        pseudo = bytes([len(rfc9001.DESTINATION)]) + rfc9001.DESTINATION + rfc9001.RETRY[:-16]
        self.assertEqual(one("gcm-seal", h("be0c690b9f66575a1d766b54e368c84e"), h("461599d35d632bf2239825bb"), pseudo, b""),
                         rfc9001.RETRY[-16:].hex())

    def test_sealed_text_of_every_length_opens_elsewhere_and_here(self):
        rng = random.Random(33)
        cases = [(rng.randbytes(16), rng.randbytes(12), rng.randbytes(aad), rng.randbytes(length))
                 for aad in (0, 1, 15, 16, 17, 33)
                 for length in (0, 1, 15, 16, 17, 47, 48, 49, 63, 64, 65, 111, 112, 113, 127, 128, 1200)]
        sealed = run("gcm-seal", b"".join(pack(*case) for case in cases))
        self.assertEqual(sealed, [tlslib.gcm_seal(*case).hex() for case in cases])
        back = b"".join(pack(key, nonce, aad, bytes.fromhex(text)[:-16], bytes.fromhex(text)[-16:])
                        for (key, nonce, aad, _), text in zip(cases, sealed))
        self.assertEqual(run("gcm-open", back), [case[3].hex() for case in cases])

    def test_the_authenticator_at_its_extremes(self):
        # Keys and nonces chosen blind give ordinary authenticator keys.
        # These texts are all ones, all zeros and single bits, so that the
        # sums the products are made of are as full and as empty as they
        # get, for any key.
        rng = random.Random(34)
        texts = [b"\xff" * 64, bytes(64), b"\x80" + bytes(63), bytes(63) + b"\x01", b"\xff" * 16 + bytes(16) + b"\xff" * 17]
        cases = [(rng.randbytes(16), rng.randbytes(12), aad, text) for text in texts for aad in (b"", b"\xff" * 16, bytes(20))
                 for _ in range(4)]
        self.assertEqual(run("gcm-seal", b"".join(pack(*case) for case in cases)), [tlslib.gcm_seal(*case).hex() for case in cases])

    def test_nothing_altered_opens_and_nothing_is_decrypted_on_refusal(self):
        rng = random.Random(35)
        key, nonce, aad, text = rng.randbytes(16), rng.randbytes(12), rng.randbytes(13), rng.randbytes(70)
        sealed = bytearray(tlslib.gcm_seal(key, nonce, aad, text))
        attempts = []
        for bit in range(len(sealed) * 8):
            changed = bytearray(sealed)
            changed[bit // 8] ^= 1 << (bit % 8)
            attempts.append(pack(key, nonce, aad, bytes(changed[:-16]), bytes(changed[-16:])))
        for other in (bytes(13), aad[:-1], aad + b"\x00", b""):
            attempts.append(pack(key, nonce, other, bytes(sealed[:-16]), bytes(sealed[-16:])))
        for tag in (b"", bytes(sealed[-16:-1]), bytes(sealed[-16:]) + b"\x00"):
            attempts.append(pack(key, nonce, aad, bytes(sealed[:-16]), tag))
        attempts.append(pack(key, bytes(11), aad, bytes(sealed[:-16]), bytes(sealed[-16:])))
        attempts.append(pack(key + b"\x00", nonce, aad, bytes(sealed[:-16]), bytes(sealed[-16:])))
        self.assertEqual(set(run("gcm-open", b"".join(attempts))), {"refused"})
        self.assertEqual(one("gcm-open", key, nonce, aad, bytes(sealed[:-16]), bytes(sealed[-16:])), text.hex())


class X25519(unittest.TestCase):
    def test_rfc_7748(self):
        cases = [
            ("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
             "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
             "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"),
            ("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
             "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
             "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"),
            # Section 6.1: both public values and the shared secret.
            ("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", "09" + "00" * 31,
             "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"),
            ("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb", "09" + "00" * 31,
             "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"),
            ("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
             "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
             "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"),
            # RFC 8448 section 3: the server's key pair and the shared secret.
            ("b1580eeadf6dd589b8ef4f2d5652578cc810e9980191ec8d058308cea216a21e", "09" + "00" * 31,
             "c9828876112095fe66762bdbf7c672e156d6cc253b833df1dd69b1b04e751f0f"),
            ("b1580eeadf6dd589b8ef4f2d5652578cc810e9980191ec8d058308cea216a21e",
             "99381de560e4bd43d23d8e435a7dbafeb3c06e51c13cae4d5413691e529aaf2c",
             "8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d"),
        ]
        answers = run("x25519", b"".join(pack(h(scalar), h(point)) for scalar, point, _ in cases))
        self.assertEqual(answers, [value for _, _, expected in cases for value in (expected, expected)])

    def test_a_thousand_rounds(self):
        nine = h("09" + "00" * 31)
        self.assertEqual(one("x25519-loop", nine, struct.pack("<I", 1)),
                         "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079")
        self.assertEqual(one("x25519-loop", nine, struct.pack("<I", 1000)),
                         "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51")

    def test_points_of_small_order_give_no_secret(self):
        # The seven points of order 1, 2, 4 and 8, in every encoding of 255
        # bits, with and without the bit that must be ignored.
        p = tlslib.P25519
        low = [0, 1, 325606250916557431795983626356110631294008115727848805560023387167927233504,
               39382357235489614581723060781553021112529911719440698176882885853963445705823, p - 1, p, p + 1]
        rng = random.Random(21)
        cases = []
        for point in low:
            for top in (0, 1 << 255):
                cases.append((rng.randbytes(32), (point | top).to_bytes(32, "little")))
        answers = run("x25519", b"".join(pack(scalar, point) for scalar, point in cases))
        self.assertEqual(answers, ["00" * 32, "refused"] * len(cases))

    def test_any_32_bytes_are_a_point_and_agree_with_a_second_implementation(self):
        rng = random.Random(22)
        p = tlslib.P25519
        edges = [2, 9, p - 2, p + 2, 2 ** 255 - 1, 2 ** 255 - 20, 2 ** 256 - 1, 2 ** 51, 2 ** 51 - 1, 2 ** 102, 2 ** 204 - 1,
                 (2 ** 255 - 1) ^ (2 ** 51 - 1), sum(2 ** (51 * i) * (2 ** 51 - 1) for i in range(0, 5, 2))]
        points = [(edge % 2 ** 256).to_bytes(32, "little") for edge in edges] + [rng.randbytes(32) for _ in range(40)]
        scalars = [bytes(32), b"\xff" * 32, h("01" + "00" * 31), h("00" * 31 + "80")] + [rng.randbytes(32) for _ in range(4)]
        cases = [(scalar, point) for point in points for scalar in scalars]
        answers = run("x25519", b"".join(pack(scalar, point) for scalar, point in cases))
        self.assertEqual(answers[0::2], [tlslib.x25519(scalar, point).hex() for scalar, point in cases])

    @unittest.skipUnless(shutil.which("openssl"), "openssl is not installed")
    def test_openssl_derives_the_same_secret(self):
        rng = random.Random(23)
        prefix = h("302e020100300506032b656e04220420")  # PKCS #8, X25519
        public_prefix = h("302a300506032b656e032100")
        with tempfile.TemporaryDirectory() as directory:
            for _ in range(5):
                ours, theirs = rng.randbytes(32), rng.randbytes(32)
                with open(directory + "/key.der", "wb") as out:
                    out.write(prefix + theirs)
                with open(directory + "/peer.der", "wb") as out:
                    out.write(public_prefix + tlslib.x25519(ours, h("09" + "00" * 31)))
                done = subprocess.run(["openssl", "pkeyutl", "-derive", "-keyform", "DER", "-inkey", directory + "/key.der",
                                       "-peerform", "DER", "-peerkey", directory + "/peer.der"], capture_output=True)
                self.assertEqual(done.returncode, 0, done.stderr)
                public = subprocess.run(["openssl", "pkey", "-inform", "DER", "-in", directory + "/key.der", "-pubout",
                                         "-outform", "DER"], capture_output=True).stdout[-32:]
                self.assertEqual(run("x25519", pack(theirs, h("09" + "00" * 31)))[0], public.hex())
                self.assertEqual(run("x25519", pack(ours, public))[0], done.stdout.hex())


class P256(unittest.TestCase):
    def points(self, scalars):
        return run("p256", b"".join(pack(scalar.to_bytes(32, "big")) for scalar in scalars))

    def expected(self, scalar):
        point = tlslib.p256_multiply(scalar % tlslib.N256)
        return "refused" if point is None else "%064x%064x" % point

    def test_multiples_of_the_base_point(self):
        n = tlslib.N256
        rng = random.Random(24)
        scalars = [1, 2, 3, 15, 16, 17, 255, 256, 2 ** 64 - 1, 2 ** 64, 2 ** 128, 2 ** 192, 2 ** 255, n - 2, n - 1,
                   n + 1, n + 2, 2 ** 256 - 1, int("f" * 63 + "0", 16), int("0f" * 32, 16), int("f0" * 32, 16)]
        scalars += [1 << bit for bit in range(0, 256, 4)] + [15 << bit for bit in range(0, 252, 4)]
        scalars += [rng.randrange(2 ** 256) for _ in range(200)]
        self.assertEqual(self.points(scalars), [self.expected(scalar) for scalar in scalars])

    def test_multiples_of_the_order_are_the_point_at_infinity(self):
        self.assertEqual(self.points([0, tlslib.N256]), ["refused", "refused"])

    def test_scalars_that_pass_through_infinity_or_meet_their_own_table_entry(self):
        # Sums that reach a point already in the table, its negation, or
        # the point at infinity part of the way: the cases that incomplete
        # addition formulas get wrong.
        n = tlslib.N256
        scalars = []
        for window in range(1, 64):
            base = 16 ** window
            for digit in (1, 2, 15):
                scalars.append((n - digit * base) % 2 ** 256)        # the low windows sum to minus this entry
                scalars.append((n + digit * base) % 2 ** 256)
                scalars.append((digit * base + digit * base // 16 * 16) % 2 ** 256)  # an entry, then one beside it
        scalars = [scalar for scalar in scalars if scalar]
        self.assertEqual(self.points(scalars), [self.expected(scalar) for scalar in scalars])


class Ecdsa(unittest.TestCase):
    KEY = h("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721")

    def sign(self, cases):
        answers = run("ecdsa", b"".join(pack(key, digest) for key, digest in cases))
        return [(answers[i], answers[i + 1]) for i in range(0, len(answers), 2)]

    def test_rfc_6979(self):
        cases = [(self.KEY, hashlib.sha256(message).digest()) for message in (b"sample", b"test")]
        (public, first), (_, second) = self.sign(cases)
        self.assertEqual(public, "04" + "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6".lower()
                         + "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299".lower())
        self.assertEqual(tlslib.der_signature(bytes.fromhex(first)), (
            0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716,
            0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8))
        self.assertEqual(tlslib.der_signature(bytes.fromhex(second)), (
            0xF1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367,
            0x019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083))

    def test_signatures_match_a_second_implementation_and_verify(self):
        rng = random.Random(25)
        n = tlslib.N256
        keys = [1, 2, n - 1, n - 2, 2 ** 255, 2 ** 128] + [rng.randrange(1, n) for _ in range(20)]
        digests = [bytes(32), b"\xff" * 32, n.to_bytes(32, "big"), (n - 1).to_bytes(32, "big"), (n + 1).to_bytes(32, "big")]
        cases = [(key.to_bytes(32, "big"), digest) for key in keys for digest in digests + [rng.randbytes(32)]]
        for (key, digest), (public, signature) in zip(cases, self.sign(cases)):
            private = int.from_bytes(key, "big")
            point = tlslib.p256_multiply(private)
            self.assertEqual(public, "04%064x%064x" % point)
            pair = tlslib.der_signature(bytes.fromhex(signature))
            self.assertIsNotNone(pair, signature)
            self.assertEqual(pair, tlslib.ecdsa_sign(private, digest))
            self.assertTrue(tlslib.ecdsa_verify(point, digest, *pair))

    def test_integers_take_their_shortest_form(self):
        # Among many signatures some have an r or s with leading zero bytes
        # and some with the top bit set. Each must be the one DER encoding.
        rng = random.Random(26)
        cases = [(self.KEY, rng.randbytes(32)) for _ in range(600)]
        lengths = set()
        for (key, digest), (_, signature) in zip(cases, self.sign(cases)):
            raw = bytes.fromhex(signature)
            pair = tlslib.der_signature(raw)
            self.assertIsNotNone(pair, signature)
            self.assertEqual(pair, tlslib.ecdsa_sign(int.from_bytes(key, "big"), digest))
            lengths.add(len(raw))
        self.assertLessEqual(max(lengths), 72)
        self.assertGreaterEqual(len(lengths), 3, lengths)

    def test_numbers_that_cannot_be_keys(self):
        n = tlslib.N256
        cases = [(key.to_bytes(32, "big"), bytes(32)) for key in (0, n, n + 1, 2 ** 256 - 1)]
        self.assertEqual(run("ecdsa", b"".join(pack(*case) for case in cases)), ["refused"] * 4)

    @unittest.skipUnless(shutil.which("openssl"), "openssl is not installed")
    def test_openssl_accepts_the_signatures_and_agrees_on_the_public_key(self):
        rng = random.Random(27)
        with tempfile.TemporaryDirectory() as directory:
            for _ in range(4):
                key = rng.randrange(1, tlslib.N256).to_bytes(32, "big")
                message = rng.randbytes(rng.randrange(0, 200))
                # RFC 5915: version 1, the key, and the curve's name.
                der = h("30310201010420") + key + h("a00a06082a8648ce3d030107")
                for name, data in (("key.der", der), ("message", message)):
                    with open(directory + "/" + name, "wb") as out:
                        out.write(data)
                public = subprocess.run(["openssl", "ec", "-inform", "DER", "-in", directory + "/key.der", "-pubout",
                                         "-outform", "DER", "-out", directory + "/public.der"], capture_output=True)
                self.assertEqual(public.returncode, 0, public.stderr)
                ((ours, signature),) = self.sign([(key, hashlib.sha256(message).digest())])
                with open(directory + "/public.der", "rb") as source:
                    self.assertEqual(source.read()[-65:].hex(), ours)
                with open(directory + "/signature", "wb") as out:
                    out.write(bytes.fromhex(signature))
                for name, expected in (("message", 0), ("key.der", 1)):
                    done = subprocess.run(["openssl", "dgst", "-sha256", "-keyform", "DER", "-verify", directory + "/public.der",
                                           "-signature", directory + "/signature", directory + "/" + name], capture_output=True)
                    self.assertEqual(done.returncode, expected, done.stdout + done.stderr)


if __name__ == "__main__":
    unittest.main()
