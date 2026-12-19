"""Independent checks of the byte classes and the HPACK decoder tables."""

import hashlib
import re
import subprocess
import sys
import unittest

import h2lib
from harness import ROOT


class GeneratedTables(unittest.TestCase):
    def test_http_byte_classes(self):
        actual = (ROOT / "crates/http/src/chars.rt").read_bytes()
        generated = subprocess.check_output([sys.executable, ROOT / "tools/gen-chars.py"], timeout=5)
        self.assertEqual(actual, generated)
        body = actual.split(b"static CLASS: [u8; 256] = [", 1)[1].split(b"]", 1)[0]
        table = [int(s) for s in body.split(b",") if s.strip()]
        self.assertEqual(len(table), 256)
        classes = [
            rb"[!#$%&'*+.^_\x60|~0-9a-zA-Z-]",
            rb"[\t\x20-\x7e\x80-\xff]",
            rb"[\x21-\x7e]",
            rb"[0-9]",
            rb"[0-9a-fA-F]",
            rb"[a-zA-Z0-9._~!$&'()*+,;=%-]",
        ]
        for byte, mask in enumerate(table):
            expected = sum(1 << i for i, regex in enumerate(classes)
                           if re.fullmatch(regex, bytes([byte])))
            self.assertEqual(mask, expected, byte)

    def test_rfc7541_appendices(self):
        # The Python peer reads the same generated data as the server.
        # Pin independent digests of the RFC text's Appendix A columns
        # and Appendix B bit strings, ordered by index with LF separators,
        # no trailing LF. The EOS code (30 ones) is implicit in the server.
        pairs = b"\n".join(name + b"\0" + value for name, value in h2lib.STATIC)
        self.assertEqual(hashlib.sha256(pairs).hexdigest(),
                         "86a3674fbddafb2089c1ad0a76c37abfae0157299709482053e3f4b9bac1e771")
        self.assertEqual((len(h2lib.CODE), len(h2lib.BITS)), (256, 256))
        codes = b"\n".join(format(code, "0%db" % width).encode()
                           for code, width in zip(h2lib.CODE, h2lib.BITS))
        self.assertEqual(hashlib.sha256(codes).hexdigest(),
                         "a2fba21c9062783434ef5cdf4b40eb109d316e3e09e750d72c8601613cdafe18")

    def test_every_huffman_transition(self):
        # Reconstruct what each state means from the root. Compare each
        # nibble to consuming a bit string, independent of state numbering.
        decode = h2lib._array("DECODE")
        self.assertEqual(len(decode), 256 * 16)
        symbols = {format(code, "0%db" % width): i
                   for i, (code, width) in enumerate(zip(h2lib.CODE, h2lib.BITS))}
        symbols["1" * 30] = 256
        prefixes = {code[:end] for code in symbols for end in range(len(code))}
        self.assertEqual(len(prefixes), 256)
        states = {0: ""}
        pending = [0]
        while pending:
            state = pending.pop()
            for nibble in range(16):
                word = decode[16 * state + nibble]
                bits = states[state] + format(nibble, "04b")
                emission = None
                while bits not in prefixes:
                    self.assertIsNone(emission, "two symbols in four bits")
                    end = next(i for i in range(1, len(bits) + 1) if bits[:i] in symbols)
                    emission = symbols[bits[:end]]
                    bits = bits[end:]
                self.assertEqual(bool(word & (2 << 16)), emission == 256, (state, nibble))
                if emission == 256:
                    continue
                self.assertEqual(bool(word & (1 << 16)), emission is not None, (state, nibble))
                if emission is not None:
                    self.assertEqual((word >> 8) & 255, emission, (state, nibble))
                self.assertEqual(bool(word & (4 << 16)), len(bits) <= 7 and "0" not in bits, (state, nibble))
                target = word & 255
                if target not in states:
                    states[target] = bits
                    pending.append(target)
                self.assertEqual(states[target], bits, (state, nibble))
        self.assertEqual(set(states.values()), prefixes)
