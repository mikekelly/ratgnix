"""Challenge the packaging checks without installing a compiler."""

import importlib.util
import pathlib
import tempfile
import unittest

from harness import ROOT

spec = importlib.util.spec_from_file_location("verify_verdict", ROOT / "tools/verify_verdict.py")
verifier = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verifier)


def action(crate, suffix, *extra):
    return {
        "mnemonic": "Rattle" + suffix.title(),
        "arguments": ["rattle", suffix, "--crate-name", crate, "--output",
                      "bazel-out/k8-fastbuild/bin/%s.%s" % (crate, suffix), *extra],
    }


class Verdict(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.program = pathlib.Path(temp.name) / "ratgnix"
        self.program.write_bytes(b"program")
        self.program.with_suffix(".verdict").write_bytes(b"program")
        self.graph = {"actions": [action("ratgnix", "theorem"), action("ratgnix", "verdict")]}

    def verify(self):
        return verifier.verify(self.graph, self.program)

    def test_checks_actual_bytes(self):
        self.assertEqual(self.verify()["theorem_actions"], ["ratgnix"])
        self.program.write_bytes(b"substituted")
        with self.assertRaisesRegex(ValueError, "differs"):
            self.verify()

    def test_requires_the_program_verdict(self):
        self.graph["actions"][1] = action("h1check", "verdict")
        with self.assertRaisesRegex(ValueError, "verdict"):
            self.verify()

    def test_rejects_axioms_and_project_exclusions(self):
        for flag in ("--axiom", "--unproved", "--unproved-module"):
            with self.subTest(flag=flag):
                graph = {"actions": self.graph["actions"] + [action("http", "theorem", flag, "example")]}
                with self.assertRaises(ValueError):
                    verifier.verify(graph, self.program)
        self.program.with_suffix(".verdict.axioms").write_text("unexpected")
        with self.assertRaisesRegex(ValueError, "axioms"):
            self.verify()

    def test_lists_upstream_omissions(self):
        std = action("std", "theorem", "--unproved-module", "string-unproved")
        std["arguments"][5] = "bazel-out/k8/bin/external/rattle+/library/std/std.theorem"
        self.graph["actions"].append(std)
        self.assertEqual(self.verify()["library_omissions"], ["std::string-unproved"])
