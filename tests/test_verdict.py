"""Challenge the packaging checks without installing a compiler."""

import importlib.util
import pathlib
import tempfile
import unittest

from harness import ROOT

spec = importlib.util.spec_from_file_location("verify_verdict", ROOT / "tools/verify_verdict.py")
verifier = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verifier)
PREFIX = "bazel-out/k8-fastbuild/bin/"


def action(crate, step, *extra):
    arguments = [PREFIX + verifier.COMPILER_PATH, step, "--crate-name", crate, "--output",
                 PREFIX + verifier.crate_path(crate) + "." + step, *extra]
    return {"mnemonic": "Rattle" + step.title(), "arguments": arguments}


class Verdict(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.bin = pathlib.Path(temp.name)
        self.program = self.bin / "ratgnix"
        libs = verifier.LIBRARY | {"http", "h2", "h3", "tls", "quic"} | verifier.PQ
        self.proofs = {name: action(name, "theorem") for name in libs | set(verifier.PROGRAMS)}
        self.executables = {}
        for name, path in verifier.PROGRAMS.items():
            program = self.bin / path
            program.parent.mkdir(exist_ok=True, parents=True)
            program.write_bytes(name.encode())
            program.with_suffix(".verdict").write_bytes(name.encode())
            deps = verifier.LIBRARY | verifier.CRATES[name]
            inputs = [self.proofs[dep]["arguments"][5] for dep in sorted(deps | {name})]
            self.executables[name] = action(name, "verdict", "-O3", "--whole-program", *inputs)
        self.graph = {"actions": list(self.proofs.values()) + list(self.executables.values())}

    def verify(self):
        return verifier.verify(self.graph, self.bin)

    def test_checks_actual_bytes(self):
        report = self.verify()
        self.assertEqual(set(report["theorem_actions"]),
                         verifier.LIBRARY | {"ratgnix", "http", "h2", "h3", "tls", "quic"} | verifier.PQ)
        self.assertIn("h2", report["test_programs"]["h2check"]["theorem_actions"])
        self.program.write_bytes(b"substituted")
        with self.assertRaisesRegex(ValueError, "differs"):
            self.verify()

    def test_checks_harness_bytes(self):
        (self.bin / verifier.PROGRAMS["h2check"]).write_bytes(b"substituted")
        with self.assertRaisesRegex(ValueError, "differs"):
            self.verify()

    def test_requires_the_program_verdict(self):
        self.graph["actions"].remove(self.executables["ratgnix"])
        with self.assertRaisesRegex(ValueError, "verdict"):
            self.verify()

    def test_requires_actual_linkage(self):
        self.executables["ratgnix"]["arguments"].remove(self.proofs["http"]["arguments"][5])
        with self.assertRaisesRegex(ValueError, "verdict inputs"):
            self.verify()

    def test_the_post_quantum_libraries_are_proved_where_they_were_fetched(self):
        # Each comes from its pinned Bazel module, and each program that
        # links tls must link its theorem.
        self.assertEqual(self.proofs["mldsa"]["arguments"][5],
                         PREFIX + "external/rattle_mldsa+/mldsa/mldsa.theorem")
        self.executables["tlscheck"]["arguments"].remove(self.proofs["x25519mlkem768"]["arguments"][5])
        with self.assertRaisesRegex(ValueError, "verdict inputs for tlscheck"):
            self.verify()
        self.executables["tlscheck"]["arguments"].append(self.proofs["x25519mlkem768"]["arguments"][5])
        self.verify()
        moved = action("sha3", "theorem")
        moved["arguments"][5] = PREFIX + "crates/sha3/sha3.theorem"
        self.graph["actions"].append(moved)
        with self.assertRaisesRegex(ValueError, "unexpected output"):
            self.verify()

    def test_proves_the_crate_and_its_test_variant_separately(self):
        tests = action("h2check", "theorem", "--tests")
        tests["arguments"][5] = PREFIX + "tools/h2check/h2check.tests.theorem"
        linked = action("h2check", "theorem", "--tests")
        linked["arguments"][5] = PREFIX + "tools/h2check/h2check.tests.linked-theorem"
        self.graph["actions"].extend([tests, linked])
        self.verify()
        self.graph["actions"].remove(self.proofs["h2check"])
        with self.assertRaisesRegex(ValueError, "missing required theorem"):
            self.verify()

    def test_typing_must_read_the_theorem_it_claims(self):
        theorem = self.proofs["http"]["arguments"][5]
        typed = action("http", "typing", theorem)
        args = self.executables["ratgnix"]["arguments"]
        args[args.index(theorem)] = typed["arguments"][5]
        with self.assertRaisesRegex(ValueError, "verdict inputs"):
            self.verify()
        self.graph["actions"].append(typed)
        self.verify()
        typed["arguments"][-1] = self.proofs["h2"]["arguments"][5]
        with self.assertRaisesRegex(ValueError, "typing"):
            self.verify()

    def test_requires_release_flags(self):
        self.executables["ratgnix"]["arguments"].remove("--whole-program")
        with self.assertRaisesRegex(ValueError, "optimization"):
            self.verify()

    def test_rejects_duplicate_action(self):
        self.graph["actions"].append(self.proofs["ratgnix"])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.verify()

    def test_rejects_unexpected_commands_and_paths(self):
        for i, change in [(0, "other"), (1, "link"), (5, PREFIX + "other/ratgnix.verdict"),
                          (5, PREFIX + "sub/../ratgnix.verdict")]:
            args = self.executables["ratgnix"]["arguments"]
            with self.subTest(change=change):
                original, args[i] = args[i], change
                with self.assertRaises(ValueError):
                    self.verify()
                args[i] = original

    def test_rejects_axioms_and_project_exclusions(self):
        for flag in ("--axiom", "--unproved", "--unproved-module", "--axiom=other",
                     "--crate-name=other", "--output=other", "--if-io-tests"):
            with self.subTest(flag=flag):
                args = self.proofs["http"]["arguments"]
                args.extend([flag, "example"])
                with self.assertRaises(ValueError):
                    self.verify()
                del args[-2:]
        self.program.with_suffix(".verdict.axioms").write_text("unexpected")
        with self.assertRaisesRegex(ValueError, "axioms"):
            self.verify()

    def test_limits_upstream_omissions(self):
        args = self.proofs["std"]["arguments"]
        args.extend(["--unproved-module", "string-unproved"])
        self.assertEqual(self.verify()["library_omissions"], ["std::string-unproved"])
        args[-1] = "something-new"
        with self.assertRaisesRegex(ValueError, "unproved module"):
            self.verify()
