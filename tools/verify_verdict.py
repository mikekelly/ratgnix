#!/usr/bin/env python3
"""Match the tested executables to the pinned Rattle rule's actions.

Read Bazel aquery JSON from stdin. This guards against build/configuration
drift. The compiler, Bazel and the integrity of the build host remain trusted.
"""

import hashlib
import json
import os
from pathlib import Path
import re
import sys

COMPILER = "f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0"
LIBRARY = {"access", "alloc", "core", "global", "heap", "os", "std"}
OMISSIONS = {
    "alloc": {"alloc-unproved", "object-unproved", "vec-unproved"},
    "core": {"any-outline-unproved", "mem-unproved", "object-unproved", "slice-disjoint-unproved"},
    "std": {"error-unproved", "object-unproved", "rc-object-counts-unproved",
            "string-unproved", "sync-arc-object-counts-unproved"},
}
PROGRAMS = {"ratgnix": "ratgnix", "h1check": "tools/h1check/h1check", "h2check": "tools/h2check/h2check",
            "h3check": "tools/h3check/h3check", "tlscheck": "tools/tlscheck/tlscheck", "quiccheck": "tools/quiccheck/quiccheck"}
# The post-quantum libraries that crates/tls uses (README, "Post-quantum
# TLS"), each with the Bazel module that MODULE.bazel pins it from.
EXTERNAL = {"x25519mlkem768": "rattle_x25519mlkem768+", "mlkem": "rattle_mlkem+", "fips203": "rattle_mlkem+",
            "x25519": "rattle_x25519+", "rfc7748": "rattle_x25519+", "mldsa": "rattle_mldsa+", "fips204": "rattle_mldsa+",
            "sha3": "rattle_sha3+", "keccak": "rattle_sha3+", "fips202": "rattle_sha3+",
            "secp384r1mlkem1024": "rattle_secp384r1mlkem1024+", "p384": "rattle_p384+", "p384spec": "rattle_p384+"}
PQ = set(EXTERNAL)
# The project crates each program must be linked with, and so proved with.
CRATES = {"ratgnix": {"http", "h2", "h3", "tls", "quic"} | PQ, "h1check": {"http"}, "h2check": {"http", "h2"},
          "h3check": {"http", "h2", "h3"}, "tlscheck": {"tls"} | PQ, "quiccheck": {"http", "h2", "h3", "tls", "quic"} | PQ}
COMPILER_PATH = "external/rattle+/rattle"


def digest(file):
    checksum = hashlib.sha256()
    with file.open("rb") as data:
        for block in iter(lambda: data.read(1048576), b""):
            checksum.update(block)
    return checksum.hexdigest()


def required(args, flag):
    if args.count(flag) != 1 or args[-1] == flag or any(a.startswith(flag + "=") for a in args):
        raise ValueError("missing or ambiguous %s in Rattle action" % flag)
    return args[args.index(flag) + 1]


def crate_path(crate):
    if crate in LIBRARY:
        return "external/rattle+/library/%s/%s" % (crate, crate)
    if crate in PROGRAMS:
        return PROGRAMS[crate]
    if crate in EXTERNAL:
        return "external/%s/%s/%s" % (EXTERNAL[crate], crate, crate)
    if not re.fullmatch(r"[a-z][a-z0-9_]*", crate):
        raise ValueError("unexpected crate name " + crate)
    return "crates/%s/%s" % (crate, crate)


def verify(graph, bindir):
    """Reject dev builds, foreign verdicts, new omissions and unpinned tools."""
    verdicts = {}
    theorems = {}
    typings = {}
    test_theorems = set()
    omitted = set()
    prefix = None
    for action in graph.get("actions", []):
        name = action["mnemonic"]
        if name not in ("RattleTheorem", "RattleTyping", "RattleVerdict"):
            raise ValueError("unexpected action " + name)
        step = name[6:].lower()
        args = action["arguments"]
        if len(args) < 2 or args[1] != step:
            raise ValueError("unexpected Rattle command for " + name)
        crate = required(args, "--crate-name")
        output = required(args, "--output")
        if prefix is None:
            match = re.fullmatch(r"(bazel-out/[a-zA-Z0-9_.-]+/bin/)" + re.escape(COMPILER_PATH), args[0])
            if not match:
                raise ValueError("unexpected Rattle executable " + args[0])
            prefix = match[1]
        if args[0] != prefix + COMPILER_PATH:
            raise ValueError("multiple Rattle executables")
        # Rattle also proves each crate built with its embedded tests.
        # That action has the same crate name but cannot prove a program
        # compiled without --tests.
        tests = "--tests" in args
        if tests and (step != "theorem" or args.count("--tests") != 1):
            raise ValueError("unexpected test variant in " + output)
        # A second, linked test variant embeds the contracts for the
        # upstream test harness (bazel/proofs.bzl, prove_crate).
        base = prefix + crate_path(crate)
        expected = {base + ".tests.theorem", base + ".tests.linked-theorem"} if tests else {base + "." + step}
        if output not in expected:
            raise ValueError("unexpected output " + output)
        for i, arg in enumerate(args):
            if arg.split("=", 1)[0] in ("--axiom", "--unproved", "--if-io-tests"):
                raise ValueError("axiom or unproved build in " + output)
            if arg.split("=", 1)[0] == "--unproved-module":
                if (step != "theorem" or arg != "--unproved-module" or i + 1 >= len(args)
                        or args[i + 1] not in OMISSIONS.get(crate, set())):
                    raise ValueError("unexpected unproved module in " + output)
                omitted.add(crate + "::" + args[i + 1])
        if tests:
            if output in test_theorems:
                raise ValueError("duplicate test theorem for " + crate)
            test_theorems.add(output)
        elif step == "typing":
            if crate in typings:
                raise ValueError("duplicate typing for " + crate)
            typings[crate] = (output, args)
        elif step == "theorem":
            if crate in theorems:
                raise ValueError("duplicate theorem for " + crate)
            theorems[crate] = output
        else:
            if crate not in PROGRAMS or crate in verdicts:
                raise ValueError("unexpected or duplicate verdict for " + crate)
            if crate == "ratgnix" and (args.count("-O3") != 1 or args.count("--whole-program") != 1):
                raise ValueError("missing release optimization flags")
            verdicts[crate] = (output, args)

    if set(verdicts) != set(PROGRAMS):
        raise ValueError("missing executable verdict")
    if not (LIBRARY | set(PROGRAMS) | set().union(*CRATES.values())) <= set(theorems):
        raise ValueError("missing required theorem")
    for crate, (_, args) in typings.items():
        if crate not in theorems or args.count(theorems[crate]) != 1:
            raise ValueError("missing theorem input for typing " + crate)
    # The verdict consumes either a sliced theorem or the typing step's
    # checked copy. Report just the server's own closure as its evidence.
    programs = {}
    for crate, path in PROGRAMS.items():
        output, args = verdicts[crate]
        required_inputs = LIBRARY | {crate} | CRATES[crate]
        linked = set()
        for dep, theorem in theorems.items():
            if theorem in args or (dep in typings and typings[dep][0] in args):
                linked.add(dep)
        if not required_inputs <= linked:
            raise ValueError("missing verdict inputs for %s: %s" % (crate, sorted(required_inputs - linked)))
        binary = bindir / path
        if binary.with_suffix(".verdict.axioms").exists():
            raise ValueError("unexpected .verdict.axioms for " + crate)
        checksum = digest(binary)
        if not binary.stat().st_size or checksum != digest(binary.with_suffix(".verdict")):
            raise ValueError("published binary differs from verifier output for " + crate)
        programs[crate] = {"sha256": checksum, "verdict_output": output, "theorem_actions": sorted(linked)}
    server = programs.pop("ratgnix")
    return {
        "ratgnix_sha256": server.pop("sha256"),
        **server,
        "test_programs": programs,
        "library_omissions": sorted(omitted),
    }


def main():
    try:
        bindir = Path("bazel-bin")
        report = verify(json.load(sys.stdin), bindir)
        report["commit"] = os.environ.get("GITHUB_SHA")
        report["run"] = os.environ.get("GITHUB_RUN_ID")
        for compiler in (Path("../rattle/rattle/build/rattle"), bindir / COMPILER_PATH):
            if digest(compiler) != COMPILER:
                raise ValueError("unrecognized compiler " + str(compiler))
        report["compiler_sha256"] = COMPILER
        print(json.dumps(report, indent=2, sort_keys=True))
    except (KeyError, ValueError, OSError) as error:
        sys.exit("cannot establish the executable verdict: %s" % error)


if __name__ == "__main__":
    main()
