#!/usr/bin/env python3
"""Check the release binary against the pinned Rattle rule's action graph.

Read Bazel aquery JSON from stdin. The graph describes the intended build.
Comparing the published file with the verifier output also checks which
bytes are being tested and packaged. Trust in Bazel and Rattle still applies.
"""

import hashlib
import json
import os
from pathlib import Path
import sys


def required(args, flag):
    if args.count(flag) != 1 or args[-1] == flag:
        raise ValueError("missing or ambiguous %s in Rattle action" % flag)
    return args[args.index(flag) + 1]


def verify(graph, binary):
    """Refuse a dev build, foreign verdict, project proof exclusion or axiom."""
    verdicts = []
    theorems = set()
    omitted = set()
    for action in graph.get("actions", []):
        name = action["mnemonic"]
        if name not in ("RattleTheorem", "RattleVerdict"):
            continue
        args = action["arguments"]
        crate = required(args, "--crate-name")
        output = required(args, "--output")
        if any(arg.split("=", 1)[0] in ("--axiom", "--unproved") for arg in args):
            raise ValueError("axiom or unproved build in " + output)
        for i, arg in enumerate(args):
            if arg.split("=", 1)[0] == "--unproved-module":
                # The pinned Rattle libraries have explicit omissions.
                # Its executable verdict rejects runtime use of these.
                if (arg != "--unproved-module" or i + 1 >= len(args)
                        or crate not in {"core", "alloc", "std"}
                        or "/external/" not in output or "/library/%s/" % crate not in output):
                    raise ValueError("unexpected unproved module in " + output)
                omitted.add(crate + "::" + args[i + 1])
        if name == "RattleTheorem":
            theorems.add(crate)
        elif crate == "ratgnix" and output.endswith("/bin/ratgnix.verdict"):
            verdicts.append(output)

    if len(verdicts) != 1 or "ratgnix" not in theorems:
        raise ValueError("missing or ambiguous ratgnix theorem/verdict")
    verdict = binary.with_suffix(".verdict")
    if binary.with_suffix(".verdict.axioms").exists():
        raise ValueError("unexpected .verdict.axioms")
    data = binary.read_bytes()
    if not data or data != verdict.read_bytes():
        raise ValueError("published binary differs from verifier output")
    return {
        "ratgnix_sha256": hashlib.sha256(data).hexdigest(),
        "verdict_output": verdicts[0],
        "theorem_actions": sorted(theorems),
        "library_omissions": sorted(omitted),
    }


def main():
    try:
        report = verify(json.load(sys.stdin), Path("bazel-bin/ratgnix"))
        report["commit"] = os.environ["GITHUB_SHA"]
        report["run"] = os.environ["GITHUB_RUN_ID"]
        report["compiler_sha256"] = hashlib.sha256(Path("../rattle/rattle/build/rattle").read_bytes()).hexdigest()
        print(json.dumps(report, indent=2, sort_keys=True))
    except (KeyError, ValueError, OSError) as error:
        sys.exit("cannot establish the executable verdict: %s" % error)


if __name__ == "__main__":
    main()
