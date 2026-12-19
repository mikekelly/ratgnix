#!/usr/bin/env python3
"""Require Rattle to reject well-typed faults in a disposable source copy.

Run after a clean positive build. No modified executable is run or packaged.
Using a separate Bazel output base keeps the checked release intact.
"""

from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]

# Each mutation changes the implementation and leaves its contract intact.
FAULTS = [
    ("worker", "can_replay", "sent == 0 || idempotent_empty", "sent != 0 || idempotent_empty"),
    ("worker", "can_attempt", "tries == 0 || attempts < tries", "tries == 0 || attempts <= tries"),
    ("worker", "gap", "moved || old == NEVER", "moved && old == NEVER"),
    ("balance", "round_robin", "if eligible & (1u64 << i) != 0 {\n            let weight",
     "if eligible & (1u64 << i) == 0 {\n            let weight"),
    ("sys", "event_at", "if index >= EVENTS {", "if index > EVENTS {"),
    ("sys", "milliseconds", "Some(seconds * 1000 + nanos / 1_000_000)", "Some(seconds * 1000)"),
    ("http/head", "find_end", "return Some(i + 4);", "return Some(i + 3);"),
    ("http/body", "impl-Decoder-next", "Run { framing: i, data, state: MORE }",
     "Run { framing: i, data: limit, state: MORE }"),
    ("http/response", "response_body", "if to_head || status < 200 || status == 204 || status == 304 {",
     "if to_head || status < 200 || status == 204 {"),
]


def plant(project):
    for module, _, before, after in FAULTS:
        crate, _, base = module.rpartition("/")
        root = project / "crates" / crate if crate else project
        file = root / "src" / (base + ".rt")
        source = file.read_text()
        if source.count(before) != 1:
            raise ValueError("expected one occurrence of %r in %s" % (before, file))
        file.write_text(source.replace(before, after))


def require_rejection(status, output):
    if status != 1:
        raise ValueError("expected a build failure, got exit status %d" % status)
    for module, name, _, _ in FAULTS:
        goal = module.rpartition("/")[2] + "-" + name
        if "error: `%s` has goals that its tactic doesn't prove" % goal not in output:
            raise ValueError("no proof failure for " + goal)


def main():
    with tempfile.TemporaryDirectory(prefix="ratgnix-proof-") as tmp:
        base = Path(tmp)
        project = base / "ratgnix"
        project.mkdir()
        (base / "rattle").symlink_to((ROOT.parent / "rattle").resolve(strict=True), target_is_directory=True)
        for name in [".bazelversion", "MODULE.bazel", "BUILD.bazel"]:
            shutil.copyfile(ROOT / name, project / name)
        for name in ["src", "proofs", "crates", "specs", "lemmas"]:
            if (ROOT / name).exists():
                shutil.copytree(ROOT / name, project / name)
        plant(project)
        command = ["bazel", "--batch", "--output_base=" + str(base / "out"),
                   "build", "--jobs=2", "--keep_going", "--color=no"]
        if len(sys.argv) == 2:
            command.append("--disk_cache=" + str(Path(sys.argv[1]).resolve()))
        result = subprocess.run(command + ["//:ratgnix", "//crates/http"], cwd=project, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        try:
            require_rejection(result.returncode, result.stdout)
        except ValueError as error:
            print(result.stdout, file=sys.stderr)
            sys.exit(str(error))
        print("Rattle rejected " + ", ".join(name for _, name, _, _ in FAULTS))


if __name__ == "__main__":
    main()
