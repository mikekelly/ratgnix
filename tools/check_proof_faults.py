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
    ("balance", "round_robin", "\n    best\n}", "\n    Some(MAX_BACKENDS)\n}"),
]


def plant(project):
    for module, _, before, after in FAULTS:
        file = project / "src" / (module + ".rt")
        source = file.read_text()
        if source.count(before) != 1:
            raise ValueError("expected one occurrence of %r in %s" % (before, file))
        file.write_text(source.replace(before, after))


def require_rejection(status, output):
    if status != 1:
        raise ValueError("expected a build failure, got exit status %d" % status)
    for module, name, _, _ in FAULTS:
        goal = module + "-" + name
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
                   "build", "--jobs=2", "--color=no"]
        if len(sys.argv) == 2:
            command.append("--disk_cache=" + str(Path(sys.argv[1]).resolve()))
        result = subprocess.run(command + ["//:ratgnix"], cwd=project, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        try:
            require_rejection(result.returncode, result.stdout)
        except ValueError as error:
            print(result.stdout, file=sys.stderr)
            sys.exit(str(error))
        print("Rattle rejected " + ", ".join(name for _, name, _, _ in FAULTS))


if __name__ == "__main__":
    main()
