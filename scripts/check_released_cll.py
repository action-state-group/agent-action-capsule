#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Before a release: the strict vectors and the checkpoint outcome cases pass
against the released checkpointed-local-log the manifest declares.

Tests otherwise run against a source snapshot (scripts/cll_source.py), so
without this a package could ship needing a checkpointed-local-log nobody has
released.

    check_released_cll.py DIST   the wheel in DIST, in a new virtual environment,
                                 with checkpointed-local-log at pyproject's floor
    check_released_cll.py --go   the Go module with the version go/go.mod requires,
                                 which must be a release

Standard library only.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import venv
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GO_MODULE = "github.com/action-state-group/checkpointed-local-log/go"
# The cases only a checkpointed-local-log that says why a checkpoint did not
# verify can pass.
REQUIRED = ("ml-dsa-no-key-list", "ed25519-19-no-key-list")


def fail(message):
    sys.exit("check_released_cll: FAILED: " + message)


def python_floor(pyproject):
    """The lowest checkpointed-local-log version pyproject.toml allows."""
    floors = set(re.findall(r'"checkpointed-local-log>=([0-9][0-9.]*)', pyproject))
    if len(floors) != 1:
        fail("python/pyproject.toml does not state one checkpointed-local-log floor: %s" % sorted(floors))
    return floors.pop()


def check_python(dist):
    wheels = sorted(Path(dist).resolve().glob("*.whl"))
    if len(wheels) != 1:
        fail("expected one wheel in %s, found %d" % (dist, len(wheels)))
    floor = python_floor((ROOT / "python" / "pyproject.toml").read_text())
    tests = ROOT / "python" / "tests"
    with tempfile.TemporaryDirectory() as tmp:
        env_dir = Path(tmp) / "venv"
        venv.create(env_dir, with_pip=True)
        python = str(env_dir / ("Scripts" if os.name == "nt" else "bin") / "python")
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}

        def run(*argv):
            # Outside the repository, so nothing imports its source tree.
            if subprocess.run([python, *argv], cwd=tmp, env=env, stdin=subprocess.DEVNULL).returncode != 0:
                fail("python %s" % " ".join(argv))

        run("-m", "pip", "install", "-q", "%s[dev,transparent,anchor,bundle]" % wheels[0],
            "checkpointed-local-log==%s" % floor, "jsonschema")
        run("-c", "import sys, agent_action_capsule as a; sys.exit(0 if a.__file__.startswith(%r) else a.__file__)"
            % str(env_dir.resolve()))
        report = Path(tmp) / "report.xml"
        run("-m", "pytest", "-q", "-p", "no:cacheprovider", "-c", os.devnull,
            "--rootdir", tmp, "--junitxml", str(report),
            "%s::test_strict_case" % (tests / "test_bundle_strict_vectors.py"),
            "%s::test_checkpoint_outcome_cases" % (tests / "test_bundle_checkpoint_keys.py"))
        ran = {
            case.get("name"): not case.findall("skipped")
            for case in ET.parse(report).getroot().iter("testcase")
        }
    for case_id in REQUIRED:
        if not ran.get("test_checkpoint_outcome_cases[%s]" % case_id):
            fail("case %s did not run" % case_id)
    if not any(name.startswith("test_strict_case[") and passed for name, passed in ran.items()):
        fail("no strict vector ran")
    print("check_released_cll: %s passes with checkpointed-local-log %s" % (wheels[0].name, floor))


def go_version(gomod):
    """The released version go.mod requires of the module; refuses anything else."""
    if re.search(r"^\s*(replace\s+)?%s(\s+\S+)?\s+=>" % re.escape(GO_MODULE), gomod, re.M):
        fail("go/go.mod replaces %s" % GO_MODULE)
    found = re.search(r"^\s*(?:require\s+)?%s\s+(\S+)" % re.escape(GO_MODULE), gomod, re.M)
    if not found:
        fail("go/go.mod does not require %s" % GO_MODULE)
    version = found.group(1)
    if not re.fullmatch(r"v\d+\.\d+\.\d+", version):
        fail("go/go.mod requires %s %s, which is not a release" % (GO_MODULE, version))
    return version


def check_go():
    version = go_version((ROOT / "go" / "go.mod").read_text())
    done = subprocess.run(
        ["go", "test", "-count=1", "-v", "-run", "^(TestStrictVectors|TestCheckpointOutcomeCases)$", "./bundle"],
        cwd=ROOT / "go", env=dict(os.environ, GOWORK="off", GOFLAGS=""), stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, universal_newlines=True,
    )
    if done.returncode != 0:
        print(done.stdout)
        fail("go test with %s %s" % (GO_MODULE, version))
    passed = ["TestStrictVectors", *("TestCheckpointOutcomeCases/" + case_id for case_id in REQUIRED)]
    for name in passed:
        if "--- PASS: %s " % name not in done.stdout:
            fail("%s did not run" % name)
    print("check_released_cll: the Go module passes with %s %s" % (GO_MODULE, version))


def main(argv):
    if argv == ["--go"]:
        check_go()
    elif len(argv) == 1 and not argv[0].startswith("-"):
        check_python(argv[0])
    else:
        print("usage: check_released_cll.py DIST | --go", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
