# SPDX-License-Identifier: BSD-3-Clause
"""Runs vectors/interop/composition/ the way its RUNKIT.md does.

check_revoked_grant.py covers the revoked-grant pack and the worked example.
verify_composition.py covers the four original cases; it runs under `python -I -S`
(no site-packages, no cwd on the path) so the script's own repo-tree fallback is what
finds the library, as on a bare checkout. CI installs the package, so an ordinary
subprocess would never reach that fallback.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

COMPOSITION = Path(__file__).resolve().parents[2] / "vectors" / "interop" / "composition"
RUNKIT_CASES = [
    "pos-composition-grid-curtailment",
    "neg-composition-wrong-action-splice",
    "neg-composition-capsule-id-mismatch",
    "neg-composition-unsigned-who-ref",
]


def _run(script: str, *args: str, isolated: bool = False) -> subprocess.CompletedProcess:
    flags = ["-X", "utf8"] + (["-I", "-S"] if isolated else [])
    return subprocess.run(
        [sys.executable, *flags, str(COMPOSITION / script), *args],
        capture_output=True, text=True, encoding="utf-8", timeout=300, check=False,
    )


def test_check_revoked_grant_passes():
    proc = _run("check_revoked_grant.py")
    assert proc.returncode == 0, proc.stdout + proc.stderr


@pytest.mark.parametrize("case", RUNKIT_CASES)
def test_verify_composition_case_matches_expected(case):
    expected = json.loads((COMPOSITION / case / "expected.json").read_text(encoding="utf-8"))
    proc = _run("verify_composition.py", str(COMPOSITION / case / "input.json"), isolated=True)
    assert proc.returncode == (0 if expected["verified"] else 2), proc.stdout + proc.stderr
    got = json.loads(proc.stdout)
    assert got["verified"] == expected["verified"]
    assert got["failed_stage"] == expected["failed_stage"]


def test_verify_composition_reserved_stub_is_not_run():
    case = "pos-composition-third-attestor-STUB"
    expected = json.loads((COMPOSITION / case / "expected.json").read_text(encoding="utf-8"))
    proc = _run("verify_composition.py", str(COMPOSITION / case / "input.json"), isolated=True)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    got = json.loads(proc.stdout)
    assert got["verified"] is None and got["verified"] == expected["verified"]
    assert got["failed_stage"] is None
