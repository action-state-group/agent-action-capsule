# SPDX-License-Identifier: BSD-3-Clause
"""Run every frozen vector in ../../vectors/disclosure-policy/ through
build_disclosure_envelope_from_policy() and assert its expected.json."""
import json
from pathlib import Path

import pytest

from agent_action_capsule import build_disclosure_envelope_from_policy

VECTORS = Path(__file__).resolve().parents[2] / "vectors/disclosure-policy"
MANIFEST = json.loads((VECTORS / "vectors.json").read_text())
CASES = [c["name"] for c in MANIFEST["cases"]]


def test_manifest_counts_every_case_directory():
    assert MANIFEST["count"] == len(CASES) == len([p for p in VECTORS.iterdir() if p.is_dir()])


@pytest.mark.parametrize("name", CASES)
def test_vector(name):
    case = VECTORS / name
    inp = json.loads((case / "input.json").read_text())
    exp = json.loads((case / "expected.json").read_text())
    for member, depth in inp.get("synthetic_nesting", {}).items():
        value = None
        for _ in range(depth):
            value = [value]
        inp["record"][member] = value
    if exp["ok"]:
        envelope = build_disclosure_envelope_from_policy(inp["capsule"], inp["record"], inp["policy"], inp["recipient"])
        assert envelope["capsule"] == inp["capsule"]
        assert sorted(envelope["disclosures"]) == exp["members"]
        # Only the listed members are copied, and unchanged.
        for member, value in envelope["disclosures"].items():
            assert value == inp["record"][member]
    else:
        with pytest.raises(ValueError) as err:
            build_disclosure_envelope_from_policy(inp["capsule"], inp["record"], inp["policy"], inp["recipient"])
        assert str(err.value).split(":", 1)[0] == exp["error_code"]
