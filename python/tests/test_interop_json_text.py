# SPDX-License-Identifier: BSD-3-Clause
"""The Evidence Request JSON reader against ``vectors/json-encoding`` (#1044).

``parse_json`` reads a JSON text as UTF-8 with no byte order mark and returns
None for a leading EF BB BF, UTF-16, UTF-32 and invalid UTF-8.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent_action_capsule.interop_profile._common import parse_json

ROOT = Path(__file__).resolve().parents[2]
CASES = json.loads((ROOT / "vectors" / "json-encoding" / "cases.json").read_text(encoding="utf-8"))["cases"]


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_parse_json_reads_the_encoding_vectors(case):
    parsed = parse_json(bytes.fromhex(case["hex"]))
    if case["accept"]:
        assert parsed is not None
        assert parsed.value == case["value"]
    else:
        assert parsed is None
