# SPDX-License-Identifier: BSD-3-Clause
"""#322: vectors/evidence-request/refusal-small-order-key.json."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent_action_capsule import evidence_request as er

VECTORS = Path(__file__).resolve().parents[2] / "vectors" / "evidence-request"
CORPUS = json.loads((VECTORS / "refusal-small-order-key.json").read_text(encoding="utf-8"))


def test_every_case_is_read():
    assert len(CORPUS["cases"]) == CORPUS["count"] == 3


@pytest.mark.parametrize("case", CORPUS["cases"], ids=lambda case: case["id"])
def test_small_order_key_refusal(case):
    assert er.check_refusal(case["refusal"]).signature_valid is (case["expect"]["signature"] == "valid")
