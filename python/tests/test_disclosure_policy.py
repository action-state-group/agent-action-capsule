# SPDX-License-Identifier: BSD-3-Clause
import copy
import json
from pathlib import Path

import pytest

from agent_action_capsule import (
    build_disclosure_envelope_from_policy,
    parse_disclosure_policy,
    verify_disclosure_envelope,
)

VECTORS = Path(__file__).resolve().parents[2] / "vectors/disclosure-policy"


def _case(name):
    return json.loads((VECTORS / name / "input.json").read_text())


def test_each_recipient_envelope_holds_only_its_fields_and_verifies():
    case = _case("pos-two-recipients-auditor")
    customer = build_disclosure_envelope_from_policy(case["capsule"], case["record"], case["policy"], "customer")
    auditor = build_disclosure_envelope_from_policy(case["capsule"], case["record"], case["policy"], "auditor")
    assert set(customer["disclosures"]) == {"agent_output"}
    assert set(auditor["disclosures"]) == {"agent_input", "agent_output"}
    assert verify_disclosure_envelope(customer).ok
    assert verify_disclosure_envelope(auditor).ok


def test_inputs_are_not_mutated():
    case = _case("pos-two-recipients-auditor")
    before = copy.deepcopy(case)
    build_disclosure_envelope_from_policy(case["capsule"], case["record"], case["policy"], "customer")
    assert case == before


def test_policy_text_must_be_text():
    with pytest.raises(ValueError, match="^policy_malformed"):
        parse_disclosure_policy(b'{"format_version":"1","recipients":{"a":{"disclose":[]}}}')  # type: ignore[arg-type]


def test_deeply_nested_policy_is_malformed():
    text = '{"format_version":"1","recipients":' + "[" * 200 + "]" * 200 + "}"
    with pytest.raises(ValueError, match="^policy_malformed"):
        parse_disclosure_policy(text)


def test_non_json_constants_are_malformed():
    with pytest.raises(ValueError, match="^policy_malformed"):
        parse_disclosure_policy('{"format_version":"1","recipients":NaN}')


def test_a_new_eligible_member_needs_no_format_change(monkeypatch):
    from agent_action_capsule import disclosure_policy

    monkeypatch.setitem(disclosure_policy.DISCLOSURE_ELIGIBLE_FIELDS, "tool_calls", "x.y")
    parsed = parse_disclosure_policy('{"format_version":"1","recipients":{"a":{"disclose":["tool_calls"]}}}')
    assert parsed == {"a": ["tool_calls"]}
