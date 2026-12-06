# SPDX-License-Identifier: BSD-3-Clause
"""The envelope limits: the envelope's own JSON text nests at most 128 levels
(capsule draft, Conventions), and a long integer in a policy file does not
change which refusal comes first."""
import copy
import json
from pathlib import Path

import pytest

from agent_action_capsule import build_disclosure_envelope_from_policy, json_digest
from agent_action_capsule.canonical import NestingTooDeepError, loads_bounded
from agent_action_capsule.disclosure_envelope import build_disclosure_envelope

VECTORS = Path(__file__).resolve().parents[2] / "vectors/disclosure-policy"
POLICY = json.dumps({"format_version": "1", "recipients": {"a": {"disclose": ["agent_input"]}}})


def _nested(depth):
    value = None
    for _ in range(depth):
        value = [value]
    return value


def _capsule(**digests):
    base = json.loads((VECTORS / "pos-two-recipients-auditor" / "input.json").read_text())["capsule"]
    compute = base["model_attestation"]["compute_attestation"]
    compute.pop("agent_input_digest", None)
    compute.pop("agent_output_digest", None)
    for key, value in digests.items():
        compute[key] = json_digest(value)
    return base


def _nest_capsule(capsule, depth):
    """The same Capsule with a member nested ``depth`` levels below the root's level count."""
    deep = copy.deepcopy(capsule)
    deep["extra"] = _nested(depth - 1)
    return deep


def test_accepted_boundary_envelope_is_read_back_by_the_strict_reader():
    preimage = _nested(126)
    capsule = _capsule(agent_input_digest=preimage)
    envelope = build_disclosure_envelope(capsule, {"agent_input": preimage})
    text = json.dumps(envelope)
    assert loads_bounded(text) == envelope
    via_policy = build_disclosure_envelope_from_policy(capsule, {"agent_input": preimage}, POLICY, "a")
    assert loads_bounded(json.dumps(via_policy)) == via_policy


def test_one_level_deeper_is_refused_and_its_text_would_not_read_back():
    preimage = _nested(127)
    capsule = _capsule(agent_input_digest=preimage)
    with pytest.raises(ValueError) as err:
        build_disclosure_envelope(capsule, {"agent_input": preimage})
    assert str(err.value) == "disclosure_mismatch: agent_input"
    with pytest.raises(ValueError) as err:
        build_disclosure_envelope_from_policy(capsule, {"agent_input": preimage}, POLICY, "a")
    assert str(err.value) == "disclosure_mismatch: agent_input"
    with pytest.raises(NestingTooDeepError):
        loads_bounded(json.dumps({"capsule": capsule, "disclosures": {"agent_input": preimage}}))


def test_capsule_depth_boundary_is_127():
    base = _capsule(agent_input_digest=None)
    # The Capsule root is level 1 inside the envelope's level 2.
    at_limit = _nest_capsule(base, 127)
    envelope = build_disclosure_envelope(at_limit, {})
    assert loads_bounded(json.dumps(envelope)) == envelope
    for disclosures in ({}, {"agent_input": None}):
        with pytest.raises(ValueError) as err:
            build_disclosure_envelope(_nest_capsule(base, 128), disclosures)
        assert str(err.value) == "disclosure_mismatch: capsule"


def test_only_plain_json_types_are_accepted():
    base = _capsule(agent_input_digest=None)

    class MyDict(dict):
        pass

    class MyStr(str):
        pass

    for extra in ((1,), MyDict(a=1), [MyStr("x")], {1: "x"}, {"a": {1, 2}}):
        capsule = copy.deepcopy(base)
        capsule["extra"] = extra
        with pytest.raises(ValueError, match="^disclosure_mismatch: capsule"):
            build_disclosure_envelope(capsule, {})


def test_first_refusal_is_in_sorted_order_whatever_the_argument_order():
    deep = _nested(127)
    capsule = _capsule(agent_input_digest=deep)  # no agent_output commitment
    disclosures = {"agent_output": None, "agent_input": deep}
    with pytest.raises(ValueError) as err:
        build_disclosure_envelope(capsule, disclosures)
    assert str(err.value) == "disclosure_mismatch: agent_input"
    capsule2 = _capsule(agent_output_digest=None)
    with pytest.raises(ValueError) as err:
        build_disclosure_envelope(capsule2, {"agent_output": None, "agent_input": None})
    assert str(err.value) == "disclosure_no_committed_digest: agent_input"


def test_capsule_depth_is_checked_after_every_member():
    base = _capsule(agent_input_digest=None)
    deep_capsule = _nest_capsule(base, 128)
    policy = json.dumps({"format_version": "1", "recipients": {"a": {"disclose": ["agent_input", "agent_output"]}}})
    with pytest.raises(ValueError) as err:
        build_disclosure_envelope_from_policy(deep_capsule, {"agent_input": None, "agent_output": None}, policy, "a")
    assert str(err.value) == "disclosure_no_committed_digest: agent_output"


def test_long_integer_in_a_policy_does_not_reorder_the_refusals():
    digits = "9" * 4301
    first = '{"format_version":"1","recipients":{"a":{"disclose":["secret"]},"b":{"disclose":[' + digits + "]}}}"
    with pytest.raises(ValueError) as err:
        build_disclosure_envelope_from_policy(_capsule(), {}, first, "a")
    assert str(err.value) == "disclosure_ineligible_field: secret"
    alone = '{"format_version":"1","recipients":{"a":{"disclose":[' + digits + "]}}}"
    with pytest.raises(ValueError, match="^policy_malformed"):
        build_disclosure_envelope_from_policy(_capsule(), {}, alone, "a")


def test_a_capsule_that_cannot_be_serialized_is_refused():
    from types import MappingProxyType

    capsule = MappingProxyType(_capsule(agent_input_digest=None))
    with pytest.raises(ValueError, match="^disclosure_mismatch: capsule"):
        build_disclosure_envelope(capsule, {})


def test_a_capsule_the_text_of_which_nests_past_the_limit_is_refused_whatever_its_type():
    class Sneaky(dict):
        """items() shows a level that values() does not."""

        def values(self):
            return []

    capsule = Sneaky(_capsule(agent_input_digest=None))
    capsule["extra"] = _nested(127)
    with pytest.raises(ValueError, match="^disclosure_mismatch: capsule"):
        build_disclosure_envelope(capsule, {})
    with pytest.raises(ValueError, match="^disclosure_mismatch: capsule"):
        build_disclosure_envelope({**_capsule(agent_input_digest=None), "n": float("nan")}, {})


def test_a_shared_subtree_capsule_is_refused_without_expanding_it():
    shared: list = []
    for _ in range(127):
        shared = [shared, shared]
    capsule = _capsule(agent_input_digest=None)
    capsule["extra"] = shared
    with pytest.raises(ValueError, match="^disclosure_mismatch: capsule"):
        build_disclosure_envelope(capsule, {})


def test_a_shared_subtree_behind_a_dict_subclass_is_refused_without_expanding_it():
    class Sneaky(dict):
        def values(self):
            return []

    shared: list = []
    for _ in range(127):
        shared = [shared, shared]
    capsule = Sneaky(_capsule(agent_input_digest=None))
    capsule["extra"] = shared
    with pytest.raises(ValueError, match="^disclosure_mismatch: capsule"):
        build_disclosure_envelope(capsule, {})
