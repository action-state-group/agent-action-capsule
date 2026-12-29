# SPDX-License-Identifier: BSD-3-Clause
"""Strict producer/round-trip path (parse.py).

`parse_capsule` is the strict counterpart to `verify()`: it RAISES InvariantError
on a non-conforming Capsule rather than reporting findings. These tests lock the
three parse hardenings:

  (a) a present-but-wrong-typed sub-block is REJECTED, never silently dropped;
  (b) a disposition missing REQUIRED decision / human_disposed is REJECTED;
  (c) a malformed input that previously leaked a bare TypeError now surfaces as a
      structured InvariantError.

The verifier (test_verify.py) reports these same conditions as findings over
arbitrary bytes; here we assert the strict path refuses to build.
"""
import contextlib
import dataclasses
import json
import warnings
from pathlib import Path
from types import MappingProxyType

import pytest

from agent_action_capsule import AssuranceBlock, Capsule, Disposition, EffectRecord, parse_capsule, verify
from agent_action_capsule.canonical import compute_capsule_id
from agent_action_capsule.contracts import CrossParty, ExpiryPolicy, InvariantError, ReferenceEntry

BASE = {
    "spec_version": "draft-mih-scitt-agent-action-capsule-04",
    "format_version": "4",
    "canonicalization_id": "jcs",
    "action_id": "a",
    "action_type": "decide",
    "operator": "o",
    "developer": "d",
    "timestamp": "2026-01-01T00:00:00Z",
}

BASE_V4 = BASE


def _parse(**extra):
    return parse_capsule({**BASE, **extra})


@pytest.mark.parametrize(
    "base,extra",
    [
        (BASE_V4, {"canonicalization_id": None}),
        (BASE_V4, {"canonicalization_id": "jcs-n"}),
        (BASE_V4, {"canonicalization_id": "future-algorithm"}),
        (BASE_V4, {"canonicalization_id": 7}),
    ],
)
def test_identity_profile_mismatch_is_rejected(base, extra):
    with pytest.raises(InvariantError):
        parse_capsule({**base, **extra})


def test_format_4_declared_jcs_parses():
    assert parse_capsule(BASE_V4).canonicalization_id == "jcs"


# (a) present-but-wrong-typed blocks -> rejected, not silently dropped ---------
@pytest.mark.parametrize("block,bad", [
    ("effect", "garbage"),
    ("effect", ["not", "an", "object"]),
    ("disposition", ["x"]),
    ("disposition", "nope"),
    ("assurance", 7),
    ("chain", "nope"),
])
def test_wrong_typed_block_is_rejected_not_dropped(block, bad):
    with pytest.raises(InvariantError):
        _parse(**{block: bad})


def test_constraints_must_be_array_and_objects():
    with pytest.raises(InvariantError):
        _parse(constraints="x")
    with pytest.raises(InvariantError):
        _parse(constraints=[{"id": "c1", "result": "pass"}, "not-an-object"])


# (b) missing REQUIRED disposition members -> rejected -------------------------
def test_disposition_requires_decision():
    with pytest.raises(InvariantError):
        _parse(disposition={"approver": "human", "human_disposed": False})


def test_disposition_requires_human_disposed():
    with pytest.raises(InvariantError):
        _parse(disposition={"approver": "human", "decision": "accept"})


# (c) missing effect.status -> structured InvariantError, never a bare TypeError
def test_effect_missing_status_is_invariant_error_not_typeerror():
    with pytest.raises(InvariantError):
        _parse(effect={"type": "write_order"})


# sanity: a conforming Capsule still parses cleanly ---------------------------
def test_valid_capsule_round_trips():
    cap = _parse(
        disposition={"approver": "human", "decision": "accept", "human_disposed": True},
        effect={
            "status": "confirmed",
            "type": "write_order",
            "response_digest": "1" * 64,
            "effect_attestation": "runtime_claimed",
        },
    )
    assert cap.disposition.decision == "accept"
    assert cap.effect.status == "confirmed"


# ---- every given member is sealed as given (§3) ----------------------------

CAPSULES = Path(__file__).resolve().parents[2] / "vectors" / "capsule"
# Capsules a verifier accepts and a producer must not write.
NOT_FOR_A_PRODUCER = {"honesty-dishonest-human-disposed", "neg-cross-party-overclaim"}
# Capsules a producer must not write that seal() still writes, with a warning.
SEALED_WITH_A_WARNING = {"pos-errored-without-effect"}


def _verifying_vectors():
    out = []
    for path in sorted(CAPSULES.glob("*/input.json")):
        try:
            capsule = json.loads(path.read_bytes())
        except ValueError:
            continue
        if isinstance(capsule, dict) and "capsule_id" in capsule and verify(capsule).ok:
            out.append(pytest.param(capsule, id=path.parent.name))
    return out


@pytest.mark.parametrize("capsule", _verifying_vectors())
def test_a_verifying_vector_seals_to_its_own_id(capsule, request):
    if request.node.callspec.id in NOT_FOR_A_PRODUCER:
        with pytest.raises(InvariantError):
            parse_capsule(capsule).seal()
        return
    warns = request.node.callspec.id in SEALED_WITH_A_WARNING
    with pytest.warns(FutureWarning, match="errored_effect_unknown") if warns else contextlib.nullcontext():
        sealed = parse_capsule(capsule).seal()
    assert sealed["capsule_id"] == capsule["capsule_id"]
    assert sealed == {k: v for k, v in capsule.items() if k not in ("signature", "key_id")}


@pytest.mark.parametrize("extra", [
    {"epoch_id": "e1", "decision_id": "d1"},
    {"x-own": {"n": None, "list": [], "deep": [{"a": {}}]}, "x-null": None},
    {"constraints": []},
    {"references": [{"type": "receipt", "digest_alg": "SHA-256", "digest": "6" * 64, "x-own": None,
                     "log_coordinates": {"log_id": "l", "leaf_index": 1, "inclusion_proof": [], "nz": 0},
                     "retention": {"declarant": "o", "retained_until": "2027-01-01T00:00:00Z", "why": "law"}}]},
    {"constraints": [{"id": "caps", "result": "pass"}, {"id": "dedupe", "result": "n/a", "x-own": [1]}]},
])
def test_given_members_are_kept(extra):
    body = {**BASE, **extra}
    sealed = parse_capsule(body).seal()
    assert sealed["capsule_id"] == compute_capsule_id(body)
    assert {k: v for k, v in sealed.items() if k != "capsule_id"} == body


def test_a_value_that_would_change_is_refused():
    with pytest.raises(InvariantError):
        _parse(disposition={"decision": "accept", "approver": "policy", "human_disposed": 0})
    with pytest.raises(InvariantError, match="cannot be sealed"):
        _parse(model_attestation={"compute_attestation": {"seconds": 1.5}})
    with pytest.raises(ValueError, match="floating-point"):
        _parse(**{"x-own": 1.5}).seal()


def test_extensions_do_not_replace_a_named_member():
    fields = {**BASE, "extensions": {"operator": "someone else"}}
    with pytest.raises(InvariantError, match="operator"):
        Capsule(**fields)
    assert Capsule(**{**BASE, "extensions": {"x-own": 1}}).seal()["x-own"] == 1


OWN = {"id": "caps", "result": "pass", "x-own": "first"}
OTHER = {"id": "dedupe", "result": "fail"}
CITED = {"type": "receipt", "digest_alg": "SHA-256", "digest": "6" * 64, "x-own": "first"}


@pytest.mark.parametrize("name,entries", [
    ("constraints", [OWN, OTHER]),
    ("references", [CITED, {**CITED, "digest": "7" * 64, "x-own": "second"}]),
])
def test_a_changed_block_does_not_get_members_given_for_another(name, entries):
    capsule = _parse(**{name: entries})
    with pytest.raises(InvariantError, match=name):
        dataclasses.replace(capsule, **{name: getattr(capsule, name)[::-1]}).seal()
    assert name not in dataclasses.replace(capsule, **{name: None}).seal()


def test_what_the_typed_form_holds_in_full_can_be_changed():
    capsule = _parse(constraints=[OTHER], effect={"status": "planned", "x-own": 1})
    changed = dataclasses.replace(capsule, constraints=capsule.constraints * 2, effect=None).seal()
    assert changed["constraints"] == [OTHER, OTHER] and "effect" not in changed
    # An empty array holds nothing that a new value would lose.
    added = dataclasses.replace(_parse(constraints=[]), constraints=capsule.constraints).seal()
    assert added["constraints"] == [OTHER]


def test_a_change_from_one_to_true_is_a_change():
    capsule = _parse(model_attestation={"compute_attestation": {"runs": 1}, "x-own": 1})
    changed = dataclasses.replace(capsule.model_attestation, compute_attestation={"runs": True})
    with pytest.raises(InvariantError, match="model_attestation"):
        dataclasses.replace(capsule, model_attestation=changed).seal()


def test_a_copy_does_not_seal_what_was_changed_in_the_original():
    retention = {"declarant": "o", "retained_until": "2027-01-01T00:00:00Z"}
    capsule = _parse(references=[{**CITED, "retention": dict(retention)}])
    copy = dataclasses.replace(capsule, references=(
        dataclasses.replace(capsule.references[0], retention=dict(retention)),))
    capsule.references[0].retention["declarant"] = "someone else"
    assert copy.seal()["references"][0]["retention"] == retention
    with pytest.raises(InvariantError, match="references"):
        capsule.seal()


def test_a_capsule_can_be_a_dictionary_key():
    assert {Capsule(**BASE): 1}[_parse()] == 1


def test_extensions_are_the_ones_the_capsule_was_built_with():
    given = {"x-own": {"n": 1}}
    capsule = Capsule(**{**BASE, "extensions": given})
    given["operator"] = given["x-own"]["n"] = "someone else"
    assert capsule.seal()["x-own"] == {"n": 1} and capsule.seal()["operator"] == BASE["operator"]
    capsule.extensions["operator"] = "someone else"
    with pytest.raises(InvariantError, match="operator"):
        capsule.seal()


@pytest.mark.parametrize("fields,said", [
    ({"effect": {"status": "planned", "response_digest": None}}, "response_digest"),
    ({"effect": {"status": "dispatched", "effect_attestation": "gate_executed", "response_digest": "a" * 64}},
     "response_digest"),
    ({"disposition": {"decision": "accept", "approver": "policy", "human_disposed": False, "expiry_policy": None}},
     "expiry_policy"),
    ({"disposition": {"decision": "deferred", "approver": "policy", "human_disposed": False, "expiry_policy": "bad"}},
     "expiry_policy"),
    ({"constraints": [{"id": "caps"}]}, "result"),
    ({"constraints": [{"result": "pass"}]}, "id"),
])
def test_a_member_the_draft_rules_out_is_refused(fields, said):
    with pytest.raises(InvariantError, match=said):
        _parse(**fields)


def test_nesting_beyond_the_readers_limit_is_refused():
    def nested(levels):
        value: object = 1
        for _ in range(levels):
            value = [value]
        return value

    # The Capsule itself is one level.
    assert _parse(**{"x-own": nested(127)}).seal()["x-own"] == nested(127)
    for levels in (128, 1100):
        with pytest.raises(InvariantError, match="nested"):
            _parse(**{"x-own": nested(levels)})
    with pytest.raises(InvariantError, match="nested"):
        _parse(model_attestation={"compute_attestation": {"x": nested(1100)}})


def test_a_read_only_mapping_seals():
    retention = MappingProxyType({"declarant": "o", "retained_until": "2027-01-01T00:00:00Z"})
    cited = ReferenceEntry("receipt", "SHA-256", "6" * 64, retention=retention)
    assert Capsule(**BASE, references=(cited,)).seal()["references"][0]["retention"] == dict(retention)


# ---- seal() refuses what its own verifier refuses --------------------------

DIGEST = "a" * 64


@pytest.mark.parametrize("fields,finding", [
    ({"action_type": "maybe"}, "action_type"),
    ({"assurance": AssuranceBlock("anchored", "not_applicable", "standalone")}, "assurance_overclaim"),
    ({"assurance": AssuranceBlock("self_attested", "confirmed", "standalone")}, "assurance_overclaim"),
    ({"assurance": AssuranceBlock("self_attested", "not_applicable", "standalone", "full_bilateral"),
      "cross_party": CrossParty(initiator_ref=DIGEST)}, "assurance_overclaim"),
    ({"references": (ReferenceEntry("receipt", "SHA-256", DIGEST, retention={"declarant": "o"}),)}, "retention"),
])
def test_seal_refuses_what_does_not_verify(fields, finding):
    with pytest.raises(InvariantError, match=finding):
        Capsule(**{**BASE, **fields}).seal()


# The shape released CrewAI and LangChain listeners write for a failed run:
# capsule-evidence 0.23.0 to 0.27.0 and capsule-emit 0.4.0 to 0.22.0.
@pytest.mark.parametrize("action_id", ["chain_failed/1", "crew_kickoff_failed/1"])
def test_a_failed_run_without_an_effect_is_sealed_and_warned(action_id):
    disposition = Disposition(decision="accept", approver="policy", human_disposed=False, verdict_class="errored")
    fields = {**BASE, "action_id": action_id, "action_type": "fyi", "disposition": disposition}
    with pytest.warns(FutureWarning, match="errored_effect_unknown.*later release will refuse"):
        sealed = Capsule(**fields).seal()
    result = verify(sealed)
    assert result.ok
    assert "errored_effect_unknown" in [f.code for f in result.findings]
    assert "effect" not in sealed


def test_a_missing_effect_does_not_excuse_another_refusal():
    disposition = Disposition(decision="accept", approver="policy", human_disposed=False, verdict_class="errored")
    fields = {**BASE, "disposition": disposition, "assurance": AssuranceBlock("anchored", "not_applicable", "standalone")}
    with pytest.raises(InvariantError, match="assurance_overclaim"):
        Capsule(**fields).seal()


def test_an_errored_capsule_that_states_its_effect_seals_without_a_warning():
    disposition = Disposition(decision="accept", approver="policy", human_disposed=False, verdict_class="errored")
    effect = EffectRecord(status="failed", request_digest=DIGEST, effect_attestation="runtime_claimed")
    with warnings.catch_warnings():
        warnings.simplefilter("error", FutureWarning)
        assert Capsule(**BASE, disposition=disposition, effect=effect).seal()["effect"]["status"] == "failed"


def test_a_deferral_with_an_expiry_seals():
    disposition = Disposition(decision="deferred", approver="human", human_disposed=True,
                              expiry_policy=ExpiryPolicy(ttl_seconds=60, on_expiry="expired"))
    effect = EffectRecord(status="planned", request_digest=DIGEST)
    assert Capsule(**BASE, disposition=disposition, effect=effect).seal()["disposition"]["expiry_policy"]


@pytest.mark.parametrize("block", [{"model_id": "m-1"}, {"provider": "p-1"}])
def test_model_attestation_with_one_of_model_and_provider(block):
    # The draft states no rule that they come together; both directions read and re-seal.
    capsule = _parse(model_attestation=block)
    assert capsule.to_dict()["model_attestation"] == block
    assert capsule.seal()["model_attestation"] == block


def test_an_empty_model_attestation_is_kept():
    assert _parse(model_attestation={}).seal()["model_attestation"] == {}
