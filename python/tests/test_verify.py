# SPDX-License-Identifier: BSD-3-Clause
"""§6 Class 1 verifier — positive, negative (MUST-reject), store-level, never-throw."""
import json
from pathlib import Path

import pytest
from conftest import HEX_A, HEX_B, base_blocked, base_executed, reseal

from agent_action_capsule import (
    ACCEPTED_SPEC_VERSIONS,
    DEFAULT_SPEC_VERSION,
    InvariantError,
    compute_capsule_id,
    parse_capsule,
    verify,
    verify_store,
)


def codes(res):
    return {f.code for f in res.findings}


# ---- Positive --------------------------------------------------------------
def test_valid_executed_ok(executed):
    res = verify(executed)
    assert res.ok and res.errors == []


def test_valid_blocked_ok(blocked):
    res = verify(blocked)
    assert res.ok and res.errors == []


# ---- Check 1: Structural ---------------------------------------------------
def test_missing_required_field(executed):
    d = dict(executed)
    del d["operator"]
    res = verify(reseal(d))
    assert not res.ok and "missing_required_field" in codes(res)


def test_float_in_digest_field_rejected(executed):
    d = dict(executed)
    d["effect"] = dict(d["effect"], amount=12.50)
    res = verify(d)
    assert not res.ok and "float_in_digest_field" in codes(res)


def test_bad_action_type(executed):
    res = verify(reseal({**executed, "action_type": "weird"}))
    assert not res.ok and "action_type_invalid" in codes(res)


def test_invalid_approver_is_structural_not_unknown_registry(executed):
    d = dict(executed)
    d["disposition"] = dict(d["disposition"], approver="vendor_bot")
    res = verify(reseal(d))
    assert not res.ok
    assert "approver_invalid" in codes(res)
    assert "unknown_registry_value" not in codes(res)  # closed enum, not check 8


def test_defensive_dishonest_human_disposed_is_nongating_warning(executed):
    # §6 / A1: disposition honesty is structurally guaranteed at construction and
    # is NOT a gating §6 check. The verifier asserts it defensively over arbitrary
    # bytes as a non-gating 'warning' — ok still reflects the gating checks.
    d = dict(executed)
    d["disposition"] = {"decision": "accept", "approver": "policy", "human_disposed": True}
    res = verify(reseal(d))
    f = next(f for f in res.findings if f.code == "dishonest_human_disposed")
    assert f.severity == "warning"   # non-gating
    assert res.ok                    # otherwise-valid capsule stays ok=true



# ---- Check 2: Identity -----------------------------------------------------
def test_capsule_id_mismatch(executed):
    d = dict(executed)
    d["operator"] = "TAMPERED"  # mutate without resealing
    res = verify(d)
    assert not res.ok and "capsule_id_mismatch" in codes(res)


# ---- Check 3: Confirmed-effect binding -------------------------------------
def test_confirmed_without_response(executed):
    d = dict(executed)
    d["effect"] = {"status": "confirmed", "type": "write_order", "effect_attestation": "gate_executed"}
    d["assurance"] = dict(d["assurance"], effect_mode="dispatched_unconfirmed")
    res = verify(reseal(d))
    assert not res.ok and "confirmed_without_response" in codes(res)


# ---- Check 4: Orthogonality ------------------------------------------------
def test_never_dispatch_class_with_effect_conflicts():
    d = base_blocked()  # verdict_class blocked
    d["effect"] = {"status": "dispatched", "type": "write_order", "request_digest": HEX_A, "effect_attestation": "runtime_claimed"}
    d["assurance"] = dict(d["assurance"], effect_mode="dispatched_unconfirmed")
    res = verify(reseal(d))
    assert not res.ok and "verdict_effect_conflict" in codes(res)


# ---- Check 5: Effect-attestation matrix ------------------------------------
def test_failed_without_attestation_fails_matrix():
    # The §6 NOTE test vector: failed -> dispatched_unconfirmed -> attestation REQUIRED.
    d = base_executed()
    d["effect"] = {"status": "failed", "type": "write_order"}
    d["assurance"] = dict(d["assurance"], effect_mode="dispatched_unconfirmed")
    d["disposition"] = dict(d["disposition"], verdict_class="errored")
    res = verify(reseal(d))
    assert not res.ok and "effect_attestation_missing" in codes(res)


def test_attestation_present_when_not_applicable_fails():
    d = base_blocked()
    d["effect"] = {"status": "planned", "type": "write_order", "effect_attestation": "gate_executed"}
    res = verify(reseal(d))
    assert not res.ok and "effect_attestation_present" in codes(res)


# ---- Check 6: Chain semantics (store-level) --------------------------------
def test_single_verify_notes_chain_is_store_level(executed):
    d = dict(executed)
    d["chain"] = {"parent_capsule_id": HEX_B, "relation": "supersedes"}
    res = verify(reseal(d))
    assert res.ok  # info only
    assert "chain_check_store_level" in codes(res)


def test_store_missing_parent_fails():
    child = base_executed()
    child["chain"] = {"parent_capsule_id": HEX_B, "relation": "supersedes"}
    child = reseal(child)
    [res] = verify_store([child])
    assert not res.ok and "chain_parent_missing" in codes(res)


def test_store_concurrent_supersedes_is_finding():
    parent = base_blocked()
    pid = parent["capsule_id"]
    # Both closures carry the parent's action_id (§5.4.4 deferral binding rule);
    # c2 differs by timestamp so the two are distinct Capsules.
    c1 = reseal({**base_executed(), "action_id": parent["action_id"],
                 "chain": {"parent_capsule_id": pid, "relation": "supersedes"}})
    c2 = reseal({**base_executed(), "action_id": parent["action_id"], "timestamp": "2026-06-13T00:00:01Z",
                 "chain": {"parent_capsule_id": pid, "relation": "supersedes"}})
    r_parent, r1, r2 = verify_store([parent, c1, c2])
    assert r_parent.ok and r1.ok and r2.ok
    assert "concurrent_supersedes" not in codes(r1)
    assert "concurrent_supersedes" in codes(r2)  # later one flagged


def test_single_verify_with_object_store_applies_deferral_binding():
    # verify() with a store of Capsule objects runs the §5.4.4 binding rule, not
    # only verify_store(): a closure for another action over a blocked parent fails.
    parent = base_blocked()
    child = reseal({**base_executed(), "action_id": "other-action",
                    "chain": {"parent_capsule_id": parent["capsule_id"], "relation": "supersedes"}})
    res = verify(child, store=[parent, child])
    assert not res.ok and [f.code for f in res.findings].count("supersedes_action_mismatch") == 1


def test_id_only_store_reports_deferral_binding_not_evaluated():
    # A store of bare capsule_id strings proves parent existence only: the binding
    # rule reads the parent's fields, so it is reported as not evaluated (§5.4.4).
    parent = base_blocked()
    child = reseal({**base_executed(), "action_id": "other-action",
                    "chain": {"parent_capsule_id": parent["capsule_id"], "relation": "supersedes"}})
    res = verify(child, store=[parent["capsule_id"]])
    assert res.ok and "supersedes_action_mismatch" not in codes(res)
    assert any(f.code == "deferral_binding_not_evaluated" and f.severity == "info" for f in res.findings)


def test_one_shot_store_iterable_applies_deferral_binding():
    # A generator store is read for parent ids and again for the parent Capsule.
    parent = base_blocked()
    child = reseal({**base_executed(), "action_id": "other-action",
                    "chain": {"parent_capsule_id": parent["capsule_id"], "relation": "supersedes"}})
    res = verify(child, store=(c for c in [parent, child]))
    assert not res.ok and "supersedes_action_mismatch" in codes(res)


def test_forged_parent_copy_does_not_capture_the_binding():
    # A copy of the parent that carries its capsule_id but not its bytes is never
    # the parent (§5.4.4): the closure binds to the Capsule that recomputes.
    parent = base_blocked()
    forged = {**parent, "action_id": "other-action"}
    child = reseal({**base_executed(), "action_id": "other-action",
                    "chain": {"parent_capsule_id": parent["capsule_id"], "relation": "supersedes"}})
    res = verify(child, store=[forged, parent, child])
    assert not res.ok and "supersedes_action_mismatch" in codes(res)


# ---- Check 7: Assurance reconciliation -------------------------------------
def test_effect_mode_overclaim_is_error():
    d = base_executed()
    d["effect"] = {"status": "dispatched", "type": "write_order", "request_digest": HEX_A, "effect_attestation": "gate_executed"}
    # assurance still claims confirmed -> overclaim vs derived dispatched_unconfirmed
    res = verify(reseal(d))
    assert not res.ok and "assurance_overclaim" in codes(res)


def test_anchored_overclaim_is_informational_not_rejection():
    d = base_executed()
    d["assurance"] = dict(d["assurance"], ledger_mode="anchored")
    res = verify(reseal(d))
    assert res.ok  # cannot verify a Receipt at this layer -> info only
    assert "assurance_overclaim" in codes(res)


# ---- Check 8: Unknown registry values (never reject) -----------------------
def test_unknown_verdict_class_is_informational(executed):
    d = dict(executed)
    d["disposition"] = dict(d["disposition"], verdict_class="frobnicate")
    res = verify(reseal(d))
    assert res.ok and "unknown_registry_value" in codes(res)


def test_unknown_effect_type_is_informational(executed):
    d = dict(executed)
    d["effect"] = dict(d["effect"], type="teleport")
    res = verify(reseal(d))
    assert res.ok and "unknown_registry_value" in codes(res)


def test_unknown_effect_attestation_grades_to_floor(executed):
    d = dict(executed)
    d["effect"] = dict(d["effect"], effect_attestation="tee_anchored")
    res = verify(reseal(d))
    assert res.ok
    assert "unknown_registry_value" in codes(res)
    assert "effect_attestation_graded_floor" in codes(res)


def test_unknown_chain_relation_is_informational(executed):
    d = dict(executed)
    d["chain"] = {"parent_capsule_id": HEX_B, "relation": "amends"}
    res = verify(reseal(d))
    assert res.ok and "unknown_registry_value" in codes(res)


# ---- Check 8: registered values resolve as seeded --------------------------
def test_mesh_effect_type_resolves_seeded(executed):
    # effect.type='inference_completion' is registered (REGISTRY.md §3), so
    # check 8 resolves it as seeded and reports nothing for it.
    d = dict(executed)
    d["effect"] = dict(d["effect"], type="inference_completion")
    res = verify(reseal(d))
    assert res.ok
    assert not any(
        "inference_completion" in f.detail for f in res.findings if f.code == "unknown_registry_value"
    )


def test_cpb_snapshot_env_var_is_not_consulted(executed, monkeypatch, tmp_path):
    # The retired AAC_CPB_PROVISIONAL_PATH snapshot is no longer read (#418): a
    # value only such a snapshot lists stays unknown, never known-provisional.
    snap = tmp_path / "cpb_provisional.json"
    snap.write_text(json.dumps({"provisional_artifact_types": {"example-class": {
        "status": "provisional",
        "capsule_field_values": {"effect.type": ["example_provisional_effect"]},
    }}}), encoding="utf-8")
    monkeypatch.setenv("AAC_CPB_PROVISIONAL_PATH", str(snap))
    d = dict(executed)
    d["effect"] = dict(d["effect"], type="example_provisional_effect")
    res = verify(reseal(d))
    assert res.ok
    assert "known_provisional_registry_value" not in codes(res)
    assert any(
        "example_provisional_effect" in f.detail for f in res.findings if f.code == "unknown_registry_value"
    )


def test_mesh_effect_attestation_resolves_seeded_no_floor(executed):
    # effect_attestation='host_served_observed' is registered (REGISTRY.md §5,
    # equal in grade to runtime_claimed): seeded, so not unknown, and never
    # graded to the floor (the floor only fires on an *unknown* effect_attestation).
    d = dict(executed)
    d["effect"] = dict(d["effect"], effect_attestation="host_served_observed")
    res = verify(reseal(d))
    assert res.ok
    c = codes(res)
    assert "unknown_registry_value" not in c
    assert "effect_attestation_graded_floor" not in c


def test_genuinely_unknown_value_still_unknown(executed):
    d = dict(executed)
    d["effect"] = dict(d["effect"], type="teleport_completion")
    res = verify(reseal(d))
    assert res.ok and "unknown_registry_value" in codes(res)


# ---- Never throw -----------------------------------------------------------
@pytest.mark.parametrize("garbage", [None, 123, "x", [], {}, {"effect": 5}, {"disposition": "no"}])
def test_verify_never_throws(garbage):
    res = verify(garbage)  # must not raise
    assert res.ok is False


# ---- Round-trip (producer path) -------------------------------------------
def test_parse_and_reseal_roundtrip(executed):
    cap = parse_capsule(executed)
    assert cap.seal()["capsule_id"] == executed["capsule_id"]


def test_parse_rejects_dishonest_capsule(executed):
    d = dict(executed)
    d["disposition"] = {"decision": "accept", "approver": "policy", "human_disposed": True}
    with pytest.raises(InvariantError):
        parse_capsule(reseal(d))


@pytest.mark.parametrize(
    "format_version,declaration,expected_code",
    [
        ("4", None, "canonicalization_id_missing"),
        ("4", "jcs-n", "canonicalization_profile_mismatch"),
        ("4", "future-algorithm", "canonicalization_profile_mismatch"),
        ("4", 7, "canonicalization_id_not_string"),
        ("1", "jcs", "unsupported_format_version"),
        ("2", "jcs", "unsupported_format_version"),
        ("2", None, "unsupported_format_version"),
        ("3", "jcs", "unsupported_format_version"),
    ],
)
def test_identity_profile_findings(executed, format_version, declaration, expected_code):
    capsule = dict(executed)
    capsule["format_version"] = format_version
    if format_version == "4":
        capsule["spec_version"] = "draft-mih-scitt-agent-action-capsule-04"
    if declaration is not None or format_version == "2":
        capsule["canonicalization_id"] = declaration
    else:
        capsule.pop("canonicalization_id", None)

    result = verify(capsule)
    assert not result.ok
    result_codes = codes(result)
    assert expected_code in result_codes
    assert "capsule_id_uncomputable" not in result_codes
    assert result.capsule_id is None


@pytest.mark.parametrize("capsule_id", ["not-hex", 7])
def test_malformed_capsule_id_is_still_recomputed(executed, capsule_id):
    capsule = dict(executed, capsule_id=capsule_id)
    result = verify(capsule)
    result_codes = codes(result)
    # A string that is not 64 lowercase hex is malformed; a value that is not a string is only
    # field_not_string, as Go, Rust and TypeScript report it (#1043).
    assert ("capsule_id_malformed" in result_codes) == isinstance(capsule_id, str)
    assert "field_not_string" in result_codes or isinstance(capsule_id, str)
    assert "capsule_id_mismatch" in result_codes
    assert result.capsule_id == executed["capsule_id"]


def test_missing_capsule_id_is_recomputed_with_nothing_to_compare(executed):
    result = verify({k: v for k, v in executed.items() if k != "capsule_id"})
    assert [(f.check, f.code) for f in result.errors] == [(1, "missing_required_field")]
    assert result.capsule_id == executed["capsule_id"]


def test_a_declared_digest_alg_is_neither_computed_nor_parsed(executed):
    declared = dict(executed, digest_alg="SHA-384")
    with pytest.raises(ValueError, match="unsupported digest_alg 'SHA-384'"):
        compute_capsule_id(declared)
    with pytest.raises(InvariantError, match="digest_alg"):
        parse_capsule(declared)


def test_malformed_chain_fails_check_1_with_and_without_a_store(executed):
    body = {k: v for k, v in executed.items() if k != "capsule_id"}
    body["chain"] = {"parent_capsule_id": "abc"}
    capsule = reseal(body)
    structural = [(1, "chain_parent_malformed"), (1, "missing_required_field")]
    assert [(f.check, f.code) for f in verify(capsule).errors] == structural
    assert [(f.check, f.code) for f in verify(capsule, store=[]).errors] == [*structural, (6, "chain_parent_missing")]


# --- spec_version (-05 "Identity and parties") ---
_CAPSULE_VECTORS = Path(__file__).resolve().parents[2] / "vectors" / "capsule"


def _load_vector(name):
    return json.loads((_CAPSULE_VECTORS / name / "input.json").read_text())


def test_default_spec_version_is_05():
    assert DEFAULT_SPEC_VERSION == "draft-mih-scitt-agent-action-capsule-05"


def test_spec_version_selects_no_algorithm_04_and_05_twins_verify():
    """The committed -04 vector and its -05 twin differ only in spec_version; both verify."""
    v04 = _load_vector("pos-v4-jcs-chain-committed")
    v05 = _load_vector("pos-v05-spec-version-chain-committed")
    assert (v04["spec_version"], v05["spec_version"]) == ACCEPTED_SPEC_VERSIONS
    assert {k: v for k, v in v04.items() if k not in ("spec_version", "capsule_id")} == {
        k: v for k, v in v05.items() if k not in ("spec_version", "capsule_id")
    }
    for capsule in (v04, v05):
        result = verify(capsule)
        assert result.ok, result.findings
        assert result.capsule_id == capsule["capsule_id"]
    assert v04["capsule_id"] != v05["capsule_id"]


def test_unrecognized_spec_version_is_not_a_rejection():
    """An unrecognized spec_version is informational, never by itself a reason to reject."""
    capsule = reseal({**_load_vector("pos-v05-spec-version-chain-committed"), "spec_version": "not-a-published-revision"})
    result = verify(capsule)
    assert result.ok, result.findings
    assert not [f for f in result.findings if f.severity == "error"]
