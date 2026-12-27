# SPDX-License-Identifier: BSD-3-Clause
"""Cases shared with the Go, TypeScript and Rust tests
(``vectors/bundle/verifier-batch/vectors.json``), and the strict reading of
an unsigned producer selection."""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

import pytest

from agent_action_capsule.bundle import verify_bundle
from agent_action_capsule.canonical import compute_capsule_id
from agent_action_capsule.composed import ComposedOptions
from agent_action_capsule.verify import verify, verify_store

ROOT = Path(__file__).resolve().parents[2]
SHARED = json.loads((ROOT / "vectors" / "bundle" / "verifier-batch" / "vectors.json").read_text(encoding="utf-8"))
STRICT = {
    c["id"]: c
    for c in json.loads((ROOT / "vectors" / "bundle" / "strict" / "vectors.json").read_text(encoding="utf-8"))["cases"]
}
CHAIN = {c["id"]: c for c in SHARED["chain_parent"]}
CHAIN_CODES = ("chain_parent_missing", "chain_parent_invalid")
EMPTY = next(c for c in SHARED["empty_history_strict"] if c["id"] == "empty-history")["bundle"]


def _by_id(case):
    return case["id"]


# ---- Empty-history Bundles, strict (issue 925) -----------------------------


@pytest.mark.parametrize("case", SHARED["empty_history_strict"], ids=_by_id)
def test_empty_history_strict(case):
    result = verify_bundle(case["bundle"], strict=True, require_signature=case["require_signature"])
    expect = case["expect"]
    assert result.verdict == expect["verdict"]
    history = result.history or {}
    assert history.get("state") == expect["history_state"]
    assert history.get("since") == expect.get("since")
    if "plain_graph_closure_findings" in expect:
        plain = verify_bundle(case["bundle"])
        assert plain.graph_closure.status == "fail"
        assert list(plain.graph_closure.findings) == expect["plain_graph_closure_findings"]
        assert plain.history is None
    if "claims" in expect:
        claims = dict(result.claims)
        # The shared claims leave out the checkpoint, which these Bundles lack.
        assert claims.pop("checkpoint").findings == ("checkpoint_signature_absent",)
        assert {name: {"status": c.status, "findings": list(c.findings)} for name, c in claims.items()} == expect["claims"]


def test_an_empty_history_with_a_broken_checkpoint_signature_is_still_invalid():
    pytest.importorskip("cll.checkpoint")
    bundle = copy.deepcopy(EMPTY)
    bundle["checkpoint"] = {"cose": "AAAA"}
    result = verify_bundle(bundle, strict=True)
    assert result.checkpoint.status == "fail"
    assert result.verdict == "INVALID"
    assert result.history == {"state": "none", "since": None}


def test_a_null_checkpoint_cose_makes_an_empty_history_malformed():
    bundle = {**copy.deepcopy(EMPTY), "checkpoint": {"cose": None}}
    result = verify_bundle(bundle, strict=True)
    assert result.graph_closure.status == "fail"
    assert result.graph_closure.findings == ("checkpoint_authentication_invalid",)
    assert result.history is None and result.verdict == "INVALID"


# ---- A repeated seq (issue 399) --------------------------------------------


@pytest.mark.parametrize("case", SHARED["repeated_seq"], ids=_by_id)
def test_a_repeated_seq_is_assigned_in_records_order(case):
    pytest.importorskip("cll.checkpoint")
    membership = verify_bundle(case["bundle"]).per_record_membership
    assert {"status": membership.status, "findings": list(membership.findings)} == case["expect_per_record_membership"]
    assert verify_bundle(case["bundle"], strict=True).verdict == "INVALID"


def test_a_rejected_copy_does_not_give_its_record_an_earlier_place():
    pytest.importorskip("cll.checkpoint")
    bundle = copy.deepcopy(SHARED["repeated_seq"][0]["bundle"])
    a, b, c = bundle["records"]
    # [a copy of A that does not verify, B, A, C], A and B both stating seq 1:
    # A takes its place where it is first accepted, after B.
    bundle["records"] = [{**a, "action_id": "altered"}, b, a, c]
    assert verify_bundle(bundle).per_record_membership.findings == (
        f"membership_proof_invalid:{b['capsule_id']}",
        "membership_seq_duplicate:1",
        "membership_record_missing:2",
        f"membership_record_unbound:{a['capsule_id']}",
    )


def test_memberships_naming_no_record_are_reported_sorted_after_the_records():
    pytest.importorskip("cll.checkpoint")
    bundle = copy.deepcopy(SHARED["repeated_seq"][0]["bundle"])
    members = bundle["completeness_certificate"]["memberships"]
    bundle["completeness_certificate"]["memberships"] = {"f" * 64: {}, "0" * 64: {}, **members}
    findings = verify_bundle(bundle).per_record_membership.findings
    assert findings[:3] == (
        "membership_seq_duplicate:1",
        f"membership_record_unknown:{'0' * 64}",
        f"membership_record_unknown:{'f' * 64}",
    )


# ---- Check 6 validates the chain parent (issue 338) ------------------------


def _chain_codes(result):
    return [f.code for f in result.findings if f.code in CHAIN_CODES]


@pytest.mark.parametrize("case", SHARED["chain_parent"], ids=_by_id)
def test_chain_parent(case):
    expected = [case["expect"]] if case["expect"] else []
    result = verify(case["child"], store=case["store"])
    assert _chain_codes(result) == expected
    assert [f.code for f in result.errors if f.check == 6] == expected
    # A one-shot iterable gives the same answer.
    assert _chain_codes(verify(case["child"], store=iter(case["store"]))) == expected


@pytest.mark.parametrize("case", SHARED["chain_parent"], ids=_by_id)
def test_chain_parent_through_verify_store(case):
    ledger = [*case["store"], case["child"]]
    assert _chain_codes(verify_store(ledger)[-1]) == ([case["expect"]] if case["expect"] else [])


def test_a_bare_id_beside_an_altered_copy_is_the_callers_assertion():
    case = CHAIN["parent-altered"]
    parent_id = case["child"]["chain"]["parent_capsule_id"]
    assert _chain_codes(verify(case["child"], store=[*case["store"], parent_id])) == []


def test_a_store_entry_that_contains_itself_is_not_the_parent():
    case = CHAIN["parent-valid"]
    parent = copy.deepcopy(case["store"][0])
    parent["loop"] = parent
    assert _chain_codes(verify(case["child"], store=[parent])) == ["chain_parent_invalid"]


def _sealed(capsule, **changes):
    out = {**copy.deepcopy(capsule), **changes}
    out["capsule_id"] = compute_capsule_id(out)
    return out


def _chained(parent_id, relation, **changes):
    chain = {"parent_capsule_id": parent_id, "relation": relation}
    return _sealed(CHAIN["parent-valid"]["child"], chain=chain, **changes)


def _altered_parent(**changes):
    """A copy changed after sealing: it carries an id its content does not give."""
    return {**copy.deepcopy(CHAIN["parent-valid"]["store"][0]), **changes}


def test_an_altered_parent_binds_nothing():
    parent = _altered_parent(operator="OTHER-CO")
    child = _chained(parent["capsule_id"], "supersedes", action_id="another")
    codes = [f.code for f in verify(child, store=[parent]).findings]
    assert "chain_parent_invalid" in codes
    assert "supersedes_action_mismatch" not in codes
    assert "deferral_binding_not_evaluated" not in codes


def test_an_invalid_parent_orders_no_supersedes():
    parent = _altered_parent(operator="OTHER-CO")
    children = [_chained(parent["capsule_id"], "supersedes", timestamp=f"2026-06-1{day}T00:00:00Z") for day in (4, 5)]
    results = verify_store([parent, *children])
    assert all(_chain_codes(r) == ["chain_parent_invalid"] for r in results[1:])
    assert not any(f.code == "concurrent_supersedes" for r in results for f in r.findings)


def test_the_duplicates_pass_reads_only_the_copy_that_recomputes():
    real = CHAIN["parent-valid"]["store"][0]
    forged = _altered_parent(provenance_mode={"mode": "backfilled"})
    child = _chained(real["capsule_id"], "duplicates")
    # The forged copy comes last, where the earlier lookup by carried id found it.
    codes = [f.code for f in verify_store([real, forged, child])[-1].findings]
    assert "duplicate_collapsed" in codes
    assert "duplicate_parent_not_contemporaneous" not in codes


def test_a_duplicate_of_an_invalid_parent_is_not_collapsed():
    parent = _altered_parent(operator="OTHER-CO")
    child = _chained(parent["capsule_id"], "duplicates")
    codes = [f.code for f in verify_store([parent, child])[-1].findings]
    assert "chain_parent_invalid" in codes
    assert "duplicate_collapsed" not in codes


def test_a_duplicate_of_a_missing_parent_is_still_collapsed():
    child = _chained("2" * 64, "duplicates")
    codes = [f.code for f in verify_store([child])[0].findings]
    assert "chain_parent_missing" in codes
    assert "duplicate_collapsed" in codes


# ---- An unsigned producer selection (issue 367) ----------------------------


def _unsigned_selection():
    bundle = copy.deepcopy(STRICT["incomplete-producer-selected"]["bundle"])
    bundle["checkpoint"].pop("cose", None)
    return bundle


def test_an_unsigned_selection_is_incomplete():
    pytest.importorskip("cll.checkpoint")
    result = verify_bundle(_unsigned_selection(), strict=True)
    assert result.checkpoint.findings == ("checkpoint_signature_absent",)
    assert result.per_record_membership.findings == ("checkpoint_unverified",)
    assert result.verdict == "INCOMPLETE"


def test_a_null_checkpoint_cose_fails_the_strict_claim_as_malformed(monkeypatch):
    # A present null is not an absent signature (#950), with or without a
    # checkpoint verifier installed: the check runs before it is loaded.
    bundle = _unsigned_selection()
    bundle["checkpoint"]["cose"] = None
    with_cll = verify_bundle(bundle, strict=True)
    monkeypatch.setitem(sys.modules, "cll.checkpoint", None)
    without_cll = verify_bundle(bundle, strict=True)
    for result in (with_cll, without_cll):
        assert result.checkpoint.status == "fail"
        assert result.checkpoint.findings == ("checkpoint_signature_malformed",)
        assert result.verdict == "INVALID"


def test_an_unsigned_selection_with_a_broken_proof_is_invalid():
    pytest.importorskip("cll.checkpoint")
    bundle = _unsigned_selection()
    cid = bundle["records"][0]["capsule_id"]
    proof = bundle["completeness_certificate"]["memberships"][cid]["inclusion_proof"]
    name = next(n for n in ("witness", "peaks_left", "peaks_right") if proof[n])
    proof[name][0] = "0" * 64
    result = verify_bundle(bundle, strict=True)
    assert result.per_record_membership.status == "fail"
    assert f"membership_proof_invalid:{cid}" in result.per_record_membership.findings
    assert result.verdict == "INVALID"


# ---- A checkpoint in the draft -01 form (issue 1198) ------------------------

EARLIER = SHARED["earlier_form_checkpoint"]


def _claim(claim):
    return {"status": claim.status, "findings": list(claim.findings)}


def _named_read():
    checkpoint = pytest.importorskip("cll.checkpoint")
    if not hasattr(checkpoint, "verify_earlier_form_checkpoint_cose"):
        pytest.skip("this checkpointed-local-log reads the draft -01 form as current")


def _of(kind):
    return [c for c in EARLIER if c["kind"] == kind]


@pytest.mark.parametrize("case", _of("range"), ids=_by_id)
def test_a_draft_01_checkpoint_still_passes_and_is_labelled(case):
    _named_read()
    plain = verify_bundle(case["bundle"])
    strict = verify_bundle(case["bundle"], strict=True)
    assert _claim(plain.interval_coverage) == case["expect"]["interval_coverage"]
    assert _claim(plain.per_record_membership) == case["expect"]["per_record_membership"]
    assert _claim(strict.checkpoint) == case["expect"]["strict_checkpoint"]
    assert _claim(strict.witnesses) == case["expect"]["strict_witnesses"]
    assert strict.verdict != "INVALID"


@pytest.mark.parametrize("case", _of("empty"), ids=_by_id)
def test_a_draft_01_checkpoint_of_an_empty_history_is_labelled(case):
    _named_read()
    strict = verify_bundle(case["bundle"], strict=True)
    assert strict.verdict == case["expect"]["verdict"]
    assert _claim(strict.checkpoint) == case["expect"]["strict_checkpoint"]


@pytest.mark.parametrize("case", _of("parent"), ids=_by_id)
def test_a_draft_01_parent_log_checkpoint_is_labelled_on_the_witness_alone(case):
    _named_read()
    strict = verify_bundle(case["bundle"], strict=True)
    assert strict.verdict == case["expect"]["verdict"]
    assert _claim(strict.checkpoint) == case["expect"]["strict_checkpoint"]
    assert _claim(strict.parent_witness) == case["expect"]["parent_witness"]


@pytest.mark.parametrize("case", _of("composed"), ids=_by_id)
def test_joins_resting_on_a_draft_01_checkpoint_are_labelled(case):
    _named_read()
    result = verify_bundle(case["bundle"], composed_options=ComposedOptions(
        controller_bindings=case["controller_bindings"], binding_revocations=case["binding_revocations"]))
    composed = next(e for e in result.extensions if e.kind == "composed/v1").composed
    assert composed.status == case["expect"]["status"], composed.findings
    assert [m.history.anchor_checkpoint for m in composed.members if m.history] == case["expect"]["anchor_checkpoint"]
    assert [[j.result, j.findings] for j in composed.joins] == case["expect"]["joins"]


# The verdict of each case is exactly that of its twin, the same file with the
# checkpoint in the current form.
@pytest.mark.parametrize("case", EARLIER, ids=_by_id)
def test_a_draft_01_checkpoint_gives_the_verdict_of_its_current_form_twin(case):
    _named_read()
    ref = case["current_twin"]
    twin = json.loads((Path(__file__).parents[2] / "vectors" / ref["file"]).read_text(encoding="utf-8"))
    if "case" in ref:
        found = next(c for c in twin["cases"] if c["id"] == ref["case"])
        twin = found.get("bundle") or found["container"]
    else:
        twin = twin["bundle"]
    if ref.get("checkpoint_only"):
        twin = {**case["bundle"], "checkpoint": twin["checkpoint"]}
    expected = case["expect"]["verdict"]
    assert verify_bundle(case["bundle"], strict=True).verdict == expected
    assert verify_bundle(twin, strict=True).verdict == expected
