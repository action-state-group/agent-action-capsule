# SPDX-License-Identifier: BSD-3-Clause
"""A checkpoint that states a later form's content type under a signature that
holds was not read: what rests on it is withheld and labelled
``checkpoint_later_form``. Everything that does not need its contents is still
checked, and can still fail."""
from __future__ import annotations

import base64
import copy
import json
from pathlib import Path

import pytest

cbor2 = pytest.importorskip("cbor2")
cll_checkpoint = pytest.importorskip("cll.checkpoint")
if not hasattr(cll_checkpoint, "checkpoint_outcome"):
    pytest.skip("needs a checkpointed-local-log with checkpoint_outcome", allow_module_level=True)
from cll.checkpoint.sigprofile import TrustedKey  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from agent_action_capsule.bundle import bundle_digest, verify_bundle  # noqa: E402
from agent_action_capsule.composed import composed_digest  # noqa: E402

VECTORS = Path(__file__).resolve().parents[2] / "vectors" / "bundle"
STRICT = json.loads((VECTORS / "strict" / "vectors.json").read_text())
BATCH = json.loads((VECTORS / "verifier-batch" / "vectors.json").read_text())["earlier_form_checkpoint"]
SIGNER = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
PUBLIC = SIGNER.public_key().public_bytes_raw()
V2 = "application/cll-checkpoint-v2"
TODAY = "application/cll-checkpoint+cbor"
LATER = ("checkpoint_later_form",)
WITHHELD = ("withheld", ("checkpoint_unverified", "checkpoint_later_form"))


def _resign(checkpoint: dict, *, content_type: str = V2, payload=None, alter: bool = False) -> None:
    """Sign ``checkpoint``'s statement again, under this test's key."""
    encoded, checkpoint["key_id"] = checkpoint["cose"], PUBLIC.hex()
    protected, unprotected, claims, _ = cbor2.loads(
        base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
    ).value
    header = {**cbor2.loads(protected), 1: -8, 3: content_type, 4: PUBLIC}
    # The draft -01 cases name another subject; a trusted key is for one log.
    header[15] = {1: header[15][1], 2: header[15][1]}
    protected = cbor2.dumps(header, canonical=True)
    claims = claims if payload is None else payload(claims)
    signature = SIGNER.sign(cbor2.dumps(["Signature1", protected, b"", claims]))
    if alter:
        signature = bytes([signature[0] ^ 1]) + signature[1:]
    statement = cbor2.dumps(cbor2.CBORTag(18, [protected, unprotected, claims, signature]))
    checkpoint["cose"] = base64.urlsafe_b64encode(statement).rstrip(b"=").decode()


def _case(name: str) -> dict:
    return copy.deepcopy(next(c["bundle"] for c in STRICT["checkpoint_outcomes"]["cases"] if c["id"] == name))


def _batch(name: str) -> dict:
    return copy.deepcopy(next(c for c in BATCH if c["id"] == name))


def _keys(*log_ids: str) -> list:
    return [TrustedKey(log_id, -8, PUBLIC) for log_id in log_ids]


def _knows_later_forms() -> bool:
    bundle = _case("eddsa-covering-key")
    _resign(bundle["checkpoint"])
    cose = bundle["checkpoint"]["cose"]
    return (
        cll_checkpoint.checkpoint_outcome(
            base64.urlsafe_b64decode(cose + "=" * (-len(cose) % 4)), trusted_keys=_keys("log:strict-vectors")
        )
        == "later-form"
    )


# A released checkpointed-local-log without the outcome calls it malformed.
later = pytest.mark.skipif(not _knows_later_forms(), reason="this checkpointed-local-log does not name later forms")

KEYS = _keys("log:strict-vectors")


def _claim(claim) -> tuple:
    return claim.status, claim.findings


@later
@pytest.mark.parametrize("payload", [None, lambda _: b"\x00", lambda _: cbor2.dumps({"form": 2})])
def test_a_later_form_is_withheld_with_its_own_finding(payload):
    bundle = _case("eddsa-covering-key")
    _resign(bundle["checkpoint"], payload=payload)
    plain = verify_bundle(bundle, checkpoint_keys=KEYS)
    assert (_claim(plain.interval_coverage), _claim(plain.per_record_membership)) == (WITHHELD, WITHHELD)
    strict = verify_bundle(bundle, strict=True, checkpoint_keys=KEYS)
    assert strict.verdict == "INCOMPLETE"
    assert _claim(strict.checkpoint) == ("withheld", LATER)
    assert (_claim(strict.interval_coverage), _claim(strict.per_record_membership)) == (WITHHELD, WITHHELD)
    assert _claim(strict.witnesses) == ("withheld", ("witness_receipt_absent",))


@later
def test_receipts_are_withheld_unless_one_is_no_receipt_at_all():
    bundle = _case("eddsa-covering-key")
    _resign(bundle["checkpoint"])
    receipt = {"ts_url": "https://witness.example", "entry_hash": "00", "receipt_b64": "AA==", "leaf_index": 0, "tree_size": 1}
    bundle["checkpoint"]["witnesses"] = [receipt]
    result = verify_bundle(bundle, strict=True, checkpoint_keys=KEYS)
    assert (result.verdict, _claim(result.witnesses)) == ("INCOMPLETE", WITHHELD)
    bundle["checkpoint"]["witnesses"] = [receipt, {"ts_url": "https://witness.example"}]
    result = verify_bundle(bundle, strict=True, checkpoint_keys=KEYS)
    assert (result.verdict, _claim(result.witnesses)) == ("INVALID", ("fail", ("witness_receipt_malformed:1",)))


@later
def test_a_producer_selection_keeps_its_own_note():
    bundle = _case("selected-ml-dsa-no-key")
    _resign(bundle["checkpoint"])
    for mode in (False, True):
        result = verify_bundle(bundle, strict=mode, checkpoint_keys=KEYS)
        assert _claim(result.interval_coverage) == (
            "withheld",
            ("selection_not_checkable", "checkpoint_unverified", "checkpoint_later_form"),
        )
        assert _claim(result.per_record_membership) == WITHHELD


@later
def test_what_does_not_need_its_contents_can_still_fail():
    changed = _case("eddsa-covering-key")
    _resign(changed["checkpoint"])
    changed["records"][0]["action_type"] = "changed"
    result = verify_bundle(changed, strict=True, checkpoint_keys=KEYS)
    assert (result.verdict, result.record_identity.status) == ("INVALID", "fail")

    proof = _case("ml-dsa-no-key-bad-proof")
    _resign(proof["checkpoint"])
    result = verify_bundle(proof, strict=True, checkpoint_keys=KEYS)
    assert result.verdict == "INVALID"
    assert "fail" in (result.interval_coverage.status, result.per_record_membership.status)
    for claim in (result.interval_coverage, result.per_record_membership):
        assert claim.status != "fail" or "checkpoint_later_form" not in claim.findings

    for edit, finding in (
        (lambda c: c.pop("root"), "checkpoint_field_missing:root"),
        (lambda c: c.update(log_id="log:other"), "checkpoint_field_mismatch:log_id"),
    ):
        copies = _case("eddsa-covering-key")
        _resign(copies["checkpoint"])
        edit(copies["checkpoint"])
        result = verify_bundle(copies, strict=True, checkpoint_keys=KEYS)
        assert (result.verdict, _claim(result.checkpoint)) == ("INVALID", ("fail", (finding,)))


def test_an_altered_later_form_fails():
    bundle = _case("eddsa-covering-key")
    _resign(bundle["checkpoint"], alter=True)
    result = verify_bundle(bundle, strict=True, checkpoint_keys=KEYS)
    assert (result.verdict, result.checkpoint.status) == ("INVALID", "fail")


@later
@pytest.mark.parametrize("keys", [None, [], _keys("log:other")])
def test_without_a_key_for_the_log_it_is_only_unverified(keys):
    bundle = _case("eddsa-covering-key")
    _resign(bundle["checkpoint"])
    result = verify_bundle(bundle, strict=True, checkpoint_keys=keys)
    assert (result.verdict, _claim(result.checkpoint)) == ("INCOMPLETE", ("withheld", ("checkpoint_unverified",)))
    assert _claim(result.interval_coverage) == ("withheld", ("checkpoint_unverified",))


def _commitment(value):
    def edit(payload):
        claims = cbor2.loads(payload)
        if value is None:
            del claims["commitment"]
        else:
            claims["commitment"] = value
        return cbor2.dumps(claims, canonical=True)

    return edit


@pytest.mark.parametrize(
    "edit",
    [
        {"content_type": "application/cll-checkpoint-V2"},
        {"content_type": "application/cll-checkpoint-v02"},
        {"content_type": "application/cll-checkpoint-v1"},
        {"content_type": "application/cll-checkpoint-v2+cbor"},
        {"content_type": "application/cll-checkpoint+cbor", "payload": _commitment("text")},
        {"content_type": "application/cll-checkpoint+cbor", "payload": _commitment(bytes(31))},
        {"content_type": "application/cll-checkpoint+cbor", "payload": _commitment(None)},
    ],
)
def test_what_is_not_marked_as_a_later_form_still_fails(edit):
    bundle = _case("eddsa-covering-key")
    _resign(bundle["checkpoint"], **edit)
    result = verify_bundle(bundle, strict=True, checkpoint_keys=KEYS)
    assert (result.verdict, _claim(result.checkpoint)) == ("INVALID", ("fail", ("checkpoint_signature_malformed",)))


def test_todays_form_signed_the_same_way_still_passes():
    bundle = _case("eddsa-covering-key")
    _resign(bundle["checkpoint"], content_type="application/cll-checkpoint+cbor")
    result = verify_bundle(bundle, strict=True, checkpoint_keys=KEYS)
    assert (_claim(result.checkpoint), _claim(result.interval_coverage)) == (("pass", ()), ("pass", ()))


@later
def test_an_empty_history_is_labelled_on_its_checkpoint_alone():
    bundle = _batch("earlier-form-empty-history")["bundle"]
    _resign(bundle["checkpoint"])
    result = verify_bundle(bundle, strict=True, checkpoint_keys=_keys(bundle["checkpoint"]["log_id"]))
    assert (result.verdict, _claim(result.checkpoint)) == ("INCOMPLETE", ("withheld", LATER))
    assert _claim(result.interval_coverage) == ("withheld", ("no_records",))


@later
@pytest.mark.parametrize("part", ["checkpoint", "parent", "earlier"])
def test_the_parent_log_witness_is_labelled(part):
    bundle = _case("parent-witness-earlier-uncovered" if part == "earlier" else "parent-witness-covered")
    block = bundle["extensions"]["parent-log-witness/v1"]
    parts = {"checkpoint": bundle, **{name: block[name] for name in ("parent", "earlier") if name in block}}
    # One key signs them all: another signer is a failure of its own.
    for name, stated in parts.items():
        _resign(stated["checkpoint"], content_type=V2 if name == part else TODAY)
    keys = _keys("log:strict-vectors", "log:parent")
    if part != "parent":
        # The leaf commits to this checkpoint's octets, so a statement signed
        # again is not the one the parent log holds: that still fails, and a
        # failed result is not labelled.
        failed = verify_bundle(bundle, strict=True, checkpoint_keys=keys).parent_witness
        assert _claim(failed) == ("fail", ("parent_witness_entry_not_included",))
        # Without the parent log's key that entry is not checked.
        keys = keys[:1]
    result = verify_bundle(bundle, strict=True, checkpoint_keys=keys)
    assert (result.verdict, _claim(result.parent_witness)) == ("INCOMPLETE", WITHHELD)
    assert {e.status for e in result.extensions} == {"withheld"}


@later
@pytest.mark.parametrize("plain", [False, True])
def test_its_signed_log_and_key_are_compared(plain):
    """The signed header of a later form names its log and key, so a stated copy
    that differs is wrong whatever the payload holds."""
    bundle = _case("eddsa-covering-key")
    _resign(bundle["checkpoint"])
    bundle["checkpoint"]["log_id"] = bundle["completeness_certificate"]["log_id"] = "log:other"
    if plain:
        result = verify_bundle(bundle, checkpoint_keys=KEYS)
        assert _claim(result.interval_coverage) == ("fail", ("checkpoint_authentication_invalid",))
        return
    result = verify_bundle(bundle, strict=True, checkpoint_keys=KEYS)
    assert (result.verdict, _claim(result.checkpoint)) == ("INVALID", ("fail", ("checkpoint_field_mismatch:log_id",)))
    bundle = _case("eddsa-covering-key")
    _resign(bundle["checkpoint"])
    bundle["checkpoint"]["key_id"] = "00" * 32
    result = verify_bundle(bundle, strict=True, checkpoint_keys=KEYS)
    assert (result.verdict, _claim(result.checkpoint)) == ("INVALID", ("fail", ("checkpoint_field_mismatch:key_id",)))


@later
@pytest.mark.parametrize(
    "case, part, log_id, finding",
    [
        ("parent-witness-covered", "parent", None, "parent_witness_parent_signer_differs"),
        ("parent-witness-covered", "checkpoint", None, "parent_witness_parent_signer_differs"),
        ("parent-witness-earlier-uncovered", "earlier", None, "parent_witness_earlier_checkpoint_not_this_log"),
        ("parent-witness-covered", "parent", "log:other", "parent_witness_parent_log_id_mismatch"),
        ("parent-witness-covered", "block", "log:other", "parent_witness_leaf_does_not_name_this_checkpoint"),
    ],
)
def test_the_parent_block_compares_its_signed_log_and_key(case, part, log_id, finding):
    bundle = _case(case)
    block = bundle["extensions"]["parent-log-witness/v1"]
    if log_id is None:
        # The others keep the key the shared case signed them with.
        _resign((bundle if part == "checkpoint" else block[part])["checkpoint"])
    else:
        for stated in (bundle, block["parent"]):
            _resign(stated["checkpoint"])
        (block if part == "block" else block[part])["log_id"] = log_id
    shared = STRICT["checkpoint_outcomes"]["keys"]
    keys = [
        TrustedKey(shared[name]["log_id"], -8, bytes.fromhex(shared[name]["public_key_hex"]))
        for name in ("eddsa", "eddsa-for-the-parent-log")
    ]
    result = verify_bundle(bundle, strict=True, checkpoint_keys=[*keys, *_keys("log:strict-vectors", "log:parent")])
    assert (result.verdict, _claim(result.parent_witness)) == ("INVALID", ("fail", (finding,)))


@later
@pytest.mark.parametrize(
    "edit, finding",
    [
        (None, "parent_witness_malformed"),
        (lambda b: b.update(path="no list"), "parent_witness_path_malformed"),
        (lambda b: b.update(salt=""), "parent_witness_leaf_malformed"),
        (lambda b: b["parent"].update(checkpoint={"cose": "AA"}), "parent_witness_parent_checkpoint_malformed"),
        (lambda b: _resign(b["parent"]["checkpoint"], alter=True), "parent_witness_parent_checkpoint_signature_invalid"),
        (lambda b: b["parent"].update(entry_index=True), "parent_witness_entry_not_included"),
    ],
)
def test_the_parent_block_can_still_fail_under_a_later_form(edit, finding):
    bundle = _case("parent-witness-covered")
    _resign(bundle["checkpoint"])
    if edit is None:
        bundle["extensions"]["parent-log-witness/v1"] = []
    else:
        edit(bundle["extensions"]["parent-log-witness/v1"])
    result = verify_bundle(bundle, strict=True, checkpoint_keys=_keys("log:strict-vectors", "log:parent"))
    assert (result.verdict, _claim(result.parent_witness)) == ("INVALID", ("fail", (finding,)))


@later
@pytest.mark.parametrize("own", [False, True])
def test_an_entry_that_is_no_receipt_fails_under_a_later_parent_checkpoint(own):
    bundle = _case("parent-witness-covered")
    parent = bundle["extensions"]["parent-log-witness/v1"]["parent"]
    parent["witnesses"] = [{"ts_url": "https://witness.example"}]
    shared = STRICT["checkpoint_outcomes"]["keys"]["eddsa"]
    keys = [TrustedKey(shared["log_id"], -8, bytes.fromhex(shared["public_key_hex"])), *_keys("log:strict-vectors")]
    # A parent checkpoint that is only not covered by a key is left as it is today.
    result = verify_bundle(bundle, strict=True, checkpoint_keys=keys)
    assert _claim(result.parent_witness) == ("withheld", ("checkpoint_unverified",))
    _resign(parent["checkpoint"])
    _resign(bundle["checkpoint"], content_type=V2 if own else TODAY)
    result = verify_bundle(bundle, strict=True, checkpoint_keys=[*keys, *_keys("log:parent")])
    assert (result.verdict, _claim(result.parent_witness)) == ("INVALID", ("fail", ("witness_receipt_malformed:0",)))


@later
def test_a_join_whose_key_would_come_from_it_is_labelled():
    case = _batch("earlier-form-key-from-checkpoint")
    block = case["bundle"]["extensions"]["composed/v1"]
    member = next(m for m in block["members"] if "signature" not in m["bundle"]["records"][0])
    checkpoint = member["bundle"]["checkpoint"]
    others = [m["bundle"]["checkpoint"]["log_id"] for m in block["members"]]
    _resign(checkpoint)
    member["digest"] = bundle_digest(member["bundle"])
    block["composed_digest"] = composed_digest(block)
    result = verify_bundle(case["bundle"], checkpoint_keys=_keys(*others))
    composed = next(e.composed for e in result.extensions if e.composed is not None)
    assert composed.status == "withheld", composed.findings
    assert [(j.result, j.findings) for j in composed.joins] == [("not_derivable", ["checkpoint_later_form"])]
