# SPDX-License-Identifier: BSD-3-Clause
"""Caller-supplied checkpoint keys through the Bundle producer and verifiers:
an ML-DSA checkpoint verifies only under its key (#883)."""
from __future__ import annotations

import base64
import copy
import hashlib
import inspect
import json
from pathlib import Path

import pytest

pytest.importorskip("cll.checkpoint.index")
cll_checkpoint = pytest.importorskip("cll.checkpoint")
if "trusted_keys" not in inspect.signature(cll_checkpoint.verify_checkpoint_cose_offline).parameters:
    pytest.skip("needs checkpointed-local-log>=0.12.0", allow_module_level=True)
mldsa = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")
import cbor2  # noqa: E402
from cll.checkpoint import (  # noqa: E402
    CheckpointRecord,
    MemoryNodeStore,
    add_leaf,
    checkpoint_to_cose,
    core,
    leaf_hash,
    peaks,
    root_from_peaks,
)
from cll.checkpoint.runner import Ed25519CheckpointSigner  # noqa: E402
from cll.checkpoint.sigprofile import TrustedKey  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from test_bundle_producer import LOG_ID, TIMESTAMP, Records, capsule, make_log  # noqa: E402

from agent_action_capsule import cosekey  # noqa: E402
from agent_action_capsule.bundle import (  # noqa: E402
    BundleBuildError,
    build_evidence_bundle,
    record_logged_under_checkpoint,
    verify_bundle,
)
from agent_action_capsule.canonical import jcs  # noqa: E402
from agent_action_capsule.composed import ComposedOptions, composed_digest, verify_composed  # noqa: E402
from agent_action_capsule.parent_witness import leaf, node, verify_parent_log_witness  # noqa: E402

ALGS = {-49: mldsa.MLDSA65PrivateKey, -50: mldsa.MLDSA87PrivateKey}
# CLL's own signer: a checkpoint verified under trusted keys needs the canonical
# protected header it writes.
ED25519_SIGNER = Ed25519CheckpointSigner(Ed25519PrivateKey.generate())
ED25519 = TrustedKey(LOG_ID, -8, bytes.fromhex(ED25519_SIGNER.key_id))


class MLDSASigner:
    def __init__(self, alg: int = -49) -> None:
        if not cosekey.mldsa_available(alg):
            pytest.skip("no ML-DSA backend")
        self.alg = alg
        self._private = ALGS[alg].generate()
        self.public_key = self._private.public_key().public_bytes_raw()
        self.key_id = self.trusted().key_id().hex()

    def trusted(self, log_id: str = LOG_ID) -> TrustedKey:
        return TrustedKey(log_id, self.alg, self.public_key)

    def sign_cose_statement(self, payload, *, content_type, issuer, subject, extra_cwt_claims=None):
        header = {1: self.alg, 3: content_type, 4: bytes.fromhex(self.key_id), 15: {1: issuer, 2: subject}}
        protected = cbor2.dumps(header, canonical=True)
        signature = self._private.sign(cbor2.dumps(["Signature1", protected, b"", payload], canonical=True))
        return cbor2.dumps(cbor2.CBORTag(18, [protected, {}, payload, signature]), canonical=True)


def _source(signer, *, signed: bool = True):
    records = Records()
    a = capsule("a")
    b = capsule("b", parent=a["capsule_id"])
    for record in (a, b):
        records.put(record, signed=signed)
    return make_log([a["capsule_id"], b["capsule_id"]], records, signer=signer), b["capsule_id"]


def _build(signer, *, interval_from: int | None = 1, **kwargs):
    source, root = _source(signer)
    return build_evidence_bundle(source, root=root, interval_from=interval_from, **kwargs)


def _checkpoint_status(bundle, keys) -> str:
    return verify_bundle(bundle, strict=True, checkpoint_keys=keys).checkpoint.status


@pytest.mark.parametrize("alg", list(ALGS))
@pytest.mark.parametrize("interval_from", [1, None])
def test_an_ml_dsa_checkpoint_builds_and_verifies_only_with_its_key(alg, interval_from):
    signer = MLDSASigner(alg)
    with pytest.raises(BundleBuildError, match="checkpoint does not verify"):
        _build(signer, interval_from=interval_from)
    keys = [signer.trusted()]
    bundle = _build(signer, interval_from=interval_from, checkpoint_keys=keys)

    strict = verify_bundle(bundle, strict=True, checkpoint_keys=keys)
    assert strict.verdict != "INVALID"
    assert (strict.checkpoint.status, strict.per_record_membership.status) == ("pass", "pass")
    plain = verify_bundle(bundle, checkpoint_keys=keys)
    assert plain.per_record_membership.status == "pass"
    assert "checkpoint_unverified" not in plain.per_record_membership.findings

    without = verify_bundle(bundle, strict=True)
    assert (without.verdict, without.checkpoint.findings) == ("INCOMPLETE", ("checkpoint_unverified",))
    assert verify_bundle(bundle).per_record_membership.findings == ("checkpoint_unverified",)


def test_a_given_key_list_is_the_whole_trust():
    mine, theirs = MLDSASigner(), MLDSASigner()
    ed25519 = _build(ED25519_SIGNER)
    assert _checkpoint_status(ed25519, None) == "pass"
    assert _checkpoint_status(ed25519, [ED25519]) == "pass"
    assert _checkpoint_status(ed25519, [mine.trusted(), ED25519]) == "pass"
    for keys in ([], [mine.trusted()], [TrustedKey("log:other", -8, ED25519.public_key)]):
        assert _checkpoint_status(ed25519, keys) == "withheld", keys

    bundle = _build(mine, checkpoint_keys=[mine.trusted()])
    for keys in ([], [theirs.trusted()], [mine.trusted("log:other")]):
        assert _checkpoint_status(bundle, keys) == "withheld", keys
    # The keys on composed_options apply when the argument is not given.
    options = ComposedOptions(checkpoint_keys=[mine.trusted()])
    assert verify_bundle(bundle, strict=True, composed_options=options).checkpoint.status == "pass"


def test_without_keys_cll_is_called_as_before(monkeypatch):
    bundle = _build(None)
    real = cll_checkpoint.verify_checkpoint_cose_offline
    calls = []

    def recorded(cose_bytes, **kwargs):
        calls.append(kwargs)
        return real(cose_bytes, **kwargs)

    monkeypatch.setattr(cll_checkpoint, "verify_checkpoint_cose_offline", recorded)
    verify_bundle(bundle, strict=True)
    verify_bundle(bundle)
    assert calls and all(kwargs == {} for kwargs in calls)


def test_a_cll_without_trusted_keys_refuses_them_and_still_verifies_ed25519(monkeypatch):
    bundle = _build(None)
    source, root = _source(None)
    real = cll_checkpoint.verify_checkpoint_cose_offline
    monkeypatch.setattr(cll_checkpoint, "verify_checkpoint_cose_offline", lambda cose_bytes: real(cose_bytes))
    assert _checkpoint_status(bundle, None) == "pass"
    with pytest.raises(ValueError, match=r"0\.12\.0"):
        verify_bundle(bundle, checkpoint_keys=[ED25519])
    with pytest.raises(ValueError, match=r"0\.12\.0"):
        verify_composed({}, ComposedOptions(checkpoint_keys=[ED25519]))
    with pytest.raises(ValueError, match=r"0\.12\.0"):
        record_logged_under_checkpoint(bundle, bundle["root"], [ED25519])
    with pytest.raises(BundleBuildError, match=r"0\.12\.0"):
        build_evidence_bundle(source, root=root, interval_from=1, checkpoint_keys=[ED25519])


def _empty_history(signer) -> dict:
    source, root = _source(signer)
    records = build_evidence_bundle(source, root=root, interval_from=1, checkpoint_keys=[signer.trusted()])
    cose = bytes(source.checkpoint())
    claims = cll_checkpoint.verify_checkpoint_cose_offline(cose, trusted_keys=[signer.trusted()]).decoded
    return {
        "bundle_kind": records["bundle_kind"], "bundle_version": "2",
        "records": [],
        "completeness": {"records_mode": "complete", "payloads_mode": "none"},
        "checkpoint": {
            "cose": base64.urlsafe_b64encode(cose).rstrip(b"=").decode(),
            "log_id": claims.log_id, "mmr_size": claims.mmr_size, "root": claims.root,
        },
    }


def test_composed_members_and_joins_use_the_keys():
    """A member Bundle, the join side its unsigned root record takes from the
    checkpoint, and an empty-history member's side all verify under the keys."""
    signer = MLDSASigner()
    keys = [signer.trusted()]
    source, root = _source(signer, signed=False)
    records = build_evidence_bundle(source, root=root, interval_from=1, checkpoint_keys=keys)
    empty = _empty_history(signer)
    assert verify_bundle(empty, strict=True, checkpoint_keys=keys).history["since"] == TIMESTAMP
    assert verify_bundle(empty, strict=True).history["since"] is None

    def member(name: str, body: dict) -> dict:
        return {
            "id": name, "observer": "obs", "outcome": "artifact", "bundle": body,
            "request_digest": hashlib.sha256(name.encode()).hexdigest(),
            "digest": hashlib.sha256(jcs(body)).hexdigest(),
        }

    block = {
        "observers": [{"id": "obs", "role": "responder", "custody_domain": "a.example"}],
        "members": [member("a", records), member("b", empty)],
        "joins": [{"members": ["a", "b"], "basis": "same_key", "state": "one_sided"}],
        "composed_digest": "0" * 64,
    }
    block["composed_digest"] = composed_digest(block)

    got = verify_composed(block, ComposedOptions(checkpoint_keys=keys))
    assert got.members[0].bundle.per_record_membership.status == "pass"
    (join,) = got.joins
    assert (join.derived, [s.source for s in join.key_sources]) == ("one_sided", ["log_checkpoint"] * 2)
    (join,) = verify_composed(block).joins
    assert (join.result, [s.source for s in join.key_sources]) == ("not_derivable", ["none"] * 2)


def _signed_log(values: list[bytes], signer, log_id: str):
    store = MemoryNodeStore()
    for value in values:
        add_leaf(store, leaf_hash(value))
    size = store.size()
    peak_hashes = [store.node(p) for p in peaks(size)]
    fields = {
        "log_id": log_id, "mmr_size": size, "root": root_from_peaks(peak_hashes).hex(), "prev_size": 0,
        "prev_root": "", "key_id": signer.key_id, "timestamp": TIMESTAMP,
    }
    cp = CheckpointRecord(v=1, kind="mmr_checkpoint", signature="", **fields)
    return fields, checkpoint_to_cose(cp, signer, peak_hashes), store


def test_parent_log_checkpoint_needs_the_key_bound_to_its_log():
    signer = MLDSASigner()
    signed, cose, _ = _signed_log([b"\x01" * 32], signer, LOG_ID)
    sibling = hashlib.sha256(b"sibling").digest()
    entry = node(leaf(LOG_ID, signed["mmr_size"], cose, "salt"), sibling)
    parent, parent_cose, store = _signed_log([entry], signer, "log:parent")
    proof = core.inclusion_proof(store, 0, parent["mmr_size"])
    block = {
        "log_id": LOG_ID, "size": signed["mmr_size"], "salt": "salt", "index": 0, "path": [sibling.hex()],
        "parent": {
            "log_id": "log:parent",
            "checkpoint": {"cose": base64.urlsafe_b64encode(parent_cose).rstrip(b"=").decode()},
            "entry_index": 0,
            "inclusion_proof": {
                "v": proof.v, "kind": proof.kind, "size": proof.size, "leaf_index": proof.leaf_index,
                "witness": list(proof.witness),
                "peaks_left": list(proof.peaks_left), "peaks_right": list(proof.peaks_right),
            },
        },
    }
    both = [signer.trusted(), signer.trusted("log:parent")]
    result = verify_parent_log_witness(block, signed, cose, checkpoint_keys=both)
    assert not any("signature_invalid" in f or "inclusion" in f for f in result.findings), result
    child_only = verify_parent_log_witness(block, signed, cose, checkpoint_keys=[signer.trusted()])
    assert (child_only.status, child_only.findings) == ("withheld", ("checkpoint_unverified",))


def _consistency(store, old_size: int, new_size: int) -> dict:
    proof = core.consistency_proof(store, old_size, new_size)
    return {
        "v": proof.v, "kind": proof.kind, "old_size": proof.size_a, "new_size": proof.size_b,
        "old_peaks": list(proof.old_peaks), "witness": [list(path) for path in proof.witness],
        "new_peaks": list(proof.new_peaks),
    }


def test_verify_bundle_passes_the_keys_to_the_earlier_and_parent_checkpoints():
    signer = MLDSASigner()
    source, root = _source(signer)
    keys = [signer.trusted(), signer.trusted("log:parent")]
    bundle = build_evidence_bundle(source, root=root, interval_from=1, checkpoint_keys=keys)
    values = [bytes.fromhex(record["capsule_id"]) for record in bundle["records"]]
    values.sort(key=lambda value: bundle["completeness_certificate"]["memberships"][value.hex()]["log_coordinates"]["seq"])
    _, _, whole = _signed_log(values, signer, LOG_ID)
    earlier, earlier_cose, _ = _signed_log(values[:1], signer, LOG_ID)
    sibling = hashlib.sha256(b"sibling").digest()
    entry = node(leaf(LOG_ID, earlier["mmr_size"], earlier_cose, "salt"), sibling)
    parent, parent_cose, store = _signed_log([entry], signer, "log:parent")
    proof = core.inclusion_proof(store, 0, parent["mmr_size"])
    b64u = lambda octets: base64.urlsafe_b64encode(octets).rstrip(b"=").decode()  # noqa: E731
    bundle["extensions"] = {"parent-log-witness/v1": {
        "log_id": LOG_ID, "size": earlier["mmr_size"], "salt": "salt", "index": 0, "path": [sibling.hex()],
        "earlier": {
            "checkpoint": {"cose": b64u(earlier_cose)},
            "consistency_proof": _consistency(whole, earlier["mmr_size"], bundle["checkpoint"]["mmr_size"]),
        },
        "parent": {
            "log_id": "log:parent", "checkpoint": {"cose": b64u(parent_cose)}, "entry_index": 0,
            "inclusion_proof": {
                "v": proof.v, "kind": proof.kind, "size": proof.size, "leaf_index": proof.leaf_index,
                "witness": list(proof.witness), "peaks_left": list(proof.peaks_left),
                "peaks_right": list(proof.peaks_right),
            },
        },
    }}
    result = verify_bundle(bundle, strict=True, checkpoint_keys=keys).parent_witness
    # Every link holds; the parent checkpoint carries no receipt.
    assert (result.status, result.findings) == ("withheld", ("witness_receipt_absent",)), result
    child_only = verify_bundle(bundle, strict=True, checkpoint_keys=[signer.trusted()]).parent_witness
    assert (child_only.status, child_only.findings) == ("withheld", ("checkpoint_unverified",))


CASES = json.loads(
    (Path(__file__).parents[2] / "vectors" / "bundle" / "strict" / "vectors.json").read_text(encoding="utf-8")
)["checkpoint_outcomes"]


def _claim(result) -> dict:
    return {"status": result.status, "findings": list(result.findings)}


def _case_keys(names):
    if names is None:
        return None
    return [
        TrustedKey(key["log_id"], key["alg"], bytes.fromhex(key["public_key_hex"]))
        for key in (CASES["keys"][name] for name in names)
    ]


@pytest.mark.parametrize("case", CASES["cases"], ids=[c["id"] for c in CASES["cases"]])
def test_checkpoint_outcome_cases(case):
    if case.get("needs_ml_dsa") and not cosekey.mldsa_available(-49):
        pytest.skip("no ML-DSA backend")
    keys = _case_keys(case["checkpoint_keys"])
    expect = case["expect"]
    strict = verify_bundle(case["bundle"], strict=True, checkpoint_keys=keys)
    got = {"verdict": strict.verdict}
    for name in ("checkpoint", "interval_coverage", "per_record_membership"):
        got[name] = _claim(getattr(strict, name))
    if "plain" in expect:
        plain = verify_bundle(case["bundle"], checkpoint_keys=keys)
        got["plain"] = {name: _claim(getattr(plain, name)) for name in expect["plain"]}
    if "parent_witness" in expect:
        got["parent_witness"] = _claim(strict.parent_witness)
    assert got == expect


@pytest.mark.parametrize("theirs", [None, json.loads("1e400")], ids=["against-null", "on-both-sides"])
def test_a_log_id_no_json_double_holds_is_a_mismatch(theirs):
    case = next(c for c in CASES["cases"] if c["id"] == "eddsa-empty-key-list")
    bundle = copy.deepcopy(case["bundle"])
    bundle["checkpoint"]["log_id"] = json.loads("1e400")
    bundle["completeness_certificate"]["log_id"] = theirs
    strict = verify_bundle(bundle, strict=True, checkpoint_keys=[])
    assert strict.checkpoint.findings == ("checkpoint_field_mismatch:log_id",)


def test_a_log_id_with_its_own_equality_cannot_match():
    class MatchesAnything:
        def __eq__(self, other):
            return True

    case = next(c for c in CASES["cases"] if c["id"] == "eddsa-empty-key-list")
    bundle = copy.deepcopy(case["bundle"])
    bundle["completeness_certificate"]["log_id"] = MatchesAnything()
    strict = verify_bundle(bundle, strict=True, checkpoint_keys=[])
    assert strict.checkpoint.findings == ("checkpoint_field_mismatch:log_id",)


def test_a_covering_key_this_runtime_cannot_check_is_unavailable(monkeypatch):
    from cryptography.exceptions import UnsupportedAlgorithm

    signer = MLDSASigner()
    keys = [signer.trusted()]
    bundle = _build(signer, checkpoint_keys=keys)

    class Refused:
        ok = False
        decoded = None

    def no_backend(*args, **kwargs):
        raise UnsupportedAlgorithm("no ML-DSA")

    monkeypatch.setattr(cll_checkpoint, "verify_checkpoint_cose_offline", lambda *a, **k: Refused())
    monkeypatch.setattr(cll_checkpoint, "checkpoint_outcome", no_backend)
    # The signature probe above reads the real function's parameters.
    monkeypatch.setattr("agent_action_capsule.bundle._checkpoint_keys", lambda k: None if k is None else tuple(k))
    strict = verify_bundle(bundle, strict=True, checkpoint_keys=keys)
    assert (strict.verdict, strict.checkpoint.findings) == ("INCOMPLETE", ("checkpoint_verifier_unavailable",))
    assert verify_bundle(bundle, checkpoint_keys=keys).per_record_membership.findings == ("checkpoint_unverified",)


def test_a_cll_without_the_claims_of_an_order_only_statement_refuses_to_read_it(monkeypatch):
    # An older CLL would name only the order, even for a changed root.
    case = next(c for c in CASES["cases"] if c["id"] == "eddsa-claims-out-of-order-root-changed")
    monkeypatch.delattr(cll_checkpoint, "checkpoint_outcome_detail")
    with pytest.raises(ValueError, match="checkpoint_outcome_detail"):
        verify_bundle(case["bundle"], strict=True)


def test_a_cll_that_cannot_say_why_still_fails_a_refused_checkpoint(monkeypatch):
    bundle = _build(ED25519_SIGNER)
    monkeypatch.delattr(cll_checkpoint, "checkpoint_outcome")
    strict = verify_bundle(bundle, strict=True, checkpoint_keys=[])
    assert (strict.verdict, strict.checkpoint.findings) == ("INVALID", ("checkpoint_signature_invalid",))


def test_a_strict_only_failure_reads_invalid():
    """Python has no page gate (#913): the one answer a caller accepts on is the
    strict verdict, which fails for a parent-log witness that does not name the
    checkpoint."""
    path = Path(__file__).resolve().parents[2] / "vectors" / "bundle" / "parent-log-witness" / "vectors.json"
    cases = json.loads(path.read_text())["cases"]
    bundle = next(c for c in cases if c["id"] == "neg-leaf-size")["bundle"]
    result = verify_bundle(bundle, strict=True)
    assert (result.verdict, result.ok) == ("INVALID", False)
