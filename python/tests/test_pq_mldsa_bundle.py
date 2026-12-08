# SPDX-License-Identifier: BSD-3-Clause
"""ML-DSA records through the Bundle and composed/v1 verifiers, with
caller-supplied candidate keys (bundle -04; vectors/pq-mldsa/same-key)."""
from __future__ import annotations

import copy
import json
from pathlib import Path

import cbor2
import pytest

from agent_action_capsule import cosekey
from agent_action_capsule.bundle import verify_bundle
from agent_action_capsule.composed import ComposedOptions, composed_digest, verify_composed
from agent_action_capsule.producer_envelope import _record_capsule_id

VECTORS = Path(__file__).resolve().parents[2] / "vectors"
CORPUS = json.loads((VECTORS / "pq-mldsa/same-key/vectors.json").read_text(encoding="utf-8"))
CASES = {case["id"]: case for case in CORPUS["cases"]}
AGREE = "same-key-sha256-sha384-agree"


def _keys(case: dict) -> list[cosekey.Key]:
    return [cosekey.parse(bytes.fromhex(encoded)) for encoded in case["keys"]]


def _bodies(case: dict) -> list[dict]:
    return [copy.deepcopy(member["bundle"]) for member in case["composed"]["members"]]


def _join(result) -> tuple:
    (join,) = result.joins
    return join.derived, join.result, [(s.member, s.source) for s in join.key_sources]


def test_corpus_is_complete() -> None:
    assert CORPUS["count"] == len(CASES) == 6


@pytest.mark.parametrize("name", list(CASES))
def test_same_key_vector(name: str) -> None:
    case = CASES[name]
    expect = case["expect"]
    got = verify_composed(case["composed"], ComposedOptions(candidate_keys=_keys(case)))
    assert got.composed_digest.matches and got.composed_digest.recomputed == expect["composed_digest"]
    assert [(m.id, m.body, m.digest) for m in got.members] == [
        (m["id"], m["body"], m["digest"]) for m in expect["members"]
    ]
    assert got.composition_closure.status == expect["composition_closure"]
    assert len(got.joins) == len(expect["joins"])
    for join, want in zip(got.joins, expect["joins"]):
        assert list(join.members) == want["members"]
        assert (join.declared, join.derived, join.result) == (
            want["declared"], want.get("derived", ""), want["result"]
        )
        assert [(s.member, s.source) for s in join.key_sources] == [
            (s["member"], s["source"]) for s in want.get("key_sources", [])
        ]
        assert [(k.member, k.key) for k in join.keys] == [(k["member"], k["key"]) for k in want.get("keys", [])]
    wanted = expect.get("corroboration")
    assert wanted is None or len(got.corroboration) == len(wanted)
    for item, want in zip(got.corroboration, wanted or []):
        assert (item.result, list(item.reasons), item.report or "", item.qualifier or "") == (
            want["result"], want.get("reasons") or [], want.get("report", ""), want.get("qualifier", "")
        )


def test_strict_bundle_verifies_ml_dsa_records_only_with_their_key() -> None:
    case = CASES[AGREE]
    for body in _bodies(case):
        result = verify_bundle(body, strict=True, candidate_keys=_keys(case))
        assert [r.signature for r in result.records] == ["authored"]
        assert result.signatures.status == "pass"
        without = verify_bundle(body, strict=True)
        assert [r.signature for r in without.records] == ["invalid"]
        assert without.signatures.status == "fail"


def test_embedded_composed_extension_takes_the_bundle_keys() -> None:
    case = CASES[AGREE]
    body = _bodies(case)[0]
    body["extensions"] = {"composed/v1": case["composed"]}
    (extension,) = verify_bundle(body, candidate_keys=_keys(case)).extensions
    assert _join(extension.composed)[0] == "agree"
    (extension,) = verify_bundle(body).extensions
    assert _join(extension.composed)[:2] == ("", "not_derivable")
    # Omitted keys leave the options' keys; an explicit empty list replaces them.
    options = ComposedOptions(candidate_keys=_keys(case))
    (extension,) = verify_bundle(body, composed_options=options).extensions
    assert _join(extension.composed)[0] == "agree"
    (extension,) = verify_bundle(body, composed_options=options, candidate_keys=[]).extensions
    assert _join(extension.composed)[:2] == ("", "not_derivable")


def test_nested_composed_member_takes_the_keys() -> None:
    case = CASES[AGREE]
    outer = copy.deepcopy(case["composed"])
    outer["members"][0]["bundle"]["extensions"] = {"composed/v1": case["composed"]}
    outer["composed_digest"] = composed_digest(outer)
    got = verify_composed(outer, ComposedOptions(candidate_keys=_keys(case)))
    assert _join(got) == ("agree", "derived_matches", [("a", "record_signature"), ("b", "record_signature")])
    (nested,) = got.members[0].bundle.extensions
    assert _join(nested.composed)[0] == "agree"


@pytest.mark.parametrize("require, status, verdict", [(False, "withheld", "INCOMPLETE"), (True, "fail", "INVALID")])
def test_unchecked_signature_is_never_a_pass(
    monkeypatch: pytest.MonkeyPatch, require: bool, status: str, verdict: str
) -> None:
    def unavailable(alg: int, pub: bytes):
        raise cosekey.BackendUnavailable("no ML-DSA here")

    case = CASES[AGREE]
    monkeypatch.setattr(cosekey, "_mldsa_public_key", unavailable)
    body = _bodies(case)[0]
    result = verify_bundle(body, strict=True, require_signature=require, candidate_keys=_keys(case))
    assert [r.signature for r in result.records] == ["unchecked"]
    assert result.signatures.status == status
    assert result.signatures.findings == (f"producer_signature_unchecked:{body['records'][0]['capsule_id']}",)
    assert result.verdict == verdict
    got = verify_composed(case["composed"], ComposedOptions(candidate_keys=_keys(case)))
    assert _join(got)[:2] == ("", "not_derivable")


def _sign(record: dict, alg: int) -> cosekey.Key:
    """Sign ``record`` in place with a fresh ML-DSA key and return it."""
    mldsa = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")
    private = {-49: mldsa.MLDSA65PrivateKey, -50: mldsa.MLDSA87PrivateKey}[alg].generate()
    key = cosekey.Key(cosekey.KTY_AKP, alg, 0, private.public_key().public_bytes_raw())
    kid = cosekey.thumbprint(key, "sha256")
    protected = cbor2.dumps({1: alg, 3: "application/agent-action-capsule-id", 4: kid}, canonical=True)
    payload = bytes.fromhex(_record_capsule_id(record))
    signature = private.sign(cbor2.dumps(["Signature1", protected, b"", payload]))
    record["signature"] = cbor2.dumps(cbor2.CBORTag(18, [protected, {}, payload, signature])).hex()
    record["key_id"] = kid.hex()
    return key


def test_ml_dsa_65_record() -> None:
    record = _bodies(CASES[AGREE])[0]["records"][0]
    body = _bodies(CASES[AGREE])[0]
    key = _sign(record, -49)
    body["records"] = [record]
    result = verify_bundle(body, strict=True, candidate_keys=[key])
    assert [r.signature for r in result.records] == ["authored"]

    composed = copy.deepcopy(CASES[AGREE]["composed"])
    for member in composed["members"]:
        member["bundle"] = copy.deepcopy(body)
    assert _join(verify_composed(composed, ComposedOptions(candidate_keys=[key])))[0] == "agree"

    # A flipped signature is invalid, and gives the join no key.
    raw = bytearray.fromhex(record["signature"])
    raw[-1] ^= 1
    body["records"][0]["signature"] = raw.hex()
    assert [r.signature for r in verify_bundle(body, strict=True, candidate_keys=[key]).records] == ["invalid"]
    for member in composed["members"]:
        member["bundle"] = copy.deepcopy(body)
    assert _join(verify_composed(composed, ComposedOptions(candidate_keys=[key])))[1] == "not_derivable"


def test_wrong_key_never_falls_back_to_the_checkpoint_signer() -> None:
    cases = json.loads((VECTORS / "bundle/composed-key-source/vectors.json").read_text(encoding="utf-8"))["cases"]
    (case,) = [c for c in cases if c["id"] == "key-source-unsigned-logged-linked"]
    container = copy.deepcopy(case["container"])
    block = container["extensions"]["composed/v1"] if "extensions" in container else container
    options = {
        "controller_bindings": case["controller_bindings"],
        "binding_revocations": case["binding_revocations"],
    }
    assert _join(verify_composed(block, ComposedOptions(**options)))[2][0] == ("responder-a", "log_checkpoint")
    (member,) = [m for m in block["members"] if m["id"] == "responder-a"]
    (root,) = [r for r in member["bundle"]["records"] if r["capsule_id"] == member["bundle"]["root"]]
    _sign(root, -49)
    wrong = _keys(CASES[AGREE])
    got = verify_composed(block, ComposedOptions(candidate_keys=wrong, **options))
    assert _join(got)[:2] == ("", "not_derivable")
    assert _join(got)[2][0] == ("responder-a", "none")
