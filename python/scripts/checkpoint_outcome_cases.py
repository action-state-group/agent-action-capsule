#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Write ``python/tests/testdata/bundle-checkpoint-outcome-cases.json``:
what strict Bundle verification says when the checkpoint verifies, has no
covering key, fails under a covering key, or cannot be decoded (#907). The
Python, Go, Rust and TypeScript tests all read the file.

Every expected result is written by hand; nothing here runs a verifier. The
ML-DSA signatures are not deterministic, so a rerun changes their bytes, and
CI does not regenerate the file. #909 moves these cases into the strict vector
set.

Dependencies: those of ``generate_bundle_strict_vectors.py``, and a
``cryptography`` with ML-DSA.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import cbor2
import generate_bundle_strict_vectors as strict
from cll.checkpoint import (
    CheckpointRecord,
    MemoryNodeStore,
    add_leaf,
    checkpoint_to_cose,
    core,
    leaf_hash,
    peaks,
    root_from_peaks,
)
from cll.checkpoint.sigprofile import TrustedKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from agent_action_capsule.parent_witness import leaf, node

OUT = Path(__file__).resolve().parents[1] / "tests" / "testdata" / "bundle-checkpoint-outcome-cases.json"
LOG_ID = strict.LOG_ID
PARENT_LOG_ID = "log:parent"
ALG_ED25519, ALG_ED25519_FULLY_SPECIFIED, ALG_ML_DSA_65 = -8, -19, -49


class Signer:
    """A checkpoint signer under ``alg`` writing the deterministic protected
    header a verifier with trusted keys requires."""

    def __init__(self, alg: int, key: Any) -> None:
        self.alg = alg
        self._key = key
        self.public_key = key.public_key().public_bytes_raw()
        self.key_id = (
            TrustedKey("-", alg, self.public_key).key_id().hex() if alg == ALG_ML_DSA_65 else self.public_key.hex()
        )

    def sign_cose_statement(self, payload, *, content_type, issuer, subject, extra_cwt_claims=None):
        cwt = {1: issuer, 2: subject, **(extra_cwt_claims or {})}
        header = {1: self.alg, 3: content_type, 4: bytes.fromhex(self.key_id), 15: cwt}
        protected = cbor2.dumps(header, canonical=True)
        signature = self._key.sign(cbor2.dumps(["Signature1", protected, b"", payload], canonical=True))
        return cbor2.dumps(cbor2.CBORTag(18, [protected, {}, payload, signature]), canonical=True)


EDDSA = Signer(ALG_ED25519, strict.LOG_KEY)
ED25519_19 = Signer(ALG_ED25519_FULLY_SPECIFIED, strict.LOG_KEY)
OTHER_EDDSA = Signer(ALG_ED25519, strict.OTHER)
MLDSA = Signer(ALG_ML_DSA_65, MLDSA65PrivateKey.from_seed_bytes(bytes([0x41]) * 32))


def trusted(signer: Signer, log_id: str = LOG_ID) -> dict:
    return {"log_id": log_id, "alg": signer.alg, "public_key_hex": signer.public_key.hex()}


KEYS = {
    "eddsa": trusted(EDDSA),
    "eddsa-for-another-log": trusted(EDDSA, "log:other"),
    "another-eddsa": trusted(OTHER_EDDSA),
    "eddsa-for-the-parent-log": trusted(EDDSA, PARENT_LOG_ID),
    "ml-dsa-65": trusted(MLDSA),
}


def bundle_signed_by(records: list[dict], signer: Signer) -> dict:
    original = strict._StatementSigner
    strict._StatementSigner = lambda _key: signer
    try:
        return strict.bundle_over(records)
    finally:
        strict._StatementSigner = original


def flip_signature(bundle: dict) -> dict:
    out = copy.deepcopy(bundle)
    raw = bytearray(strict.cose_bytes(bundle))
    raw[-1] ^= 0x01
    out["checkpoint"]["cose"] = strict.b64u(bytes(raw))
    return out


def with_cose(bundle: dict, cose: str) -> dict:
    out = copy.deepcopy(bundle)
    out["checkpoint"]["cose"] = cose
    return out


def selected(bundle: dict) -> dict:
    """Records 1 and 3 of the log, producer-selected."""
    out = copy.deepcopy(bundle)
    dropped = out["records"][1]["capsule_id"]
    out["records"] = [out["records"][0], out["records"][2]]
    out["completeness"]["selection"] = "producer-selected"
    del out["completeness_certificate"]["memberships"][dropped]
    return out


def bad_proof(bundle: dict) -> tuple[dict, str]:
    """The last record's inclusion proof edited, and that record's id."""
    out = copy.deepcopy(bundle)
    capsule_id = out["records"][-1]["capsule_id"]
    proof = out["completeness_certificate"]["memberships"][capsule_id]["inclusion_proof"]
    proof["peaks_left"] = [hashlib.sha256(b"not a peak").hexdigest()]
    return out, capsule_id


def signed_log(values: list[bytes], signer: Signer, log_id: str):
    store = MemoryNodeStore()
    for value in values:
        add_leaf(store, leaf_hash(value))
    size = store.size()
    peak_hashes = [store.node(p) for p in peaks(size)]
    record = CheckpointRecord(
        v=1, kind="mmr_checkpoint", log_id=log_id, mmr_size=size, root=root_from_peaks(peak_hashes).hex(),
        prev_size=0, prev_root="", key_id=signer.key_id, timestamp=strict.TIMESTAMP, signature="",
    )
    return record, checkpoint_to_cose(record, signer, peak_hashes), store


def parent_witness(bundle: dict, *, earlier_signer: Signer | None = None) -> dict:
    """``bundle`` with a parent-log-witness/v1 block: a parent log, signed by
    the Bundle's EdDSA key, holds the Bundle's checkpoint, or with
    ``earlier_signer`` an earlier checkpoint over the first record."""
    out = copy.deepcopy(bundle)
    values = [bytes.fromhex(r["capsule_id"]) for r in out["records"]]
    _, _, whole = signed_log(values, EDDSA, LOG_ID)
    covered_size = out["checkpoint"]["mmr_size"]
    covered_cose = strict.cose_bytes(out)
    block: dict[str, Any] = {}
    if earlier_signer is not None:
        earlier, covered_cose, _ = signed_log(values[:1], earlier_signer, LOG_ID)
        covered_size = earlier.mmr_size
        proof = core.consistency_proof(whole, covered_size, out["checkpoint"]["mmr_size"])
        block["earlier"] = {
            "checkpoint": {"cose": strict.b64u(covered_cose)},
            "consistency_proof": {
                "v": proof.v, "kind": proof.kind, "old_size": proof.size_a, "new_size": proof.size_b,
                "old_peaks": list(proof.old_peaks), "witness": [list(path) for path in proof.witness],
                "new_peaks": list(proof.new_peaks),
            },
        }
    sibling = hashlib.sha256(b"sibling").digest()
    entry = node(leaf(LOG_ID, covered_size, covered_cose, "salt"), sibling)
    parent, parent_cose, store = signed_log([entry], EDDSA, PARENT_LOG_ID)
    block.update({
        "log_id": LOG_ID, "size": covered_size, "salt": "salt", "index": 0, "path": [sibling.hex()],
        "parent": {
            "log_id": PARENT_LOG_ID, "checkpoint": {"cose": strict.b64u(parent_cose)}, "entry_index": 0,
            "inclusion_proof": strict.proof_dict(core.inclusion_proof(store, 0, parent.mmr_size)),
        },
    })
    out["extensions"] = {"parent-log-witness/v1": block}
    return out


PASS = strict.PASS
claim = strict.claim
UNVERIFIED = claim("withheld", "checkpoint_unverified")
AUTH_INVALID = claim("fail", "checkpoint_authentication_invalid")


def verified(verdict: str = "VALID", **extra: Any) -> dict:
    return {"verdict": verdict, "checkpoint": PASS, "interval_coverage": PASS, "per_record_membership": PASS, **extra}


def uncovered(**extra: Any) -> dict:
    return {
        "verdict": "INCOMPLETE", "checkpoint": UNVERIFIED, "interval_coverage": UNVERIFIED,
        "per_record_membership": UNVERIFIED,
        "plain": {"interval_coverage": UNVERIFIED, "per_record_membership": UNVERIFIED},
        **extra,
    }


def refused(finding: str) -> dict:
    return {
        "verdict": "INVALID", "checkpoint": claim("fail", finding), "interval_coverage": AUTH_INVALID,
        "per_record_membership": AUTH_INVALID,
        "plain": {"interval_coverage": AUTH_INVALID, "per_record_membership": AUTH_INVALID},
    }


def build_cases() -> list[dict]:
    records = [strict.signed(strict.capsule(f"outcome-{i}")) for i in range(1, 4)]
    eddsa = bundle_signed_by(records, EDDSA)
    ed25519_19 = bundle_signed_by(records, ED25519_19)
    mldsa = bundle_signed_by(records, MLDSA)
    cases: list[dict] = []

    def add(case_id: str, description: str, bundle: dict, keys: list[str] | None, expect: dict, **flags: Any) -> None:
        cases.append({"id": case_id, "description": description, "checkpoint_keys": keys, **flags,
                      "bundle": bundle, "expect": expect})

    add("eddsa-no-key-list", "An EdDSA checkpoint and no key list: checked under its own kid.", eddsa, None, verified())
    add("eddsa-covering-key", "The same under the key trusted for its log.", eddsa, ["eddsa"], verified())
    add("eddsa-empty-key-list", "An empty key list trusts nothing; the kid is no fallback.", eddsa, [], uncovered())
    add("eddsa-key-for-another-log", "The signing key, trusted only for another log.", eddsa,
        ["eddsa-for-another-log"], uncovered())
    add("eddsa-another-key", "Only another key is trusted for the log.", eddsa, ["another-eddsa"], uncovered())
    add("eddsa-bad-signature-no-key-list", "A flipped signature, checked under the kid.", flip_signature(eddsa),
        None, refused("checkpoint_signature_invalid"))
    add("eddsa-bad-signature-covering-key", "A flipped signature under a covering key.", flip_signature(eddsa),
        ["eddsa"], refused("checkpoint_signature_invalid"))
    add("eddsa-bad-signature-uncovered", "A flipped signature that no key covers is never checked.",
        flip_signature(eddsa), [], uncovered())
    add("ed25519-19-no-key-list", "An alg -19 checkpoint and no key list: checked under its own kid.",
        ed25519_19, None, verified())
    add("cose-not-base64url-empty-key-list", "checkpoint.cose is not unpadded base64url.",
        with_cose(eddsa, "not base64url!"), [], refused("checkpoint_signature_malformed"))
    undecodable = with_cose(eddsa, base64.urlsafe_b64encode(b"not a COSE statement").rstrip(b"=").decode())
    add("cose-undecodable-no-key-list", "Base64url octets that are no COSE statement.", undecodable, None,
        refused("checkpoint_signature_malformed"))
    add("cose-undecodable-empty-key-list", "The same, whatever keys are given.", undecodable, [],
        refused("checkpoint_signature_malformed"))
    add("ml-dsa-no-key-list", "An ML-DSA-65 checkpoint and no key.", mldsa, None, uncovered())
    add("ml-dsa-empty-key-list", "An ML-DSA-65 checkpoint and an empty key list.", mldsa, [], uncovered())
    add("ml-dsa-key-for-the-wrong-algorithm", "An ML-DSA-65 checkpoint and only an EdDSA key.", mldsa, ["eddsa"],
        uncovered())
    add("ml-dsa-covering-key", "An ML-DSA-65 checkpoint under its key.", mldsa, ["ml-dsa-65"], verified(),
        needs_ml_dsa=True)
    add("ml-dsa-bad-signature-covering-key", "A flipped ML-DSA-65 signature under its key.", flip_signature(mldsa),
        ["ml-dsa-65"], refused("checkpoint_signature_invalid"), needs_ml_dsa=True)

    broken, broken_id = bad_proof(mldsa)
    proof_fails = claim("fail", f"membership_proof_invalid:{broken_id}")
    add("ml-dsa-no-key-bad-proof", "No key, and a record's inclusion proof does not hold: that still fails.",
        broken, None, {
            "verdict": "INVALID", "checkpoint": UNVERIFIED, "interval_coverage": UNVERIFIED,
            "per_record_membership": proof_fails,
            "plain": {"interval_coverage": UNVERIFIED, "per_record_membership": proof_fails},
        })

    without_log_id = copy.deepcopy(eddsa)
    del without_log_id["checkpoint"]["log_id"]
    add("eddsa-empty-key-list-without-log-id", "No key, and checkpoint.log_id is missing: that still fails.",
        without_log_id, [], {
            "verdict": "INVALID", "checkpoint": claim("fail", "checkpoint_field_missing:log_id"),
            "interval_coverage": UNVERIFIED, "per_record_membership": UNVERIFIED,
            "plain": {"interval_coverage": UNVERIFIED, "per_record_membership": UNVERIFIED},
        })
    # The two stated log_ids under a checkpoint no key covers. An undefined
    # selection withholds both proof claims, so only the checkpoint claim
    # decides the verdict. (A number no double holds, such as 1e400, is not
    # here: Go and Rust refuse to parse a file that carries one.)
    isolated = copy.deepcopy(eddsa)
    isolated["completeness"]["selection"] = "a-selection-nobody-defines"
    unshown = claim("withheld", "certificate_mode_unsupported", "checkpoint_unverified")

    def log_ids(case_id: str, description: str, bundle: dict, finding: str) -> None:
        add(case_id, description, bundle, [], {
            "verdict": "INVALID", "checkpoint": claim("fail", finding),
            "interval_coverage": unshown, "per_record_membership": unshown,
        })

    missing = object()
    values = {"missing": missing, "null": None, "number": 7, "boolean": True, "array": ["log:x"],
              "object": {"id": "log:x"}, "another-string": "log:another"}
    for side in ("checkpoint", "completeness_certificate"):
        for name, value in values.items():
            changed = copy.deepcopy(isolated)
            if value is missing:
                del changed[side]["log_id"]
            else:
                changed[side]["log_id"] = value
            absent = side == "checkpoint" and value is missing
            log_ids(f"log-id-{side.split('_')[-1]}-{name}", f"No key, and {side}.log_id is {name}.", changed,
                    "checkpoint_field_missing:log_id" if absent else "checkpoint_field_mismatch:log_id")
    both = copy.deepcopy(isolated)
    both["checkpoint"]["log_id"] = both["completeness_certificate"]["log_id"] = 7
    log_ids("log-ids-same-number", "No key, and both log_ids are the same number.", both,
            "checkpoint_field_mismatch:log_id")
    other_log = copy.deepcopy(eddsa)
    other_log["checkpoint"]["log_id"] = "log:another"
    add("eddsa-empty-key-list-log-ids-differ",
        "No key, and checkpoint.log_id is not the certificate's: that still fails.", other_log, [], {
            "verdict": "INVALID", "checkpoint": claim("fail", "checkpoint_field_mismatch:log_id"),
            "interval_coverage": UNVERIFIED, "per_record_membership": UNVERIFIED,
            "plain": {"interval_coverage": UNVERIFIED, "per_record_membership": UNVERIFIED},
        })

    not_checkable = claim("withheld", "selection_not_checkable")
    add("selected-ml-dsa-no-key", "Producer-selected, an ML-DSA-65 checkpoint and no key.", selected(mldsa), None, {
        "verdict": "INCOMPLETE", "checkpoint": UNVERIFIED,
        "interval_coverage": claim("withheld", "selection_not_checkable", "checkpoint_unverified"),
        "per_record_membership": UNVERIFIED,
        "plain": {"interval_coverage": not_checkable, "per_record_membership": UNVERIFIED},
    })
    broken, broken_id = bad_proof(selected(mldsa))
    proof_fails = claim("fail", f"membership_proof_invalid:{broken_id}")
    add("selected-ml-dsa-no-key-bad-proof", "The same with a record's inclusion proof edited.", broken, None, {
        "verdict": "INVALID", "checkpoint": UNVERIFIED,
        "interval_coverage": claim("withheld", "selection_not_checkable", "checkpoint_unverified"),
        "per_record_membership": proof_fails,
        "plain": {"interval_coverage": not_checkable, "per_record_membership": proof_fails},
    })

    witnessed = parent_witness(eddsa)
    add("parent-witness-covered", "The parent checkpoint verifies; it carries no receipt.", witnessed,
        ["eddsa", "eddsa-for-the-parent-log"],
        verified(parent_witness=claim("withheld", "witness_receipt_absent")))
    add("parent-witness-parent-uncovered", "No key covers the parent checkpoint.", witnessed, ["eddsa"],
        verified("INCOMPLETE", parent_witness=UNVERIFIED))
    add("parent-witness-earlier-uncovered", "No key covers the earlier checkpoint.",
        parent_witness(eddsa, earlier_signer=MLDSA), ["eddsa", "eddsa-for-the-parent-log"],
        verified("INCOMPLETE", parent_witness=UNVERIFIED))
    broken = parent_witness(eddsa, earlier_signer=MLDSA)
    broken["extensions"]["parent-log-witness/v1"]["path"] = "not a path"
    add("parent-witness-earlier-uncovered-bad-path", "No key covers the earlier checkpoint, and path is no list.",
        broken, ["eddsa", "eddsa-for-the-parent-log"],
        verified("INVALID", parent_witness=claim("fail", "parent_witness_path_malformed")))
    broken = parent_witness(eddsa, earlier_signer=MLDSA)
    carried = broken["extensions"]["parent-log-witness/v1"]["parent"]["checkpoint"]
    raw = bytearray(base64.urlsafe_b64decode(carried["cose"] + "=="))
    raw[-1] ^= 0x01
    carried["cose"] = strict.b64u(bytes(raw))
    add("parent-witness-earlier-uncovered-parent-bad-signature",
        "No key covers the earlier checkpoint, and the covered parent signature is bad.", broken,
        ["eddsa", "eddsa-for-the-parent-log"],
        verified("INVALID", parent_witness=claim("fail", "parent_witness_parent_checkpoint_signature_invalid")))
    broken = parent_witness(eddsa, earlier_signer=MLDSA)
    broken["extensions"]["parent-log-witness/v1"]["parent"]["witnesses"] = [None]
    add("parent-witness-earlier-uncovered-bad-receipt",
        "No key covers the earlier checkpoint, and a receipt over the covered parent is no receipt.", broken,
        ["eddsa", "eddsa-for-the-parent-log"],
        verified("INVALID", parent_witness=claim("fail", "witness_receipt_malformed:0")))
    broken = copy.deepcopy(witnessed)
    broken["extensions"]["parent-log-witness/v1"]["parent"]["entry_index"] = "0"
    add("parent-witness-parent-uncovered-bad-entry-index", "No key covers the parent, and entry_index is no number.",
        broken, ["eddsa"], verified("INVALID", parent_witness=claim("fail", "parent_witness_entry_not_included")))
    add("parent-witness-bundle-checkpoint-uncovered", "No key covers the Bundle's own checkpoint.", witnessed, [],
        uncovered(parent_witness=UNVERIFIED))
    return cases


def main() -> None:
    document = {
        "format_version": "1",
        "description": "verify_bundle strict mode: the checkpoint's four outcomes (#907). checkpoint_keys is null "
        "for no key list, else names in keys. needs_ml_dsa marks a case a runtime without ML-DSA reads differently.",
        "keys": KEYS,
        "cases": build_cases(),
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(document, indent=2) + "\n")
    print(f"wrote {len(document['cases'])} cases to {OUT}")


if __name__ == "__main__":
    main()
