#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Generate the Evidence Bundle -02 certificate vectors.

Three directories, read by strict ``verify_bundle`` as
``vectors/bundle/strict/`` is:

- ``vectors/bundle/non-record-leaves/``: a range over a log whose leaves include
  padding records, carried in ``completeness_certificate.non_record_leaves``;
- ``vectors/bundle/certificate-mode/``: the producer-selected certificate in the
  shape producers already emit, ``completeness.selection`` values that name a
  certificate mode the verifier does not implement, and the ``leaf`` member
  (Evidence Bundle -05);
- ``vectors/bundle/category-coverage/``: the ``category_coverage`` member's five
  properties and the strict verdict.

Every expected result below is written by hand, per case, from the rules in
each directory's README; nothing here runs a verifier. The literal Bundles are
built with the strict generator's records, keys and checkpoint signer, so the
output is a pure function of the two scripts. The READMEs are hand-written and
never rewritten here.

Dependencies: ``agent-action-capsule[bundle,envelope]`` and ``cryptography``.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

from cll.checkpoint import (
    CheckpointRecord,
    MemoryNodeStore,
    add_leaf,
    checkpoint_to_cose,
    core,
    peaks,
    root_from_peaks,
)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ed25519_forgeries as forgeries  # noqa: E402
import generate_bundle_strict_vectors as strict  # noqa: E402

from agent_action_capsule.canonical import jcs  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_OUT = ROOT / "vectors" / "bundle"
LOG_ID = "log:bundle-02-vectors"

# The layout checked on a real padded log (pad bucket 32): 5 records, 27
# padding, 3 records, 29 padding. The checkpoint tip, seq 64, is padding.
LAYOUT = [("record", 5), ("padding", 27), ("record", 3), ("padding", 29)]

claims, claim, case, records_expect, ABSENT, UNANCHORED = (
    strict.claims, strict.claim, strict.case, strict.records_expect, strict.ABSENT, strict.UNANCHORED,
)


def digest(value: Any) -> str:
    return hashlib.sha256(jcs(value)).hexdigest()


def padding(label: str) -> dict:
    """A padding record in the four-member serialization. The nonce is a
    fixed value derived from ``label`` so the run is reproducible."""
    body = {
        "record_type": "padding",
        "epistemic_type": "producer_claim",
        "store_nonce": hashlib.sha256(f"bundle-02 padding {label}".encode()).hexdigest(),
    }
    return {"capsule_id": digest(body), **body}


def padded_log() -> list[tuple[str, dict]]:
    leaves: list[tuple[str, dict]] = []
    for kind, count in LAYOUT:
        for _ in range(count):
            seq = len(leaves) + 1
            if kind == "record":
                leaves.append((kind, strict.signed(strict.capsule(f"padded-{seq}"))))
            else:
                leaves.append((kind, padding(str(seq))))
    return leaves


def bundle_over_log(leaves: list[tuple[str, dict]], first_seq: int | None, leaf: str = "cll-02") -> dict:
    """A Bundle over the whole log ``leaves`` with a signed COSE checkpoint at
    its tip. ``first_seq`` starts a range ending at the tip, carrying every
    record of it and every padding leaf in ``non_record_leaves``; ``None``
    builds the producer-selected Bundle of every record, in the shape a
    producer already emits (``payloads_mode`` ``none``, no range). The log's
    MMR leaves are in the format ``leaf``, named when it is not ``cll-02``."""
    store = MemoryNodeStore()
    for _, item in leaves:
        add_leaf(store, strict.mmr_leaf(store, bytes.fromhex(item["capsule_id"]), leaf))
    size = store.size()
    peak_hashes = [store.node(p) for p in peaks(size)]
    root = root_from_peaks(peak_hashes).hex()
    signer = strict._StatementSigner(strict.LOG_KEY)
    cp = CheckpointRecord(
        v=1, kind="mmr_checkpoint", log_id=LOG_ID, mmr_size=size, root=root, prev_size=0, prev_root="",
        key_id=signer.key_id, timestamp=strict.TIMESTAMP, signature="",
    )
    checkpoint = {
        "log_id": LOG_ID, "mmr_size": size, "root": root, "prev_size": 0, "prev_root": "",
        "key_id": signer.key_id, "timestamp": strict.TIMESTAMP,
        "cose": strict.b64u(checkpoint_to_cose(cp, signer, peak_hashes)),
    }
    tip = len(leaves)
    start = first_seq or 1
    carried = [(seq, item) for seq, (kind, item) in enumerate(leaves, 1) if kind == "record" and seq >= start]
    certificate: dict[str, Any] = {"log_id": LOG_ID, "range_root": root}
    if leaf != "cll-02":
        certificate["leaf"] = leaf
    if first_seq is not None:
        rp = core.range_proof(store, first_seq - 1, tip - 1, size)
        certificate.update({
            "first_seq": first_seq,
            "last_seq": tip,
            "body_digests": [item["capsule_id"] for _, item in leaves[first_seq - 1:]],
            "range_proof": {
                "from_seq": first_seq, "to_seq": tip, "size": rp.size, "from_index": rp.from_index,
                "to_index": rp.to_index, "witness": list(rp.witness),
            },
        })
    certificate["memberships"] = {
        item["capsule_id"]: {
            "log_coordinates": {"log_id": LOG_ID, "seq": seq, "leaf_index": seq - 1},
            "inclusion_proof": strict.proof_dict(core.inclusion_proof(store, seq - 1, size)),
        }
        for seq, item in carried
    }
    if first_seq is not None:
        certificate["non_record_leaves"] = [
            {"seq": seq, "content": copy.deepcopy(item)}
            for seq, (kind, item) in enumerate(leaves, 1)
            if kind == "padding" and seq >= first_seq
        ]
    completeness = {
        "closure_depth": 0, "records_mode": "complete", "payloads_mode": "selected", "suppressed_fields": [],
        "missing": [],
    }
    if first_seq is None:
        completeness.update(selection="producer-selected", payloads_mode="none")
    return {
        "bundle_version": "2",
        "bundle_kind": "evidence-bundle/v2",
        "root": carried[-1][1]["capsule_id"],
        "records": [item for _, item in carried],
        "completeness": completeness,
        "completeness_certificate": certificate,
        "checkpoint": checkpoint,
    }


def expect(bundle: dict, verdict: str, **overrides: Any) -> dict:
    return {
        "verdict": verdict, "claims": claims(**overrides), "witnesses": ABSENT, "records": records_expect(bundle),
        "checkpoint_authenticated": True, "signer_matches_checkpoint": False,
    }


def leaf_cases() -> list[dict]:
    log = padded_log()
    whole = bundle_over_log(log, 1)
    suffix = bundle_over_log(log, 6)
    cases = [
        case("pos-padded-whole-log",
             "The whole 64-leaf log (5 records, 27 padding, 3 records, 29 padding): every padding leaf is carried in "
             "full and recomputes to its body digest.", whole, expect(whole, "VALID")),
        case("pos-padded-suffix",
             "The suffix [6, 64]: it starts on a padding leaf and ends on the padding tip.", suffix,
             expect(suffix, "VALID")),
    ]
    leaves = whole["completeness_certificate"]["non_record_leaves"]
    index_of = {element["seq"]: i for i, element in enumerate(leaves)}

    def edited(edit: Any) -> dict:
        bundle = copy.deepcopy(whole)
        edit(bundle["completeness_certificate"]["non_record_leaves"])
        return bundle

    def neg(case_id: str, description: str, edit: Any, *findings: str) -> None:
        bundle = edited(edit)
        cases.append(case(case_id, description, bundle,
                          expect(bundle, "INVALID", per_record_membership=claim("fail", *findings))))

    def content(seq: int) -> Any:
        return lambda leaves: leaves[index_of[seq]]["content"]

    neg("neg-padding-nonce-edited", "The padding at seq 6 has its store_nonce changed and its capsule_id left as it was.",
        lambda ls: content(6)(ls).update(store_nonce="00" * 32), "non_record_leaf_mismatch:6")

    neg("neg-padding-capsule-id-edited", "The padding at seq 23 keeps its nonce, so it still recomputes to its body "
        "digest, but carries another capsule_id.", lambda ls: content(23)(ls).update(capsule_id="ab" * 32),
        "non_record_leaf_mismatch:23")

    def recomputed_other(ls: list) -> None:
        other = padding("not in this log")
        ls[index_of[7]]["content"] = other

    neg("neg-padding-other-leaf", "The padding at seq 7 is a well-formed padding record that recomputes to its own "
        "capsule_id, but not to body_digests for seq 7.", recomputed_other, "non_record_leaf_mismatch:7")

    def swapped(ls: list) -> None:
        a, b = index_of[6], index_of[7]
        ls[a]["content"], ls[b]["content"] = ls[b]["content"], ls[a]["content"]

    neg("neg-padding-swapped", "The contents of seq 6 and seq 7 are swapped.", swapped,
        "non_record_leaf_mismatch:6", "non_record_leaf_mismatch:7")

    def digest_only(ls: list) -> None:
        element = ls[index_of[8]]
        ls[index_of[8]] = {"seq": 8, "digest": element["content"]["capsule_id"]}

    neg("neg-padding-digest-only", "Seq 8 is carried as its digest, with no content.", digest_only,
        "non_record_leaf_malformed:8")
    neg("neg-padding-extra-member", "The padding at seq 9 also carries links: [].",
        lambda ls: content(9)(ls).update(links=[]), "non_record_leaf_malformed:9")

    def envelope_left(ls: list) -> None:
        c = content(10)(ls)
        c["signature"] = strict.envelope(c["capsule_id"], strict.PRODUCER)
        c["key_id"] = strict.raw_public(strict.PRODUCER).hex()

    neg("neg-padding-envelope-left", "The padding at seq 10 still carries a producer envelope (signature, key_id).",
        envelope_left, "non_record_leaf_malformed:10")
    neg("neg-padding-epistemic-type", "The padding at seq 11 has epistemic_type observed_event.",
        lambda ls: content(11)(ls).update(epistemic_type="observed_event"), "non_record_leaf_malformed:11")

    def nonce_upper(ls: list) -> None:
        c = content(12)(ls)
        c["store_nonce"] = c["store_nonce"].upper()

    neg("neg-padding-nonce-uppercase", "The padding at seq 12 has an uppercase store_nonce.", nonce_upper,
        "non_record_leaf_malformed:12")
    neg("neg-padding-content-not-object", "The content of seq 13 is a string.",
        lambda ls: ls[index_of[13]].update(content="padding"), "non_record_leaf_malformed:13")
    neg("neg-padding-seq-out-of-range", "The element for seq 14 says seq 65, past the tip.",
        lambda ls: ls[index_of[14]].update(seq=65),
        f"non_record_leaf_seq_invalid:{index_of[14]}", "membership_record_missing:14")
    # Elements are read in order: the first to claim seq 16 holds it (and does
    # not recompute to it), the next one is the repeat.
    neg("neg-padding-seq-repeated", "The element for seq 15 says seq 16, which the next element also claims.",
        lambda ls: ls[index_of[15]].update(seq=16),
        "non_record_leaf_mismatch:16", f"non_record_leaf_seq_invalid:{index_of[16]}", "membership_record_missing:15")
    neg("neg-padding-seq-on-record", "The element for seq 17 says seq 3, a record's seq.",
        lambda ls: ls[index_of[17]].update(seq=3),
        f"non_record_leaf_seq_invalid:{index_of[17]}", "membership_record_missing:17")
    neg("neg-padding-seq-not-integer", "The element for seq 18 says seq \"18\".",
        lambda ls: ls[index_of[18]].update(seq="18"),
        f"non_record_leaf_seq_invalid:{index_of[18]}", "membership_record_missing:18")
    neg("neg-padding-omitted", "The element for the tip, seq 64, is left out.",
        lambda ls: ls.pop(index_of[64]), "membership_record_missing:64")

    bundle = copy.deepcopy(whole)
    bundle["completeness_certificate"]["non_record_leaves"] = {}
    padding_seqs = [e["seq"] for e in leaves]
    cases.append(case(
        "neg-non-record-leaves-not-array", "non_record_leaves is an object, not an array: no padding seq is accounted for.",
        bundle, expect(bundle, "INVALID", per_record_membership=claim(
            "fail", "non_record_leaves_malformed", *[f"membership_record_missing:{s}" for s in padding_seqs]))))
    neg("neg-non-record-leaf-element-not-object", "The element for seq 19 is the number 19.",
        lambda ls: ls.__setitem__(index_of[19], 19),
        f"non_record_leaf_element_invalid:{index_of[19]}", "membership_record_missing:19")

    stamp = {"record_type": "checkpoint_stamp", "epistemic_type": "producer_claim", "note": "an unknown type"}
    unknown = edited(lambda ls: ls[index_of[20]].update(content=stamp))
    cases.append(case(
        "incomplete-unknown-leaf-type", "Seq 20 is carried as a leaf of a record_type this document does not define: "
        "everything else passes, the claim is withheld.", unknown,
        expect(unknown, "INCOMPLETE", per_record_membership=claim("withheld", "non_record_leaf_type_unsupported:20"))))

    def unknown_and(edit: Any) -> Any:
        def both(ls: list) -> None:
            ls[index_of[20]]["content"] = copy.deepcopy(stamp)
            edit(ls)
        return both

    neg("neg-unknown-type-and-mismatch", "Seq 20 is of an unknown type and seq 21's nonce is edited: the mismatch fails.",
        unknown_and(lambda ls: content(21)(ls).update(store_nonce="11" * 32)),
        "non_record_leaf_type_unsupported:20", "non_record_leaf_mismatch:21")
    neg("neg-unknown-type-and-missing", "Seq 20 is of an unknown type and the element for seq 22 is left out.",
        unknown_and(lambda ls: ls.pop(index_of[22])),
        "non_record_leaf_type_unsupported:20", "membership_record_missing:22")

    no_cose = copy.deepcopy(unknown)
    del no_cose["checkpoint"]["cose"]
    cases.append(case(
        "incomplete-unknown-leaf-type-unsigned-checkpoint", "The unknown-type Bundle without checkpoint.cose: "
        "withheld, with checkpoint_unverified added.", no_cose,
        {**expect(no_cose, "INCOMPLETE",
                  checkpoint=claim("withheld", "checkpoint_signature_absent"),
                  interval_coverage=UNANCHORED,
                  per_record_membership=claim("withheld", "non_record_leaf_type_unsupported:20", "checkpoint_unverified")),
         "checkpoint_authenticated": False, "signer_matches_checkpoint": None}))

    selected = bundle_over_log(log, None)
    selected["completeness_certificate"]["non_record_leaves"] = []
    cases.append(case(
        "neg-non-record-leaves-on-producer-selected", "A producer-selected Bundle (no range) carrying an empty "
        "non_record_leaves member.", selected,
        expect(selected, "INVALID", interval_coverage=claim("withheld", "selection_not_checkable"),
               per_record_membership=claim("fail", "completeness_certificate_invalid"))))

    # A membership entry that states seq 33, however malformed, still claims it.
    claimed = copy.deepcopy(whole)
    rec33 = log[32][1]["capsule_id"]
    claimed["completeness_certificate"]["memberships"][rec33]["log_coordinates"]["leaf_index"] = 40
    claimed["completeness_certificate"]["non_record_leaves"].append({"seq": 33, "content": padding("33")})
    cases.append(case(
        "neg-padding-seq-on-invalid-membership", "The record at seq 33 has a membership entry with a wrong "
        "leaf_index, and a padding element also claims seq 33.", claimed,
        expect(claimed, "INVALID", per_record_membership=claim(
            "fail", f"membership_coordinates_invalid:{rec33}",
            f"non_record_leaf_seq_invalid:{len(leaves)}", "membership_record_missing:33",
            f"membership_record_unbound:{rec33}"))))

    # An undefined type withholds, whatever the leaf really is: here it stands
    # where a record was. Never VALID; see the Security Considerations.
    replaced = copy.deepcopy(whole)
    replaced["records"] = [r for r in replaced["records"] if r["capsule_id"] != rec33]
    del replaced["completeness_certificate"]["memberships"][rec33]
    replaced["completeness_certificate"]["non_record_leaves"].append(
        {"seq": 33, "content": {"record_type": "x-anything"}})
    cases.append(case(
        "incomplete-unknown-type-in-place-of-record", "The record at seq 33 is left out and an element of an undefined "
        "type stands at seq 33: the claim is withheld, never established.", replaced,
        expect(replaced, "INCOMPLETE", per_record_membership=claim(
            "withheld", "non_record_leaf_type_unsupported:33"))))
    return cases


def mode_cases() -> list[dict]:
    log = padded_log()
    selected = bundle_over_log(log, None)
    cases = [case(
        "incomplete-producer-selected-padded-log", "The eight records of the padded log, producer-selected, in the "
        "shape producers emit (payloads_mode none, no range): each record's proof checks, the interval is not shown.",
        selected, expect(selected, "INCOMPLETE", interval_coverage=claim("withheld", "selection_not_checkable")))]
    tampered = copy.deepcopy(selected)
    tampered["completeness_certificate"]["memberships"][tampered["root"]]["inclusion_proof"]["witness"][0] = "00" * 32
    cases.append(case(
        "neg-producer-selected-padded-log-tampered", "The same with the root record's inclusion proof edited.", tampered,
        expect(tampered, "INVALID", interval_coverage=claim("withheld", "selection_not_checkable"),
               per_record_membership=claim("fail", f"membership_proof_invalid:{tampered['root']}"))))
    unsupported = claim("withheld", "certificate_mode_unsupported")
    for case_id, value, what in (
        ("incomplete-certificate-mode-unknown", "x-sampled", "a selection value this document does not define"),
        ("incomplete-certificate-mode-not-a-string", 7, "a selection value that is not a string"),
    ):
        bundle = copy.deepcopy(selected)
        bundle["completeness"]["selection"] = value
        cases.append(case(case_id, f"The producer-selected Bundle with {what}: interval coverage and per-record "
                          "membership are withheld, never failed.", bundle,
                          expect(bundle, "INCOMPLETE", interval_coverage=unsupported, per_record_membership=unsupported)))
    ranged = bundle_over_log(log, 33)
    ranged["completeness"]["selection"] = "x-sampled"
    cases.append(case(
        "incomplete-certificate-mode-unknown-on-range", "A valid range certificate [33, 64] under an unknown selection "
        "value: the verifier does not read the certificate under a mode it does not implement.", ranged,
        expect(ranged, "INCOMPLETE", interval_coverage=unsupported, per_record_membership=unsupported)))
    null_mode = bundle_over_log(log, 33)
    null_mode["completeness"]["selection"] = None
    cases.append(case(
        "incomplete-certificate-mode-null", "The valid range [33, 64] with selection null: present and not a string, "
        "so not a range certificate.", null_mode,
        expect(null_mode, "INCOMPLETE", interval_coverage=unsupported, per_record_membership=unsupported)))
    unsigned = copy.deepcopy(tampered)
    del unsigned["checkpoint"]["cose"]
    cases.append(case(
        "neg-producer-selected-unsigned-checkpoint-tampered", "The tampered producer-selected Bundle without "
        "checkpoint.cose: the proof is still checked against the stated checkpoint, and fails.", unsigned,
        {**expect(unsigned, "INVALID",
                  checkpoint=claim("withheld", "checkpoint_signature_absent"),
                  interval_coverage=claim("withheld", "selection_not_checkable", "checkpoint_unverified"),
                  per_record_membership=claim("fail", f"membership_proof_invalid:{unsigned['root']}")),
         "checkpoint_authenticated": False, "signer_matches_checkpoint": None}))
    other_log = copy.deepcopy(selected)
    other_log["completeness_certificate"]["log_id"] = "log:other"
    cases.append(case(
        "neg-producer-selected-certificate-log-id", "The producer-selected certificate names another log than the "
        "checkpoint: the certificate's log_id is a stated copy of the signed one, so the checkpoint claim fails and "
        "anchors nothing (as vectors/bundle/strict).", other_log,
        {**expect(other_log, "INVALID",
                  checkpoint=claim("fail", "checkpoint_field_mismatch:log_id"),
                  interval_coverage=claim("withheld", "selection_not_checkable", "checkpoint_unverified"),
                  per_record_membership=claim("withheld", "checkpoint_unverified")),
         "checkpoint_authenticated": False, "signer_matches_checkpoint": None}))
    leaves_other_log = copy.deepcopy(other_log)
    leaves_other_log["completeness_certificate"]["non_record_leaves"] = []
    cases.append(case(
        "neg-producer-selected-certificate-log-id-non-record-leaves", "The certificate-log-id case whose certificate "
        "also carries non_record_leaves: invalid on its face, so per-record membership fails even though the "
        "contradicted checkpoint anchors nothing.", leaves_other_log,
        {**expect(leaves_other_log, "INVALID",
                  checkpoint=claim("fail", "checkpoint_field_mismatch:log_id"),
                  interval_coverage=claim("withheld", "selection_not_checkable", "checkpoint_unverified"),
                  per_record_membership=claim("fail", "completeness_certificate_invalid")),
         "checkpoint_authenticated": False, "signer_matches_checkpoint": None}))
    return cases + leaf_format_cases(log)


NEW_LEAF, OLD_LEAF = "mmr-profile-01", "cll-02"


def leaf_format_cases(log: list[tuple[str, dict]]) -> list[dict]:
    """``completeness_certificate.leaf`` (Evidence Bundle -05, "The leaf of an
    entry"), over the padded log in either leaf format."""
    cases = []

    def named(bundle: dict, value: Any) -> dict:
        """``bundle`` with ``leaf`` set to ``value`` (``...`` removes it)."""
        out = copy.deepcopy(bundle)
        out["completeness_certificate"].pop("leaf", None)
        if value is not ...:
            out["completeness_certificate"]["leaf"] = value
        return out

    def add(case_id: str, description: str, bundle: dict, verdict: str, **overrides: Any) -> None:
        cases.append(case(case_id, description, bundle, expect(bundle, verdict, **overrides)))

    new, old = (bundle_over_log(log, 33, leaf) for leaf in (NEW_LEAF, OLD_LEAF))
    new_selected, old_selected = (bundle_over_log(log, None, leaf) for leaf in (NEW_LEAF, OLD_LEAF))
    add("pos-leaf-mmr-profile-01-whole-log", "The whole padded log with mmr-profile-01 leaves, named in leaf.",
        bundle_over_log(log, 1, NEW_LEAF), "VALID")
    add("pos-leaf-mmr-profile-01-range", "The range [33, 64] of that log: each leaf's position counts MMR nodes, "
        "not entries.", new, "VALID")
    add("pos-leaf-cll-02-named", "The range [33, 64] of the log with cll-02 leaves, named in leaf: the same as "
        "without the member.", named(old, OLD_LEAF), "VALID")
    withheld = claim("withheld", "selection_not_checkable")
    add("incomplete-leaf-mmr-profile-01-producer-selected", "The eight records of the mmr-profile-01 log, "
        "producer-selected: each record's proof checks, the interval is not shown.", new_selected, "INCOMPLETE",
        interval_coverage=withheld)

    wrong = claim("fail", "range_proof_invalid")
    for case_id, bundle, value, what in (
        ("neg-leaf-removed", new, ..., "mmr-profile-01 log without the member: read as cll-02, and never retried"),
        ("neg-leaf-names-cll-02", new, OLD_LEAF, "mmr-profile-01 log naming cll-02"),
        ("neg-leaf-names-mmr-profile-01", old, NEW_LEAF, "cll-02 log naming mmr-profile-01"),
    ):
        add(case_id, f"The range [33, 64] of the {what}.", named(bundle, value), "INVALID",
            interval_coverage=wrong, per_record_membership=wrong)
    for case_id, bundle, value, what in (
        ("neg-leaf-removed-producer-selected", new_selected, ..., "mmr-profile-01 log without the member"),
        ("neg-leaf-names-mmr-profile-01-producer-selected", old_selected, NEW_LEAF, "cll-02 log naming mmr-profile-01"),
    ):
        failures = [f"membership_proof_invalid:{r['capsule_id']}" for r in bundle["records"]]
        add(case_id, f"The producer-selected Bundle of the {what}: every record's proof fails.", named(bundle, value),
            "INVALID", interval_coverage=withheld, per_record_membership=claim("fail", *failures))

    invalid = claim("fail", "leaf_format_invalid")
    for case_id, bundle, value, what in (
        ("neg-leaf-null", old, None, "cll-02 log with leaf null: present, so not the default"),
        ("neg-leaf-unknown", new, "mmr-profile-02", "mmr-profile-01 log with a leaf value this document does not define"),
        ("neg-leaf-case", new, "MMR-PROFILE-01", "mmr-profile-01 log with the value in uppercase"),
        ("neg-leaf-not-a-string", new, [NEW_LEAF], "mmr-profile-01 log with the value in an array"),
    ):
        add(case_id, f"The range [33, 64] of the {what}.", named(bundle, value), "INVALID",
            interval_coverage=invalid, per_record_membership=invalid)
    add("neg-leaf-null-producer-selected", "The producer-selected Bundle of the cll-02 log with leaf null.",
        named(old_selected, None), "INVALID", interval_coverage=withheld, per_record_membership=invalid)
    contradicted = named(old_selected, None)
    contradicted["completeness_certificate"]["log_id"] = "log:other"
    cases.append(case(
        "neg-leaf-null-producer-selected-certificate-log-id", "The same whose certificate names another log than the "
        "checkpoint: the checkpoint anchors no record, so per-record membership is not established, not failed.",
        contradicted,
        {**expect(contradicted, "INVALID",
                  checkpoint=claim("fail", "checkpoint_field_mismatch:log_id"),
                  interval_coverage=claim("withheld", "selection_not_checkable", "checkpoint_unverified"),
                  per_record_membership=claim("withheld", "checkpoint_unverified")),
         "checkpoint_authenticated": False, "signer_matches_checkpoint": None}))
    return cases


# -- category_coverage ----------------------------------------------------------

SET_ID = "example-set"
SET_NAMES = ["messages", "tool_calls", "payments", "approvals", "model_inputs", "memory", "telemetry"]
POLICY_URI = "https://policy.example/retention/v1"


# The Ed25519 group order (RFC 8032 section 5.1).
ED25519_L = 2**252 + 27742317777372353535851937790883648493


def sign_coverage(member: dict, root: str, key: Any = None) -> dict:
    """``member`` with ``signer`` and ``signature`` by ``key`` (the producer
    key by default) over JCS({"category_coverage": member without signature,
    "root": root})."""
    key = key or strict.PRODUCER
    out = {**{k: v for k, v in member.items() if k not in ("signer", "signature")},
           "signer": {"key_id": strict.raw_public(key).hex()}}
    out["signature"] = key.sign(jcs({"category_coverage": out, "root": root})).hex()
    return out


def coverage_case(case_id: str, description: str, bundle: dict, verdict: str, properties: dict | None,
                  **options: Any) -> dict:
    return {"id": case_id, "description": description, "options": {
        "category_sets": options.get("category_sets"),
        "category_request": options.get("category_request"),
        "record_categories": options.get("record_categories"),
    }, "bundle": bundle, "expect": {"verdict": verdict, "category_coverage": properties}}


def props(form="PASS", signature="PASS", set_registered="PASS", request="PASS", consistency="PASS") -> dict:
    return {
        "category_coverage_form": form,
        "category_coverage_signature": signature,
        "category_coverage_set_registered": set_registered,
        "category_coverage_request": request,
        "category_coverage_consistency": consistency,
    }


MALFORMED = props("FAIL", "NOT_CHECKED", "NOT_CHECKED", "NOT_CHECKED", "NOT_CHECKED")


# agent-action-capsule#1232: the checkpoint of "no-member" signed again with a further claim
# ISSUED_AT: 2020-01-01T00:00:00Z. The signer is a test key, the Ed25519 seed SHA-256 of
# "agent-action-capsule issue 1232: test key".
ISSUED_AT_KEY_ID = "000bb8d5398848542bd2e01a1fd68bf0116cf82d51b2e9504ad89292dccbcb9e"
ISSUED_AT_COSE = {
    "current": (
    "0oRYcqQBJwN4H2FwcGxpY2F0aW9uL2NsbC1jaGVja3BvaW50K2Nib3IEWCAAC7jVOYhIVCvS4Bof1ovwEWz4LVGy6VBK2JKS3MvL"
    "ng-iAXJsb2c6c3RyaWN0LXZlY3RvcnMCcmxvZzpzdHJpY3QtdmVjdG9yc6BYxqdka2luZG5jbGwtY2hlY2twb2ludGhsb2dfc2l6"
    "ZQRpSVNTVUVEX0FUdDIwMjAtMDEtMDFUMDA6MDA6MDBaaWlzc3VlZF9hdHQyMDI2LTEwLTE1VDAwOjAwOjAwWmlwcmV2X3NpemUA"
    "amNvbW1pdG1lbnRYQC1LdEMl8GsBicMfcAYOAGmqCZgQuRfgyJKnTTrs3iMOZhYLIUnv4KbclJiUlbPox3isHQzPFw_JcxhkaXVe"
    "zCRvcHJldl9jb21taXRtZW50QFhA-b-RkvarcjPAhskzFg0M9YlF6uVrjq_V57zI-PRYXl_OpUDTpgjll5_au0trHKh1oknvt9Yg"
    "Y3Y-1mNhKVO9Bw"
    ),
    "earlier": (
    "0oRYcqQBJwN4H2FwcGxpY2F0aW9uL2NsbC1jaGVja3BvaW50K2Nib3IEWCAAC7jVOYhIVCvS4Bof1ovwEWz4LVGy6VBK2JKS3MvL"
    "ng-iAXJsb2c6c3RyaWN0LXZlY3RvcnMCcmxvZzpzdHJpY3QtdmVjdG9yc6BYy6dka2luZG5jbGwtY2hlY2twb2ludGhsb2dfc2l6"
    "ZQRpSVNTVUVEX0FUdDIwMjAtMDEtMDFUMDA6MDA6MDBaaWlzc3VlZF9hdHQyMDI2LTEwLTE1VDAwOjAwOjAwWmlwcmV2X3NpemUA"
    "amNvbW1pdG1lbnRYRYJYIC1LdEMl8GsBicMfcAYOAGmqCZgQuRfgyJKnTTrs3iMOWCBmFgshSe_gptyUmJSVs-jHeKwdDM8XD8lz"
    "GGRpdV7MJG9wcmV2X2NvbW1pdG1lbnRAWEBG8Rv96qdaogF24Mh78l93OQ46anzk3ElLH6D7MjDBure_mhVpo6guJd84HJTrzB48"
    "lDcNjo4lz7Nm_0x6cxgA"
    ),
}


def coverage_cases() -> list[dict]:
    records = [strict.signed(strict.capsule(f"coverage-{i}")) for i in range(1, 4)]
    base = strict.bundle_over(records)
    root = base["root"]
    ids = [r["capsule_id"] for r in records]
    request = json.dumps({"subject": {"kind": "record", "id": root},
                          "categories": {"set": SET_ID, "names": ["messages", "payments"]}},
                         separators=(",", ":"), sort_keys=True)
    request_digest = hashlib.sha256(request.encode()).hexdigest()
    six = {
        "messages": {"status": "AVAILABLE"},
        "tool_calls": {"status": "PARTIAL"},
        "payments": {"status": "WITHHELD"},
        "approvals": {"status": "DELETED"},
        "model_inputs": {"status": "ABSENT"},
        "memory": {"status": "UNDISCLOSED", "policy_uri": POLICY_URI},
    }
    declaration = {"set": SET_ID, "categories": six, "request_digest": request_digest}
    sets = {SET_ID: SET_NAMES}
    # Every carried record is a message; nothing is in a WITHHELD or ABSENT category.
    assigned = {cid: "messages" for cid in ids}
    full = {"category_sets": sets, "category_request": request, "record_categories": assigned}

    def with_member(member: Any) -> dict:
        bundle = copy.deepcopy(base)
        bundle["category_coverage"] = member
        return bundle

    signed_six = sign_coverage(declaration, root)
    cases = [
        coverage_case("pos-all-six-statuses", "One category in each of the six statuses, signed by the producer key, "
                      "with every input supplied: all five properties pass.", with_member(signed_six), "VALID",
                      props(), **full),
        coverage_case("pos-no-inputs", "The same with no inputs: the set is unknown to the verifier (INCONCLUSIVE), "
                      "request and consistency are NOT_CHECKED.", with_member(signed_six), "VALID",
                      props(set_registered="INCONCLUSIVE", request="NOT_CHECKED", consistency="NOT_CHECKED")),
        coverage_case("no-member", "A Bundle with no category_coverage member.", copy.deepcopy(base), "VALID", None, **full),
    ]
    private = sign_coverage({**declaration, "set": "x-local-categories"}, root)
    cases.append(coverage_case(
        "private-set", "A private x- set: never looked up, reported NOT_PRESENT; the request names another set.",
        with_member(private), "VALID", props(set_registered="NOT_PRESENT", request="FAIL"), **full))
    unsigned = {k: v for k, v in signed_six.items() if k not in ("signer", "signature")}
    cases.append(coverage_case("unsigned-member", "No signer and no signature: the declaration is attributed to no "
                               "one (NOT_PRESENT), which does not fail the Bundle.", with_member(unsigned), "VALID",
                               props(signature="NOT_PRESENT"), **full))
    wrong_key = dict(sign_coverage(declaration, root, strict.OTHER))
    wrong_key["signer"] = {"key_id": strict.raw_public(strict.PRODUCER).hex()}
    cases.append(coverage_case("neg-signature-wrong-key", "Signed by another key than signer.key_id.",
                               with_member(wrong_key), "INVALID", props(signature="FAIL"), **full))
    moved = sign_coverage(declaration, "00" * 32)
    cases.append(coverage_case("neg-signature-other-root", "Signed over another Bundle's root: a declaration "
                               "moved from another Bundle.", with_member(moved), "INVALID", props(signature="FAIL"),
                               **full))
    edited = copy.deepcopy(signed_six)
    edited["categories"]["payments"]["status"] = "AVAILABLE"
    cases.append(coverage_case("neg-signature-edited", "WITHHELD changed to AVAILABLE after signing.",
                               with_member(edited), "INVALID", props(signature="FAIL"), **full))
    # S + L satisfies the cofactorless equation as S does; strict Ed25519
    # requires S < L, so the signature is refused in every implementation.
    unreduced = copy.deepcopy(signed_six)
    raw = bytes.fromhex(unreduced["signature"])
    s_plus_l = int.from_bytes(raw[32:], "little") + ED25519_L
    unreduced["signature"] = (raw[:32] + s_plus_l.to_bytes(32, "little")).hex()
    cases.append(coverage_case("neg-signature-s-not-reduced", "The valid signature with S replaced by S + L: "
                               "strict Ed25519 requires S < L.", with_member(unreduced), "INVALID",
                               props(signature="FAIL"), **full))
    # Strict Ed25519 (-04 "Signature"): two signatures a lenient verifier
    # accepts, each refused by one strict condition only.
    small_key, small_sig = forgeries.small_order_key(b"bundle -02 category_coverage vectors: small-order r")
    small = {**{k: v for k, v in declaration.items() if k not in ("signer", "signature")},
             "signer": {"key_id": small_key.hex()}}
    small["signature"] = small_sig.hex()
    identity_r = {**{k: v for k, v in declaration.items() if k not in ("signer", "signature")},
                  "signer": {"key_id": strict.raw_public(strict.PRODUCER).hex()}}
    identity_r["signature"] = forgeries.identity_r(
        strict.PRODUCER, jcs({"category_coverage": identity_r, "root": root})).hex()
    for member in (small, identity_r):
        signed = jcs({"category_coverage": {k: v for k, v in member.items() if k != "signature"}, "root": root})
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(member["signer"]["key_id"])).verify(
            bytes.fromhex(member["signature"]), signed)  # a lenient verifier accepts it
    cases.append(coverage_case("neg-signature-small-order-key", "Signed under a small-order key (the identity "
                               "point) with R = [r]B and S = r, which a lenient verifier accepts over any message: "
                               "strict Ed25519 refuses a small-order key.", with_member(small), "INVALID",
                               props(signature="FAIL"), **full))
    cases.append(coverage_case("neg-signature-identity-r", "Signed by the producer key with R the identity point, "
                               "which a lenient verifier accepts: strict Ed25519 refuses a small-order R.",
                               with_member(identity_r), "INVALID", props(signature="FAIL"), **full))

    def malformed(case_id: str, description: str, edit: Any) -> None:
        member = copy.deepcopy(declaration)
        edit(member)
        cases.append(coverage_case(case_id, description, with_member(sign_coverage(member, root)), "INVALID",
                                   MALFORMED, **full))

    malformed("neg-undisclosed-without-policy-uri", "UNDISCLOSED with no policy_uri.",
              lambda m: m["categories"]["memory"].pop("policy_uri"))
    malformed("neg-policy-uri-fragment", "UNDISCLOSED with a policy_uri that has a fragment.",
              lambda m: m["categories"]["memory"].update(policy_uri=POLICY_URI + "#section-2"))
    malformed("neg-policy-uri-non-ascii", "UNDISCLOSED with a policy_uri holding a non-ASCII character.",
              lambda m: m["categories"]["memory"].update(policy_uri="https://policy.example/r\u00e9tention"))
    malformed("neg-policy-uri-bad-percent", "UNDISCLOSED with a policy_uri holding %zz.",
              lambda m: m["categories"]["memory"].update(policy_uri="https://policy.example/%zz"))
    malformed("neg-policy-uri-relative", "UNDISCLOSED with a relative policy_uri.",
              lambda m: m["categories"]["memory"].update(policy_uri="/retention/v1"))
    malformed("neg-status-lowercase", "A status in lowercase (available).",
              lambda m: m["categories"]["messages"].update(status="available"))
    malformed("neg-status-unknown", "A status that is not one of the six (LEGAL_HOLD).",
              lambda m: m["categories"]["messages"].update(status="LEGAL_HOLD"))
    malformed("neg-categories-empty", "categories is an empty object.", lambda m: m.update(categories={}))
    malformed("neg-set-missing", "No set.", lambda m: m.pop("set"))
    malformed("neg-request-digest-uppercase", "request_digest in uppercase hex.",
              lambda m: m.update(request_digest=m["request_digest"].upper()))
    half = dict(signed_six)
    del half["signature"]
    cases.append(coverage_case("neg-signer-without-signature", "signer with no signature.", with_member(half),
                               "INVALID", MALFORMED, **full))
    cases.append(coverage_case("neg-member-not-object", "category_coverage is an array.", with_member([signed_six]),
                               "INVALID", MALFORMED, **full))

    unknown_name = sign_coverage({**declaration, "categories": {**six, "receipts": {"status": "AVAILABLE"}}}, root)
    cases.append(coverage_case("unknown-category", "A name the registered set does not have: set_registered fails, "
                               "which is reported and does not fail the Bundle.", with_member(unknown_name), "VALID",
                               props(set_registered="FAIL"), **full))
    cases.append(coverage_case("unknown-set", "A set the verifier does not know: INCONCLUSIVE.",
                               with_member(signed_six), "VALID", props(set_registered="INCONCLUSIVE"),
                               **{**full, "category_sets": {"another-set": SET_NAMES}}))
    narrow = copy.deepcopy(declaration)
    del narrow["categories"]["payments"]
    cases.append(coverage_case("request-not-covered", "The request asks for payments; the declaration has no entry "
                               "for it.", with_member(sign_coverage(narrow, root)), "VALID", props(request="FAIL"),
                               **full))
    # Same categories, another subject: only the digest tells the two apart.
    other_request = request.replace(root, ids[0])
    assert other_request != request and json.loads(other_request)["categories"] == json.loads(request)["categories"]
    cases.append(coverage_case("request-digest-mismatch", "request_digest names another request than the one "
                               "supplied, which asks for the same categories.", with_member(signed_six), "VALID", props(request="FAIL"),
                               **{**full, "category_request": other_request}))
    no_digest = sign_coverage({k: v for k, v in declaration.items() if k != "request_digest"}, root)
    bare = json.dumps({"subject": {"kind": "record", "id": root}}, separators=(",", ":"), sort_keys=True)
    cases.append(coverage_case("request-without-categories", "The request asked for no categories: NOT_PRESENT.",
                               with_member(no_digest), "VALID", props(request="NOT_PRESENT"),
                               **{**full, "category_request": bare}))
    cases.append(coverage_case("request-digest-mismatch-unparsable", "request_digest names another request, and the "
                               "supplied octets are not JSON: the digest is checked first.", with_member(signed_six),
                               "VALID", props(request="FAIL"), **{**full, "category_request": "not json"}))
    duplicate = '{"categories":{"names":["telemetry"],"set":"example-set"},' + request[1:]
    cases.append(coverage_case("request-duplicate-member", "The request repeats the categories member: it is not "
                               "read, so the property is NOT_CHECKED.", with_member(no_digest), "VALID",
                               props(request="NOT_CHECKED"), **{**full, "category_request": duplicate}))
    # An unpaired surrogate escape in a member the property never reads: a
    # reader that kept it or replaced it with U+FFFD would report PASS.
    lone = '{"x-note":"\\ud800",' + request[1:]
    cases.append(coverage_case("request-lone-surrogate", "The request carries an unpaired surrogate escape (I-JSON, "
                               "RFC 7493 Section 2.1): it is not read, so the property is NOT_CHECKED.",
                               with_member(no_digest), "VALID", props(request="NOT_CHECKED"),
                               **{**full, "category_request": lone}))
    partial = {cid: "messages" for cid in ids[1:]}
    cases.append(coverage_case("consistency-partial-assignment", "The caller assigns two of the three records: the "
                               "third could be in any category, so consistency is NOT_CHECKED.",
                               with_member(signed_six), "VALID", props(consistency="NOT_CHECKED"),
                               **{**full, "record_categories": partial}))
    for case_id, category, status in (
        ("neg-consistency-absent-with-record", "model_inputs", "ABSENT"),
        ("neg-consistency-withheld-with-record", "payments", "WITHHELD"),
    ):
        cases.append(coverage_case(case_id, f"A carried record is in a category declared {status}.",
                                   with_member(signed_six), "INVALID", props(consistency="FAIL"),
                                   **{**full, "record_categories": {**assigned, ids[0]: category}}))
    for case_id, category, status in (
        ("consistency-deleted-with-record", "approvals", "DELETED"),
        ("consistency-undisclosed-with-record", "memory", "UNDISCLOSED"),
    ):
        cases.append(coverage_case(case_id, f"A carried record is in a category declared {status}: not a "
                                   "contradiction.", with_member(signed_six), "VALID", props(),
                                   **{**full, "record_categories": {**assigned, ids[0]: category}}))
    for form, cose in ISSUED_AT_COSE.items():
        resigned = copy.deepcopy(base)
        resigned["checkpoint"].update(key_id=ISSUED_AT_KEY_ID, cose=cose)
        cases.append(coverage_case(
            f"checkpoint-claim-issued-at-case-{form}", f"A {form}-form checkpoint that also signs a claim ISSUED_AT: "
            "the time is that of the claim named exactly issued_at.", resigned, "VALID", None, **full))
    return cases


def write(out: Path, description: str, cases: list[dict]) -> None:
    out.mkdir(parents=True, exist_ok=True)
    vectors = {
        "format_version": "1",
        "description": description,
        "keys": {
            "producer_public_key": strict.raw_public(strict.PRODUCER).hex(),
            "log_public_key": strict.raw_public(strict.LOG_KEY).hex(),
        },
        "cases": cases,
    }
    files = {"vectors.json": strict.dump(vectors)}
    files["manifest.json"] = strict.dump({
        "format_version": "1",
        "files": {name: {"sha256": hashlib.sha256(data).hexdigest()} for name, data in files.items()},
        "case_count": len(cases),
    })
    for name, data in files.items():
        (out / name).write_bytes(data)
    names = sorted(p.name for p in out.iterdir() if p.is_file() and p.name != "SHA256SUMS")
    (out / "SHA256SUMS").write_text("".join(f"{hashlib.sha256((out / n).read_bytes()).hexdigest()}  {n}\n" for n in names))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="the parent of the two vector directories")
    out = parser.parse_args().out
    write(out / "non-record-leaves", "Strict verify_bundle over ranges that carry padding leaves in "
          "completeness_certificate.non_record_leaves (Evidence Bundle -02). See README.md.", leaf_cases())
    write(out / "certificate-mode", "Strict verify_bundle on the producer-selected certificate and on certificate "
          "modes a verifier does not implement (Evidence Bundle -02), and on the leaf member (Evidence Bundle -05). "
          "See README.md.", mode_cases())
    write(out / "category-coverage", "verify_bundle on the category_coverage member: its five properties and "
          "the strict verdict (Evidence Bundle -02). See README.md.", coverage_cases())


if __name__ == "__main__":
    main()
