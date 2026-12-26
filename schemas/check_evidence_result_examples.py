#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
r"""
check_evidence_result_examples.py

Validates every committed Evidence Result v0 example fixture
(vectors/evidence-result/) against schemas/evidence-result-v0.json, and
proves each negative fixture's rejection is load-bearing rather than a check
that can never fire.

What this enforces (spec/evidence-result-v0.md is normative; this is the
mechanical half):

  1. POSITIVE: pos-example-org-claims-result.json (three claims, one per verdict
     bucket) validates against $defs/EvidenceResult.
  2. NEGATIVE: five fixtures, each a byte-for-byte copy of the positive with
     exactly one field changed, MUST fail validation:
       - neg-untiered-claim.json: claim-1 missing `tier`.
       - neg-met-with-sufficiency-gap.json: claim-1 keeps verdict `met` with
         sufficiency changed to `GAP` (spec section 1's binding rule).
       - neg-aggregate-without-coverage.json: `aggregate.coverage` removed.
       - neg-contract-ref-missing.json: claim-1 missing `contract_ref`.
       - neg-disclosure-carrier-under-withheld.json: claim-3's presentation
         changed from `analysis` to `disclosure` while `status` stays
         `WITHHELD` (spec section 2's disclosure-policy gate).
  3. MUTANT CHECK: each negative's rejection is
     re-tested with the specific schema rule it depends on stripped out. With
     the rule removed, the SAME fixture MUST validate -- proving the check
     above can actually fail, not just report green by construction. The
     rule is then restored in memory (the committed schema file is never
     modified) and re-verified red.
  4. CLAIM TYPES, reconcile and close both normative (the 2026-09-25
     ruling -- "close +
     reconcile as claim types in result v0"): five more positives
     (pos-example-org-reconcile-result, pos-example-org-close-agreed-result,
     pos-example-org-close-unilateral-result, pos-example-org-close-unilateral-named-peer-
     result, pos-example-org-close-contested-result -- the Evidence Layer's three
     Close states, read from links; UNILATERAL both with and without the
     peer named, since `peer` / `peer_close_ref` are OPTIONAL there, as
     close-v1's unconditional peer-Close link has them) MUST validate, and
     four more negatives MUST fail, each with its own mutant check:
       - neg-close-agreed-without-peer.json: close-1 is AGREED but `peer`
         is removed (CloseClaim's AGREED-or-CONTESTED rule).
       - neg-close-contested-without-peer-close-ref.json: close-1 is
         CONTESTED but `peer_close_ref` (the rebutting record, by digest)
         is removed (same rule). There is deliberately NO negative for a
         UNILATERAL close that names a peer or cites one: the schema
         permits both; that such a row never READS as agreement is
         capsule-viewer's rule, pinned there.
       - neg-reconcile-tallies-missing-state.json: reconcile-1's
         tallies.unresolved removed (all six states required; absent is
         never zero; keys as schemas/judge/close-v1.json spells them).
       - neg-unrecognized-claim-type.json: claim-1 given `type:
         "adjudication"`, outside ClaimType's closed enum. The schema is
         closed-world so it fails HERE; rendering the same document as an
         "unrecognized" row (never dropped) is capsule-viewer's job and is
         pinned by that repo's tests, not this checker.
  5. CLOSE STATE IS DERIVABLE (otherwise a contested close relabelled
     'agreed' would validate). The schema
     cannot see across records, so this checker walks links: every close
     fixture ships `<name>.records.json`, the record headers its close claim
     cites, and for each `type: close` claim the checker (a) resolves
     `close.close_ref` to a record by json_digest, (b) reads every
     `acknowledges` / `rebuts` link in the sidecar that targets that digest,
     (c) derives the state -- any `rebuts` => CONTESTED, else any
     `acknowledges` => AGREED, else UNILATERAL -- and (d) FAILS the claim
     when the asserted `close_state` differs, or when an AGREED/CONTESTED
     claim's `peer_close_ref` is not the digest of a record carrying that
     link. Every close positive MUST pass the walk (a close positive with no
     sidecar is a finding, not a skip), and:
       - neg-close-agreed-relabelled-contested.json: the CONTESTED positive
         with close_state relabelled AGREED, nothing else changed, same
         records. It MUST validate clean against the schema (the hole) and
         MUST be rejected by the walk; its mutant check flips the walk to
         trust the asserted field (the pre-review behaviour) and confirms
         the same fixture then passes, then restores the walk and re-rejects.
  6. THREE MORE CLOSE RULES, one
     schema negative and three link negatives, each with its own mutant:
       - COUNTERPARTY: an `acknowledges` / `rebuts` link makes a state only
         when the linking record's `book_id` is present and differs from
         the cited Close's `book_id` (the store identity the evidence-book
         header carries; the -00 draft's header names no store field and
         its `principal_ref` is opaque). A link from the Close's own book is
         ignored. neg-close-agreed-self-acknowledged.json (schema-valid) is
         rejected as UNILATERAL; its mutant is a walk that counts any link
         whatever its book (`ignore_counterparty`).
       - REFS RESOLVE INSIDE evidence[]: `close_ref.digest` and, when
         present, `peer_close_ref.digest` MUST be among the claim's
         `evidence[]` digests. neg-close-ref-not-in-evidence.json and
         neg-close-peer-ref-not-in-evidence.json (schema-valid) are each
         rejected; their mutant skips the membership check
         (`skip_evidence_membership`).
       - CONTESTED IS NEVER met: the schema's Claim rule forbids verdict
         `met` when close.close_state is CONTESTED
         (neg-close-contested-verdict-met.json, a schema negative with the
         usual strip-the-rule mutant), and the walk applies the same rule
         to the RECOMPUTED state, so relabelling the state away does not
         rescue `met`. The CONTESTED positive now carries `not_met`.
  7. THE COUNTERPARTY RULE: neither book_id nor signer alone is enough,
     since a producer can mint a second book or a second key equally
     easily. The counterparty rule is now three-part, and this
     checker enforces the two parts a record header can show:
       (1) the linking record's `book_id` is present and differs from the
           cited Close's `book_id`;
       (2) the linking record's `book_id` equals the Close claim's named
           `peer` (the record header carries no peer field; the claim's
           `close.peer` is the named peer);
       (3) the linking record is signed under a different key than the
           Close -- NOT checked here: the header carries no signer. Until
           the contract pins the peer's key, a second book named as the
           peer and signed under a second key still passes this check.
     A Close with no `book_id` accepts no linker at all (UNILATERAL at
     best). AGREED therefore means "acknowledged by the named peer's book
     under a different key", not "by an independent party", until the
     contract pins the peer's key. Two more link negatives, each with its
     own mutant:
       - neg-close-agreed-third-book.json: the acknowledging record is from
         a third book (`example-org-audit`, seq 7) that is not the named peer
         `example-org-sor`. Rule (1) passes, rule (2) fails; the walk reads
         UNILATERAL. Mutant `ignore_named_peer`: the second-pass walk, which
         required only a different book.
       - neg-close-agreed-bookless-close.json: the cited Close carries no
         `book_id` at all; the named peer's record acknowledges it. Rejected
         as UNILATERAL: nothing can be a counterparty to a Close that names
         no book. Mutant `accept_bookless_close`: a walk that lets rules (1)
         and (2) run against a missing book (`book != None` is true for any
         book, so the named peer's link counts).

  8. THE x- EXTENSION SLOT (spec section 8a): the document and each claim
     admit members named `x-...`, and everything else stays closed.
       - POSITIVE: pos-example-org-extended-result (`x-judge-pin` on claim-2,
         `x-judged-selection` on the document) and
         pos-judge-producer-x-judge-result (a judging producer's output with
         its judge members renamed into the slot) validate. Each has a
         mutant per level that removes that level's slot, and the fixture
         MUST then fail. This proves both levels are load-bearing.
       - NEGATIVE: neg-unprefixed-document-member (a bare `judged_selection`
         on the document), neg-unprefixed-claim-member (a bare `rule_id` on
         claim-2) and neg-judge-producer-unprefixed-result (the producer's
         output as written) MUST fail. Their mutant widens the slot at the
         offending level to admit any name, and the fixture MUST then
         validate.
       - ADDITIVE: every other committed fixture gets the same verdict
         (valid or rejected) from the schema with both slots removed. Those
         fixtures carry no x- member, so this is a guard against a slot
         written too wide (a pattern matching every name), not a proof
         over documents in general. The proof is that patternProperties
         `^x-` touches only `x-` names.
       - EXTENSION SCOPE: x- members on every claim of the reconcile
         positive validate. An x- member inside a typed body does not.
       - IGNORED: stripping every x- member from
         pos-example-org-extended-result gives exactly
         pos-example-org-claims-result. Adding x- members to every close
         positive leaves the link walk's findings unchanged.
  9. PROPOSED coverage_report (spec section 7.1): one more positive,
     pos-example-org-coverage-result (the claims positive plus a per-requirement
     coverage section), MUST validate and pass the cross-element coverage
     check. Five schema negatives MUST fail, each with a strip-the-rule
     mutant:
       - neg-coverage-satisfied-with-gap: a SATISFIED row carries a gap.
       - neg-coverage-not-found-source-with-records: a source is NOT_FOUND
         while still counting a record.
       - neg-coverage-gap-remedy-absent: a gap's `remedy` key is removed
         ("no remedy" is an explicit null, never an absent key).
       - neg-coverage-unknown-epistemic-type: a source typed outside the
         closed set.
       - neg-coverage-uppercase-epistemic-type: a known type written in
         upper case; the tokens are lower case only. The checker also pins
         $defs.EpistemicType to schemas/vendor/epistemic-types.json exactly.
     Two negatives validate against the schema and are rejected by the
     cross-element check, each with a check mutant:
       - neg-coverage-correlated-counted-as-met: req-claim-1's records
         relabelled as one producer's, independence.met left true. Records
         from one producer correlate, they do not corroborate. Mutant
         `count_records`: independence reached by counting records.
       - neg-coverage-summary-does-not-recompute: summary.satisfied 3 over
         two SATISFIED rows. Mutant `trust_summary`: no recompute.
  10. PROPOSED aggregate.coverage_declaration (spec section 7.2): one more
     positive, pos-example-org-coverage-declaration-result (the claims
     positive with the aggregate's coverage kind), MUST validate, and with
     the member removed MUST equal the claims positive byte for byte. One
     schema negative MUST fail, with a strip-the-rule mutant:
       - neg-coverage-declaration-unknown-kind: kind `complete`, outside the
         closed CoverageKind enum.
     The never-stronger-than-the-evidence rule needs the evidence sets; its
     vector is vectors/coverage-declaration-v0/aggregate-stronger-than-evidence.
  11. Traceability (spec sections 1 and 2): pos-example-org-recorded-absence-result
     (the claims positive with claim-3 a story claim about a recorded absence,
     citing the absence record by digest) MUST validate. One schema negative
     MUST fail, with a strip-the-rule mutant:
       - neg-claim-evidence-empty: the same claim with `evidence: []`.
  12. Coverage counts evaluations, one per claim (spec section 3):
     pos-example-org-repeated-requirement-result (two claims of one
     requirement, one met and one not_met) MUST validate, and every positive's
     `evaluated_population` MUST equal its in-force claim count and
     `unknown_count` its in-force UNKNOWN claims (section 4.3). `excluded_not_applicable` has no claim and is not
     recomputed.
  13. The fourth verdict and applicability (spec sections 4.2, 4.3): the
     out_of_scope, close-switched-on and applicability positives MUST
     validate and pass revision_findings; the eight schema negatives MUST
     fail, each with a strip-the-rule mutant; the REVISION_NEGATIVES MUST
     pass the schema and fail revision_findings, each flipped by its mutant.
     The as-of date (applicability_as_of, section 4.3): three positives (as
     of a date before generated_at, at the UTC-date bound, and on a Result
     with no dated claim) MUST pass, and four REVISION_NEGATIVES MUST fail:
     neg-as-of-ignored (the aggregate judged as of generated_at; mutant
     `as_of_generated_at`), neg-as-of-after-generated-at (mutant
     `skip_as_of_bound`), neg-as-of-not-a-date and
     neg-as-of-generated-at-unparseable (mutant `skip_date_parse`). One
     schema negative: neg-as-of-not-a-string (applicability_as_of a number;
     mutant: the member without its `type`).
  14. Which requirements the run covered (spec section 3):
     pos-example-org-requirements-covered-result (the claims positive listing
     its three claimed requirements and req-claim-4, its one exclusion) MUST
     validate and pass revision_findings. One schema negative MUST fail, with
     a strip-the-rule mutant:
       - neg-requirements-covered-duplicate: req-claim-4 listed twice.
     Two REVISION_NEGATIVES MUST pass the schema and fail revision_findings,
     each flipped by the mutant `skip_covered`:
       - neg-requirements-covered-omits-claimed: claim-2's requirement left
         out of the list.
       - neg-requirements-covered-unaccounted: excluded_not_applicable 0, so
         nothing accounts for req-claim-4, which no claim cites.
  15. Patterns are ECMA-262's (JSON Schema 2020-12, section 6.3.3 of the
     validation vocabulary): this checker validates with its own `pattern`
     keyword, which reads `$` and `\s` as ECMA-262 does (`_ecma_regex`), not
     as Python's `re` does. Four schema negatives MUST fail, each with the
     mutant that reads `pattern` with plain `re.search` and accepts it:
       - neg-digest-trailing-newline: claim-1's first evidence digest ends
         in "\n" (Python's `$` matches before a final newline).
       - neg-applies-from-trailing-newline: claim-2's applies_from ends in
         "\n" (same).
       - neg-as-of-trailing-newline: the document's applicability_as_of
         ends in "\n" (same).
       - neg-contract-ref-ecma-whitespace: claim-1's contract_ref ends in
         U+FEFF (ECMA-262 whitespace; not in Python's `\s`).
     The converse case, a contract_ref holding U+001C (in Python's `\s`,
     not ECMA-262's), MUST validate, and plain `re` MUST refuse it.
  16. The plan and dataset digests (spec section 7.3): one positive,
     pos-example-org-dataset-result (the claims positive with plan_ref and
     dataset_ref naming the company-held evidence-dataset case pos-window-and-exclusion),
     MUST validate, and with both removed MUST equal the claims positive
     byte for byte. Two schema negatives MUST fail, each with a
     strip-the-rule mutant:
       - neg-dataset-ref-without-plan-ref: dataset_ref alone
         (EvidenceResult's dependentRequired).
       - neg-plan-ref-inline-plan: the plan itself in place of its digest
         (plan_ref's closed DigestRef).
     Whether the dataset is what the plan selects is
     check_evidence_dataset_examples.py's.
  17. The fixtures' Closes are close/v1 (spec section 4.1): in every
     `.records.json` sidecar, each `record_type: close` record's statement
     MUST validate against schemas/judge/close-v1.json, and each close
     claim's `period` MUST equal the period of the Close its `close_ref`
     cites. This checks the fixtures, not a verifier rule: section 4.1's
     verifier reads only the cited Close's header. Two in-memory mutants
     prove the check can fail: the AGREED positive's cited Close with
     `head` removed MUST be reported CLOSE-NOT-V1, and its claim with a
     different `period` MUST be reported CLOSE-PERIOD.

  18. CALIBRATION CLAIMS (spec section 4.1): pos-example-org-calibration-result
     (claim-1, claim-2 and calibration-1, which cites one
     calibration-summary/v1 record and two human-rating/v1 records) MUST
     validate and pass the calibration evidence check over its
     `.records.json`. A calibration claim's evidence[] cites exactly one
     calibration-summary/v1 record and otherwise only human-rating/v1
     records, read by each cited record's `record_version`; the schema
     cannot see the records, so three negatives pass the schema and fail
     this check, each flipped by its mutant:
       - neg-calibration-without-summary (ratings only) and
         neg-calibration-two-summaries: mutant `skip_summary_count`.
       - neg-calibration-cites-other-record (a record with no judge
         record_version): mutant `any_record_kind`.
     Two schema negatives MUST fail, each with a strip-the-rule mutant:
       - neg-calibration-with-close-body: the type <-> body binding.
       - neg-out-of-scope-on-calibration-claim: the out_of_scope rule.
     Every judge record in a calibration sidecar MUST validate against its
     schemas/judge/ schema (a fixture check, not a verifier rule).

  19. REASON (spec section 4.4): pos-example-org-reason-result (three
     registered tokens) and pos-example-org-reason-unregistered-result (the
     fourth, plus an unregistered token, which is valid) MUST validate, and
     each without `reason` MUST be pos-example-org-claims-result byte for
     byte. Eight schema negatives MUST fail, each with a strip-the-rule
     mutant: neg-reason-uppercase (the grammar), neg-reason-trailing-newline
     (the grammar read as ECMA-262, item 15), neg-reason-list (one
     string), neg-reason-capsule-code-on-satisfied-claim and
     neg-reason-counterparty-code-on-unavailable-claim (the registry rows),
     neg-reason-on-countersigned-claim, neg-reason-on-out-of-scope-claim and
     neg-reason-on-close-claim (the placement rule). Display-only: adding a
     permitted reason to every eligible claim of every fixture MUST leave
     its schema errors and every cross-element finding unchanged; a mutant
     shows the comparison sees a refused reason.

  20. SUBJECT BUNDLE (spec section 4.5): pos-example-org-subject-bundle-result
     MUST validate, and without `subject_bundle` MUST be
     pos-example-org-claims-result byte for byte. Five schema negatives MUST
     fail, each with a mutant that opens the member: neg-subject-bundle-string,
     -uppercase, -other-alg, -extra-member and -list (the digest-ref shape, one
     per claim). Display-only: adding a valid subject_bundle to every claim of
     every fixture MUST leave its schema errors and every cross-element
     finding unchanged; a mutant shows the comparison sees a malformed one.
     binding/subject-bundle.json: each case's bundle_digest MUST be the
     bundle digest of its bundle_text, and its `expect` MUST follow the
     section's comparison (unbound, not_carried, matched or different).

Usage:
    python3 schemas/check_evidence_result_examples.py       # from repo root
    python3 check_evidence_result_examples.py                # from schemas/

Exit 0: every check above passed. Exit 1: a finding was printed. Exit 2: a
harness error (missing dependency, missing fixture).

NOT covered here (explicitly named, not silently skipped):
  - `generated_at`'s "format": "date-time" keyword is annotation-only under
    python-jsonschema's default Draft202012Validator (no FormatChecker is
    attached) -- a garbage generated_at value currently validates clean.
    Same caveat evidence-plan-ir-v0.md's checker documents; not a defect
    introduced here.
  - Claim `id` uniqueness within a Result is a cross-element constraint
    plain JSON Schema cannot express (spec section 4); the TypeScript reader
    enforces it, this checker does not. The bucket partition (every in-force
    claim in the bucket of its verdict, a later claim in none) is checked
    here by revision_findings (item 13).
  - The one-directional disclosure gate (disclosure-carrier status is
    restricted; analysis/story are not) is exercised by exactly one negative
    fixture (kind: disclosure under WITHHELD). The converse -- an
    analysis/story carrier used when disclosure would have been legal -- is
    valid by design (spec section 6) and is not a rejection case.
"""
from __future__ import annotations

import copy
import functools
import json
import re
import sys
from datetime import date, datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _result_types import ClaimDoc, EvidenceResultDoc, RecordDoc  # noqa: E402

SCHEMAS_DIR = (
    Path(__file__).parent
    if Path(__file__).parent.name == "schemas"
    else Path(__file__).parent / "schemas"
)
VECTORS_DIR = SCHEMAS_DIR.parent / "vectors" / "evidence-result"
SCHEMA_PATH = SCHEMAS_DIR / "evidence-result-v0.json"
CLOSE_V1_SCHEMA_PATH = SCHEMAS_DIR / "judge" / "close-v1.json"
CALIBRATION_SUMMARY = "calibration-summary/v1"
HUMAN_RATING = "human-rating/v1"
JUDGE_RECORD_SCHEMA_PATHS = {
    CALIBRATION_SUMMARY: SCHEMAS_DIR / "judge" / "calibration-summary-v1.json",
    HUMAN_RATING: SCHEMAS_DIR / "judge" / "human-rating-v1.json",
}

# The link walk keys the sidecar's records by this repository's own
# canonicalization (lowercase-hex SHA-256 of UTF8(JCS(record))) -- the same
# json_digest the generator used to write every digest the fixtures cite.
sys.path.insert(0, str(SCHEMAS_DIR.parent / "python"))
from agent_action_capsule.canonical import json_digest

# Negatives that VALIDATE against the schema and are rejected only by the
# close-state link walk (checks 5 and 6). Kept apart from NEGATIVES on
# purpose: a schema rejection here would mean the fixture no longer
# demonstrates the hole it exists to pin. Each names the walk MUTANT that
# must flip it (the verifier behaviour the rule replaced) and a label.
LINK_NEGATIVES = [
    (
        "neg-close-agreed-relabelled-contested",
        "trust_asserted",
        "the walk trusting the asserted close_state",
    ),
    (
        "neg-close-agreed-self-acknowledged",
        "ignore_counterparty",
        "the walk counting a link from the Close's own book",
    ),
    (
        "neg-close-ref-not-in-evidence",
        "skip_evidence_membership",
        "the close_ref/peer_close_ref-in-evidence[] check",
    ),
    (
        "neg-close-peer-ref-not-in-evidence",
        "skip_evidence_membership",
        "the close_ref/peer_close_ref-in-evidence[] check",
    ),
    (
        "neg-close-agreed-third-book",
        "ignore_named_peer",
        "the linking book must be the claim's named peer",
    ),
    (
        "neg-close-agreed-bookless-close",
        "accept_bookless_close",
        "a Close with no book_id accepts no linker",
    ),
]

WALK_MUTANTS = (
    "trust_asserted",
    "ignore_counterparty",
    "skip_evidence_membership",
    "ignore_named_peer",
    "accept_bookless_close",
)

CLOSE_LINK_TYPES = ("acknowledges", "rebuts")

# Negatives that VALIDATE against the schema and are rejected only by the
# calibration evidence check (item 18), each with the mutant that flips it.
CALIBRATION_NEGATIVES = [
    ("neg-calibration-without-summary", "skip_summary_count", "the exactly-one-summary rule"),
    ("neg-calibration-two-summaries", "skip_summary_count", "the exactly-one-summary rule"),
    ("neg-calibration-cites-other-record", "any_record_kind", "the cited-record-kind rule"),
]

CALIBRATION_MUTANTS = ("skip_summary_count", "any_record_kind")

# The record-header field that identifies the store a record was committed
# in -- the evidence-book HeaderMember's `book_id`, the shape every sidecar
# here carries. draft-mih-agent-evidence-layer-00's own header names no
# store field (its `principal_ref` is opaque and host-defined, and a store
# needs none for its own records); the Close rule there is stated at store
# level ("a record from the counterparty"), so this is the field the
# counterparty check keys on.
COUNTERPARTY_FIELD = "book_id"


def _records_for(name: str) -> list[RecordDoc] | None:
    path = VECTORS_DIR / f"{name}.records.json"
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def derive_close_state(
    records_by_digest: dict[str, RecordDoc],
    close_digest: str,
    peer: str | None,
    mutant: str | None = None,
) -> tuple[str, dict[str, set[str]], dict[str, set[str]]]:
    """(state, {counterparty record digest: {link types}}, {ignored record
    digest: {link types}}) read from the inbound `acknowledges` / `rebuts`
    links at `close_digest` -- spec section 4.1's rule: any `rebuts` =>
    CONTESTED; else any `acknowledges` => AGREED; else UNILATERAL. Never
    reads a state field from any record. A link counts only from a
    COUNTERPARTY (all of):
      (1) the linking record's `book_id` is present and differs from the
          Close's;
      (2) it equals `peer`, the Close claim's named peer (`close.peer`);
      (3) [not visible here] the record is signed under a different key --
          not checked by this walk.
    A Close with no `book_id` accepts no linker: every link is returned as
    ignored and the state is UNILATERAL. Mutants (each the walk a rule
    replaced): `ignore_counterparty` counts every link; `ignore_named_peer`
    requires only a different book (the second-pass walk);
    `accept_bookless_close` runs (1) and (2) against a Close with no book."""
    close_book = records_by_digest[close_digest].get(COUNTERPARTY_FIELD)
    linking: dict[str, set[str]] = {}
    ignored: dict[str, set[str]] = {}
    for digest, record in records_by_digest.items():
        book = record.get(COUNTERPARTY_FIELD)
        if mutant == "ignore_counterparty":
            counterparty = True
        elif close_book is None and mutant != "accept_bookless_close":
            counterparty = False
        else:
            counterparty = book is not None and book != close_book
            if mutant != "ignore_named_peer":
                counterparty = counterparty and book == peer
        for link in record.get("links") or []:
            if link.get("target") == close_digest and link.get("type") in CLOSE_LINK_TYPES:
                (linking if counterparty else ignored).setdefault(digest, set()).add(link["type"])
    types = set().union(*linking.values()) if linking else set()
    if "rebuts" in types:
        state = "CONTESTED"
    elif "acknowledges" in types:
        state = "AGREED"
    else:
        state = "UNILATERAL"
    return state, linking, ignored


def close_state_findings(
    name: str, doc: EvidenceResultDoc, records: list[RecordDoc], mutant: str | None = None
) -> list[str]:
    """Findings from recomputing every close claim's state from `records`.
    `mutant` names a verifier behaviour a rule replaced, used only to prove
    that rule load-bearing: `trust_asserted` resolves close_ref but never
    walks a link (the pre-review verifier); `ignore_counterparty` counts a
    link from the Close's own book; `skip_evidence_membership` never holds
    close_ref / peer_close_ref to the claim's evidence[]; `ignore_named_peer`
    counts a link from any other book, not only the claim's named peer;
    `accept_bookless_close` lets a Close with no book_id take a linker."""
    if mutant is not None and mutant not in WALK_MUTANTS:
        raise ValueError(f"unknown walk mutant {mutant!r}")
    findings = []
    by_digest = {json_digest(record): record for record in records}
    for index, claim in enumerate(doc.get("claims", [])):
        if claim.get("type") != "close":
            continue
        close = claim.get("close") or {}
        asserted = close.get("close_state")
        close_digest = (close.get("close_ref") or {}).get("digest")
        peer_digest = (close.get("peer_close_ref") or {}).get("digest")
        # Both refs resolve inside evidence[] (2026-09-28): a claim reports
        # only on a Close, and cites only a state-making record, that it
        # puts in evidence.
        if mutant != "skip_evidence_membership":
            in_evidence = {ref.get("digest") for ref in claim.get("evidence") or []}
            for field, digest in (("close_ref", close_digest), ("peer_close_ref", peer_digest)):
                if digest is not None and digest not in in_evidence:
                    findings.append(
                        f"{name}: claims[{index}].close.{field} ({digest[:12]}...) does not "
                        f"resolve inside the claim's evidence[]"
                    )
        if close_digest not in by_digest:
            findings.append(
                f"{name}: claims[{index}].close.close_ref names no record in "
                f"{name}.records.json -- the state cannot be recomputed"
            )
            continue
        if mutant == "trust_asserted":
            # The mutant verifier: it never walks a link, so it has nothing
            # to compare the field against and nothing to hold
            # peer_close_ref to -- every check below is the walk.
            continue
        derived, linking, ignored = derive_close_state(
            by_digest, close_digest, close.get("peer"), mutant=mutant
        )
        if derived != asserted:
            read = ", ".join(sorted(t for ts in linking.values() for t in ts)) or "no counterparty acknowledges/rebuts link"
            if ignored:
                why = (
                    f"the Close carries no {COUNTERPARTY_FIELD}, so nothing can be its counterparty"
                    if by_digest[close_digest].get(COUNTERPARTY_FIELD) is None
                    else f"a record in the Close's own {COUNTERPARTY_FIELD}, with none, or not the named peer"
                )
                read += f"; ignored {', '.join(sorted(t for ts in ignored.values() for t in ts))} from {why}"
            findings.append(
                f"{name}: claims[{index}].close.close_state is asserted {asserted} but the "
                f"cited Close's inbound links read {derived} ({read})"
            )
            continue
        # A CONTESTED Close is never met (2026-09-28) -- applied to the
        # RECOMPUTED state, so the schema's rule on the asserted field
        # cannot be dodged by relabelling.
        if derived == "CONTESTED" and claim.get("verdict") == "met":
            findings.append(
                f"{name}: claims[{index}] is CONTESTED by the cited Close's inbound links "
                f"but carries verdict `met` -- a contested Close never counts as met"
            )
        if derived in ("AGREED", "CONTESTED"):
            wanted = "acknowledges" if derived == "AGREED" else "rebuts"
            if wanted not in linking.get(peer_digest, set()):
                findings.append(
                    f"{name}: claims[{index}].close.peer_close_ref is not the digest of a "
                    f"counterparty record carrying the `{wanted}` link that makes this Close {derived}"
                )
    return findings

def calibration_findings(
    name: str, doc: EvidenceResultDoc, records: list[RecordDoc], mutant: str | None = None
) -> list[str]:
    """Spec section 4.1: every calibration claim's evidence[] cites exactly
    one calibration-summary/v1 record and otherwise only human-rating/v1
    records, each read by its `record_version` from `records` (keyed by
    json_digest). A digest cited twice is one citation. Mutants:
    `skip_summary_count` accepts any number of summaries; `any_record_kind`
    accepts a cited record of any kind."""
    if mutant is not None and mutant not in CALIBRATION_MUTANTS:
        raise ValueError(f"unknown calibration mutant {mutant!r}")
    findings = []
    by_digest = {json_digest(record): record for record in records}
    for index, claim in enumerate(doc.get("claims", [])):
        if claim.get("type") != "calibration":
            continue
        cited = list(dict.fromkeys(ref.get("digest") for ref in claim.get("evidence") or []))
        summaries = 0
        for digest in cited:
            record = by_digest.get(digest)
            if record is None:
                findings.append(
                    f"{name}: claims[{index}] cites {str(digest)[:12]}..., which names no record in "
                    f"{name}.records.json -- its kind cannot be read"
                )
                continue
            kind = record.get("record_version")
            if kind == CALIBRATION_SUMMARY:
                summaries += 1
            elif kind != HUMAN_RATING and mutant != "any_record_kind":
                findings.append(
                    f"{name}: claims[{index}] cites {digest[:12]}..., a record of kind {kind!r}; a "
                    f"calibration claim cites only {CALIBRATION_SUMMARY} and {HUMAN_RATING} records"
                )
        if summaries != 1 and mutant != "skip_summary_count":
            findings.append(
                f"{name}: claims[{index}] cites {summaries} {CALIBRATION_SUMMARY} record(s); a "
                "calibration claim cites exactly one"
            )
    return findings


POSITIVE_RESULT = "pos-example-org-claims-result"

# Claim types (2026-09-25 ruling; reconcile and close both normative):
# every positive keeps the
# untouched requirement claim-1 beside its typed claims -- one typed claim
# on each close positive, two on the reconcile positive (reconcile-1
# SATISFIED, reconcile-2 GAP).
POSITIVES = [
    POSITIVE_RESULT,
    "pos-example-org-reconcile-result",
    "pos-example-org-close-agreed-result",
    "pos-example-org-close-unilateral-result",
    "pos-example-org-close-unilateral-named-peer-result",
    "pos-example-org-close-contested-result",
    "pos-example-org-extended-result",
    "pos-judge-producer-x-judge-result",
    "pos-example-org-coverage-result",
    "pos-example-org-coverage-declaration-result",
    "pos-example-org-recorded-absence-result",
    "pos-example-org-repeated-requirement-result",
    "pos-example-org-out-of-scope-result",
    "pos-example-org-out-of-scope-empty-result",
    "pos-example-org-close-switched-on-result",
    "pos-example-org-applicability-result",
    "pos-example-org-applicability-boundary-result",
    "pos-example-org-applicability-in-force-result",
    "pos-example-org-applicability-as-of-result",
    "pos-example-org-applicability-as-of-boundary-result",
    "pos-example-org-applicability-as-of-undated-result",
    "pos-example-org-reconcile-later-result",
    "pos-example-org-reconcile-unresolved-result",
    "pos-example-org-requirements-covered-result",
    "pos-example-org-dataset-result",
    "pos-example-org-calibration-result",
    "pos-example-org-reason-result",
    "pos-example-org-reason-unregistered-result",
    "pos-example-org-subject-bundle-result",
]

# name -> (mutant description, path to the $defs entry whose rule is
# stripped to prove the rejection is load-bearing)
NEGATIVES = [
    "neg-untiered-claim",
    "neg-met-with-sufficiency-gap",
    "neg-aggregate-without-coverage",
    "neg-contract-ref-missing",
    "neg-disclosure-carrier-under-withheld",
    "neg-close-agreed-without-peer",
    "neg-close-contested-without-peer-close-ref",
    "neg-reconcile-tallies-missing-state",
    "neg-unrecognized-claim-type",
    "neg-close-contested-verdict-met",
    "neg-unprefixed-document-member",
    "neg-unprefixed-claim-member",
    "neg-judge-producer-unprefixed-result",
    "neg-coverage-satisfied-with-gap",
    "neg-coverage-not-found-source-with-records",
    "neg-coverage-gap-remedy-absent",
    "neg-coverage-unknown-epistemic-type",
    "neg-coverage-uppercase-epistemic-type",
    "neg-coverage-declaration-unknown-kind",
    "neg-claim-evidence-empty",
    "neg-out-of-scope-without-switch",
    "neg-out-of-scope-bucket-absent",
    "neg-out-of-scope-bucket-without-switch",
    "neg-out-of-scope-with-gap",
    "neg-out-of-scope-not-applicable-carrier",
    "neg-satisfied-not-evaluable",
    "neg-not-applicable-verdict",
    "neg-out-of-scope-on-reconcile-claim",
    "neg-requirements-covered-duplicate",
    "neg-digest-trailing-newline",
    "neg-applies-from-trailing-newline",
    "neg-as-of-not-a-string",
    "neg-as-of-trailing-newline",
    "neg-contract-ref-ecma-whitespace",
    "neg-dataset-ref-without-plan-ref",
    "neg-plan-ref-inline-plan",
    "neg-calibration-with-close-body",
    "neg-out-of-scope-on-calibration-claim",
    "neg-reason-uppercase",
    "neg-reason-trailing-newline",
    "neg-reason-list",
    "neg-reason-capsule-code-on-satisfied-claim",
    "neg-reason-counterparty-code-on-unavailable-claim",
    "neg-reason-on-countersigned-claim",
    "neg-reason-on-out-of-scope-claim",
    "neg-reason-on-close-claim",
    "neg-subject-bundle-string",
    "neg-subject-bundle-uppercase",
    "neg-subject-bundle-other-alg",
    "neg-subject-bundle-extra-member",
    "neg-subject-bundle-list",
]

# Spec section 4.4: each reason positive and the positive it is a copy of;
# removing `reason` from every claim MUST give that source byte for byte.
REASON_SOURCES = {
    "pos-example-org-reason-result": "pos-example-org-claims-result",
    "pos-example-org-reason-unregistered-result": "pos-example-org-claims-result",
}
# The registered tokens of section 4.4's table, by the claims they may sit on.
REASON_CAPSULE = ("capsule_signature_did_not_verify", "capsule_signer_not_trusted")
REASON_COUNTERPARTY = ("counterparty_leg_signature_did_not_verify", "counterparty_leg_signer_not_trusted")


def _with_permitted_reasons(doc: object) -> object:
    """`doc` with a registered `reason` added to every claim section 4.4
    admits one on, and every other claim untouched: a capsule_* token where
    sufficiency is not SATISFIED, a counterparty_leg_* token on a met or
    not_met claim graded below countersigned. Requirement claims only."""
    doc = copy.deepcopy(doc)
    claims = doc.get("claims") if isinstance(doc, dict) else None
    for claim in claims if isinstance(claims, list) else []:
        if not isinstance(claim, dict) or claim.get("type", "requirement") != "requirement":
            continue
        if claim.get("sufficiency") != "SATISFIED":
            claim["reason"] = REASON_CAPSULE[1]
        elif claim.get("verdict") in ("met", "not_met") and claim.get("grade") != "countersigned":
            claim["reason"] = REASON_COUNTERPARTY[1]
    return doc


def _without_reasons(doc: object) -> object:
    doc = copy.deepcopy(doc)
    claims = doc.get("claims") if isinstance(doc, dict) else None
    for claim in claims if isinstance(claims, list) else []:
        if isinstance(claim, dict):
            claim.pop("reason", None)
    return doc

# Spec section 4.5: the subject_bundle positive and the positive it is a copy
# of; removing `subject_bundle` from every claim MUST give that source.
SUBJECT_BUNDLE_SOURCES = {
    "pos-example-org-subject-bundle-result": "pos-example-org-claims-result",
}
SUBJECT_BUNDLE_NEGATIVES = (
    "neg-subject-bundle-string",
    "neg-subject-bundle-uppercase",
    "neg-subject-bundle-other-alg",
    "neg-subject-bundle-extra-member",
    "neg-subject-bundle-list",
)
# Any well-formed digest-ref: section 4.5 admits one on every claim.
SUBJECT_BUNDLE_SAMPLE = {"digest_alg": "SHA-256", "digest": "0" * 63 + "1"}


def _with_subject_bundles(doc: object) -> object:
    doc = copy.deepcopy(doc)
    claims = doc.get("claims") if isinstance(doc, dict) else None
    for claim in claims if isinstance(claims, list) else []:
        if isinstance(claim, dict):
            claim["subject_bundle"] = copy.deepcopy(SUBJECT_BUNDLE_SAMPLE)
    return doc


def _without_subject_bundles(doc: object) -> object:
    doc = copy.deepcopy(doc)
    claims = doc.get("claims") if isinstance(doc, dict) else None
    for claim in claims if isinstance(claims, list) else []:
        if isinstance(claim, dict):
            claim.pop("subject_bundle", None)
    return doc


def _binding_outcome(case: dict) -> str:
    """Section 4.5's comparison, from the case's own fields."""
    ref = case.get("subject_bundle")
    if ref is None:
        return "unbound"
    if case.get("bundle_text") is None:
        return "not_carried"
    return "matched" if case.get("bundle_digest") == ref.get("digest") else "different"

# Section 15: the schema negatives Python's `re` would accept.
PATTERN_NEGATIVES = (
    "neg-digest-trailing-newline",
    "neg-applies-from-trailing-newline",
    "neg-as-of-trailing-newline",
    "neg-contract-ref-ecma-whitespace",
    "neg-reason-trailing-newline",
)

# Spec sections 3, 4.2 and 4.3: cross-element negatives that pass the schema
# and fail revision_findings, each with the mutant that switches its rule off.
REVISION_NEGATIVES = [
    ("neg-out-of-scope-listed-in-met", "trust_buckets", "the bucket partition"),
    ("neg-later-claim-in-bucket", "trust_buckets", "the bucket partition"),
    ("neg-switch-disagrees-in-row", "skip_rows", "the one-value-per-requirement rule"),
    ("neg-applies-from-disagrees-in-row", "skip_rows", "the one-value-per-requirement rule"),
    ("neg-later-claim-in-population", "population_all_claims", "counting in-force claims only"),
    ("neg-later-unknown-counted", "unknown_all_claims", "counting in-force claims only"),
    ("neg-not-yet-in-force-absent", "skip_later_count", "the not_yet_in_force count"),
    ("neg-not-yet-in-force-wrong", "skip_later_count", "the not_yet_in_force count"),
    ("neg-generated-at-unparseable", "skip_date_parse", "the date parse"),
    ("neg-applies-from-not-a-date", "skip_date_parse", "the date parse"),
    ("neg-generated-at-impossible", "skip_date_parse", "the date parse"),
    ("neg-generated-at-without-seconds", "skip_date_parse", "the date parse"),
    ("neg-not-yet-in-force-without-later", "skip_later_count", "the not_yet_in_force count"),
    ("neg-as-of-ignored", "as_of_generated_at", "judging as of applicability_as_of"),
    ("neg-as-of-after-generated-at", "skip_as_of_bound", "the as-of bound"),
    ("neg-as-of-not-a-date", "skip_date_parse", "the date parse"),
    ("neg-as-of-generated-at-unparseable", "skip_date_parse", "the date parse"),
    ("neg-requirements-covered-omits-claimed", "skip_covered", "the requirements_covered rules"),
    ("neg-requirements-covered-unaccounted", "skip_covered", "the requirements_covered rules"),
    ("neg-reconcile-sufficiency-gap-as-satisfied", "trust_sufficiency", "the sufficiency recompute"),
    ("neg-reconcile-sufficiency-gap-as-unknown", "trust_sufficiency", "the sufficiency recompute"),
    ("neg-reconcile-sufficiency-gap-as-insufficient", "trust_sufficiency", "the sufficiency recompute"),
    ("neg-reconcile-sufficiency-unknown-as-satisfied", "trust_sufficiency", "the sufficiency recompute"),
    ("neg-reconcile-sufficiency-unknown-as-gap", "trust_sufficiency", "the sufficiency recompute"),
    ("neg-reconcile-sufficiency-unknown-as-insufficient", "trust_sufficiency", "the sufficiency recompute"),
    ("neg-reconcile-sufficiency-satisfied-as-gap", "trust_sufficiency", "the sufficiency recompute"),
    ("neg-reconcile-sufficiency-satisfied-as-unknown", "trust_sufficiency", "the sufficiency recompute"),
    ("neg-reconcile-sufficiency-satisfied-as-insufficient", "trust_sufficiency", "the sufficiency recompute"),
]

# Section 8a: the two levels that carry the x- slot, as $defs names.
EXTENSION_LEVELS = ("EvidenceResult", "Claim")
EXTENSION_PATTERN = "^x-"

# Each slot positive and the levels where it carries an x- member. Removing
# the slot at any one of those levels MUST make it fail.
EXTENSION_POSITIVES = {
    "pos-example-org-extended-result": ("EvidenceResult", "Claim"),
    "pos-judge-producer-x-judge-result": ("EvidenceResult", "Claim"),
}

# Each slot negative and the one level whose closure rejects it. Widening the
# slot at that level to any name MUST make it validate.
EXTENSION_NEGATIVES = {
    "neg-unprefixed-document-member": "EvidenceResult",
    "neg-unprefixed-claim-member": "Claim",
    "neg-judge-producer-unprefixed-result": "Claim",
}


def _without_slot(schema: dict, levels: tuple[str, ...] = EXTENSION_LEVELS) -> dict:
    """The schema with the x- slot removed at `levels`: the pre-section-8a
    schema when `levels` is both."""
    mutant = copy.deepcopy(schema)
    for level in levels:
        del mutant["$defs"][level]["patternProperties"]
    return mutant


def _slot_open_to_any_name(schema: dict, level: str) -> dict:
    """The schema with `level`'s slot widened to every member name. The
    pattern `.*` matches any name, so nothing at that level is additional."""
    mutant = copy.deepcopy(schema)
    mutant["$defs"][level]["patternProperties"] = {".*": {}}
    return mutant


# `value` is any JSON value; the walk is shape-agnostic.
def _strip_extensions(value: object) -> object:
    """`value` with every x- member removed from the document and its claims,
    the two levels that admit one."""
    doc = json.loads(json.dumps(value))
    for claim in doc.get("claims", []):
        for key in [k for k in claim if k.startswith("x-")]:
            del claim[key]
    for key in [k for k in doc if k.startswith("x-")]:
        del doc[key]
    return doc

# PROPOSED coverage_report (spec section 7.1): negatives that VALIDATE
# against the schema and are rejected only by the cross-element coverage
# check. Each names the check MUTANT that must flip it and a label.
COVERAGE_NEGATIVES = [
    (
        "neg-coverage-correlated-counted-as-met",
        "count_records",
        "counting records instead of producers toward independence",
    ),
    (
        "neg-coverage-summary-does-not-recompute",
        "trust_summary",
        "taking summary as given instead of recomputing it",
    ),
]

_STATUS_TO_SUFFICIENCY = {
    "SATISFIED": "SATISFIED",
    "NOT_FOUND": "GAP",
    "INSUFFICIENT": "INSUFFICIENT",
    "UNKNOWN": "UNKNOWN",
}


# RFC 3339 section 5.6 with a required offset, the same grammar the TypeScript
# reader applies (ts/src/result-root.ts `utcDateOf`). A leap second (60) is
# not accepted.
RFC3339_WITH_OFFSET = re.compile(
    r"\A(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:[Zz]|([+-])(\d{2}):(\d{2}))\Z",
    re.ASCII,
)
CALENDAR_DATE = re.compile(r"\A(\d{4})-(\d{2})-(\d{2})\Z", re.ASCII)


def _calendar_date(value: str) -> date | None:
    match = CALENDAR_DATE.match(value)
    if match is None:
        return None
    try:
        return date(*(int(part) for part in match.groups()))
    except ValueError:
        return None


def _utc_date(generated_at: str) -> date | None:
    match = RFC3339_WITH_OFFSET.match(generated_at)
    if match is None:
        return None
    year, month, day, hours, minutes, seconds = (int(part) for part in match.groups()[:6])
    sign, offset_hours, offset_minutes = match.group(7), match.group(8), match.group(9)
    if hours > 23 or minutes > 59 or seconds > 59:
        return None
    if sign is not None and (int(offset_hours) > 23 or int(offset_minutes) > 59):
        return None
    try:
        local = datetime(year, month, day, hours, minutes, seconds)
    except ValueError:
        return None
    offset = timedelta(0)
    if sign is not None:
        offset = timedelta(hours=int(offset_hours), minutes=int(offset_minutes))
        if sign == "-":
            offset = -offset
    try:
        utc = local - offset
    except OverflowError:
        return None  # before 0001-01-01 or after 9999-12-31 in UTC
    return utc.date()


def revision_findings(doc: EvidenceResultDoc, *, mutant: str | None = None) -> list[str]:
    """Spec sections 3, 4.2 and 4.3's cross-element rules, and section 4.1's
    reconcile sufficiency, which the schema does not check: every in-force claim is in exactly the bucket of its
    verdict and a later claim in none; every claim of one requirement carries
    the same copied facts; coverage counts in-force claims, and
    not_yet_in_force the later ones; dates parse. ``mutant`` switches off one
    rule to prove a rejection is that rule's: ``trust_buckets``,
    ``skip_rows``, ``population_all_claims`` and ``unknown_all_claims`` (count
    every claim, as before section 4.3), ``skip_later_count``,
    ``skip_date_parse``, ``as_of_generated_at`` (ignore applicability_as_of),
    ``skip_as_of_bound`` (let it follow generated_at's date),
    ``skip_covered`` (section 3's requirements_covered rules) and
    ``trust_sufficiency`` (section 4.1's reconcile sufficiency)."""
    out: list[str] = []
    claims = doc["claims"]
    aggregate = doc["aggregate"]
    coverage = aggregate["coverage"]
    dated = [c for c in claims if "applies_from" in c]
    stated_as_of = doc.get("applicability_as_of")
    if mutant == "as_of_generated_at":
        stated_as_of = None  # the rule switched off: judged as of generated_at, as before section 4.3's as-of date
    later: set[str] = set()
    if (dated or stated_as_of is not None) and mutant == "skip_date_parse":
        # the rule switched off: dates compared as text, nothing parsed
        as_of_text = stated_as_of if stated_as_of is not None else doc["generated_at"][:10]
        later = {c["id"] for c in dated if c["applies_from"] > as_of_text}
    elif dated or stated_as_of is not None:
        as_of = _utc_date(doc["generated_at"])
        if as_of is None:
            out.append(f"generated_at {doc['generated_at']!r} is not an RFC 3339 date-time with an offset")
            return out
        if stated_as_of is not None:
            stated = _calendar_date(stated_as_of)
            if stated is None:
                out.append(f"applicability_as_of {stated_as_of!r} is not a calendar date")
                return out
            if stated > as_of and mutant != "skip_as_of_bound":
                out.append(f"applicability_as_of {stated_as_of} is after the UTC date of generated_at, {as_of}")
            as_of = stated
        for claim in dated:
            applies = _calendar_date(claim["applies_from"])
            if applies is None:
                out.append(f"{claim['id']}: applies_from {claim['applies_from']!r} is not a calendar date")
            elif applies > as_of:
                later.add(claim["id"])
    in_force = [c for c in claims if c["id"] not in later]

    if mutant != "trust_buckets":
        buckets = aggregate["buckets"]
        placed: dict[str, list[str]] = {}
        for key, ids in buckets.items():
            for claim_id in ids:
                placed.setdefault(claim_id, []).append(key)
        for claim in claims:
            where = placed.pop(claim["id"], [])
            if claim["id"] in later:
                if where:
                    out.append(f"{claim['id']} is not yet in force but is in buckets {where}")
            elif where != [claim["verdict"]]:
                out.append(f"{claim['id']} ({claim['verdict']}) is in buckets {where}")
        for claim_id in placed:
            out.append(f"buckets name {claim_id!r}, which has no claim")

    if mutant != "skip_rows":
        rows: dict[tuple[str, str], list[ClaimDoc]] = {}
        for claim in claims:
            rows.setdefault((claim["contract_ref"], claim["requirement_ref"]), []).append(claim)
        for (contract, requirement), members in rows.items():
            for member in ("out_of_scope_allowed", "applies_from"):
                if len({json.dumps(c.get(member)) for c in members}) > 1:
                    out.append(f"{contract} {requirement}: its claims disagree on {member}")

    population = claims if mutant == "population_all_claims" else in_force
    if coverage["evaluated_population"] != len(population):
        out.append(f"evaluated_population {coverage['evaluated_population']}, but {len(population)} in-force claim(s)")
    counted = claims if mutant == "unknown_all_claims" else in_force
    unknown = sum(1 for c in counted if c["sufficiency"] == "UNKNOWN")
    if coverage["unknown_count"] != unknown:
        out.append(f"unknown_count {coverage['unknown_count']}, but {unknown} in-force UNKNOWN claim(s)")
    if mutant != "skip_later_count":
        stated = coverage.get("not_yet_in_force")
        if later and stated != len(later):
            out.append(f"not_yet_in_force {stated}, but {len(later)} later claim(s)")
        if not later and stated is not None:
            out.append("not_yet_in_force is present, but no claim is later")
    covered = coverage.get("requirements_covered")
    if covered is not None and mutant != "skip_covered":
        listed = {(r["contract_ref"], r["requirement_ref"]) for r in covered}
        cited = {(c["contract_ref"], c["requirement_ref"]) for c in claims}
        for contract, requirement in sorted(cited - listed):
            out.append(f"{contract} {requirement}: a claim cites it, but requirements_covered does not list it")
        unclaimed = listed - cited
        if len(unclaimed) > coverage["excluded_not_applicable"]:
            out.append(
                f"requirements_covered lists {len(unclaimed)} requirement(s) no claim cites, but "
                f"excluded_not_applicable is {coverage['excluded_not_applicable']}"
            )
    if mutant != "trust_sufficiency":
        for index, claim in enumerate(claims):
            if "reconcile" not in claim:
                continue
            tallies = claim["reconcile"]["tallies"]
            derived = "GAP" if tallies["insufficient"] > 0 else "UNKNOWN" if tallies["unresolved"] > 0 else "SATISFIED"
            if claim["sufficiency"] != derived:
                out.append(
                    f"claims[{index}].sufficiency is asserted {claim['sufficiency']} but the claim's tallies give {derived}"
                )
    return out


def coverage_findings(doc: EvidenceResultDoc, *, mutant: str | None = None) -> list[str]:
    """Spec section 7.1's cross-element rules, which JSON Schema cannot
    express. Not checkable here, by design (spec section 7.1, "What a
    verifier of the document alone cannot catch"): a hand edit that moves
    counts from correlated_records to independent_producers, or lowers
    required_producers -- the document carries no producer identities. ``mutant`` switches off one rule to prove a rejection is that
    rule's: ``count_records`` takes independence as met when the records
    (not the producers) reach the requirement; ``trust_summary`` skips the
    summary recompute."""
    report = doc.get("coverage_report")
    if report is None:
        return []
    out: list[str] = []
    claims = {c["id"]: c for c in doc.get("claims", [])}
    rows = report.get("requirements", [])
    for row in rows:
        ref = row["requirement_ref"]
        for claim_id in row.get("claim_ids", []):
            claim = claims.get(claim_id)
            if claim is None:
                out.append(f"{ref}: claim_ids names {claim_id!r}, which has no claim")
            elif claim["requirement_ref"] != ref or claim["contract_ref"] != report["contract_ref"]:
                out.append(f"{ref}: claim {claim_id!r} is for another requirement or contract")
        digests = set()
        for src in row.get("sources", []):
            if src["contemporaneous_count"] + src["backfilled_count"] != src["record_count"]:
                out.append(f"{ref}/{src['source']}: contemporaneous + backfilled != record_count")
            if len(src["evidence"]) != src["record_count"]:
                out.append(f"{ref}/{src['source']}: evidence digests != record_count")
            digests.update(e["digest"] for e in src["evidence"])
        ind = row["independence"]
        if mutant == "count_records":
            reached = len(digests) >= ind["required_producers"]
        else:
            reached = ind["independent_producers"] >= ind["required_producers"]
            counted = ind["independent_producers"] + ind["correlated_records"] + ind["unattributed_records"]
            if counted != len(digests):
                out.append(
                    f"{ref}: independent_producers + correlated_records + unattributed_records "
                    f"!= {len(digests)} distinct records"
                )
            if (ind["producer_basis"] == "none") != (ind["independent_producers"] == 0):
                out.append(f"{ref}: producer_basis {ind['producer_basis']!r} disagrees with independent_producers")
        if ind["met"] != reached:
            out.append(
                f"{ref}: independence.met is {ind['met']} but {ind['independent_producers']} producer(s) "
                f"against {ind['required_producers']} required -- records from one producer correlate, "
                "they do not corroborate"
            )
    if mutant != "trust_summary":
        all_gaps = [g for r in rows for g in r.get("gaps", [])]
        expected = {
            "requirements": len(rows),
            "satisfied": sum(1 for r in rows if r["status"] == "SATISFIED"),
            "with_gaps": sum(1 for r in rows if r.get("gaps")),
            "gaps": len(all_gaps),
            "gaps_without_remedy": sum(1 for g in all_gaps if g.get("remedy") is None),
        }
        if report.get("summary") != expected:
            out.append(f"summary {report.get('summary')!r} does not recompute; expected {expected!r}")
    return out


# Item 17's mutant period: the whole month, not the cited Close's day.
MONTH_PERIOD_MUTANT = {"start": "2026-09-01T00:00:00Z", "end": "2026-10-01T00:00:00Z"}


def close_v1_findings(name: str, instance: EvidenceResultDoc, records: list[RecordDoc], close_v1) -> list[str]:
    """Item 17: every `record_type: close` record's statement validates
    against close-v1.json, and every close claim's `period` is the period of
    the close/v1 Close its `close_ref` cites."""
    out: list[str] = []
    closes = {json_digest(r): r for r in records if r.get("record_type") == "close"}
    for digest, record in closes.items():
        errors = list(close_v1.iter_errors(record.get("statement")))
        if errors:
            out.append(
                f"CLOSE-NOT-V1 {name}: Close {digest[:12]}... statement fails "
                f"close-v1.json ({errors[0].message!r})"
            )
    for claim in instance.get("claims", []):
        if claim.get("type") != "close":
            continue
        cited = closes.get(claim["close"]["close_ref"]["digest"])
        if cited is None or cited["statement"].get("period") != claim["close"]["period"]:
            out.append(
                f"CLOSE-PERIOD {name}: claim {claim['id']}'s period is not the period "
                "of a close/v1 Close its close_ref cites"
            )
    return out


def _load(name: str) -> EvidenceResultDoc:
    path = VECTORS_DIR / f"{name}.json"
    return json.loads(path.read_text(encoding="utf-8"))


# `schema` is an arbitrary JSON Schema document: the keyword set is open-ended
# and recursive ($defs/$ref/if/then/...), so a TypedDict here would assert a
# fixed shape JSON Schema does not have, which is less honest than `dict`.
def _validator_for(schema: dict, *, python_patterns: bool = False):
    try:
        import jsonschema
    except ImportError as exc:  # pragma: no cover - environment problem, not a finding
        print(f"ERROR: the 'jsonschema' package is required to run this check: {exc}")
        sys.exit(2)
    if python_patterns:  # the section 15 mutant: python-jsonschema's own `pattern`
        return jsonschema.Draft202012Validator(schema)
    validator_class = jsonschema.validators.extend(
        jsonschema.Draft202012Validator, {"pattern": _ecma_pattern}
    )
    return validator_class(schema)


# ECMA-262's \s (WhiteSpace and LineTerminator) as the body of a character
# class, the set go/evidenceresult's ecmaWhitespace spells for RE2.
ECMA_WHITESPACE = "\\t\\n\\x0b\\x0c\\r \\xa0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000\\ufeff"


@functools.cache
def _ecma_regex(pattern: str) -> re.Pattern[str]:
    r"""Compile a schema pattern for `re`, reading it as ECMA-262 does (JSON
    Schema's dialect), as go/evidenceresult's ecmaRegexp does for RE2. `\s`
    and `\S` become ECMA-262's whitespace set, where Python's `\s` adds
    U+001C-U+001F and U+0085 and lacks U+FEFF. `$` becomes `\Z`: without the
    m flag ECMA-262's `$` matches only at the end of the text, where Python's
    also matches before a final newline. re.ASCII keeps `\d`, `\w` and `\b`
    ASCII, as in ECMA-262 without the u flag. The schema's patterns use no
    other construct whose meaning differs between the two."""
    out = []
    in_class = False
    i = 0
    while i < len(pattern):
        c = pattern[i]
        if c == "\\" and i + 1 < len(pattern):
            nxt = pattern[i + 1]
            i += 2
            if nxt == "s":
                out.append(ECMA_WHITESPACE if in_class else f"[{ECMA_WHITESPACE}]")
            elif nxt == "S" and not in_class:
                out.append(f"[^{ECMA_WHITESPACE}]")
            elif nxt == "S":
                raise ValueError(f"pattern {pattern!r}: \\S inside a character class is not supported")
            else:
                out.append(c + nxt)
            continue
        if c == "[" and not in_class:
            in_class = True
        elif c == "]" and in_class:
            in_class = False
        elif c == "$" and not in_class:
            c = "\\Z"
        out.append(c)
        i += 1
    return re.compile("".join(out), re.ASCII)


def _ecma_pattern(validator, pattern: str, instance: object, schema: dict):
    """The `pattern` keyword with the pattern read as ECMA-262."""
    if validator.is_type(instance, "string") and not _ecma_regex(pattern).search(instance):
        from jsonschema.exceptions import ValidationError

        yield ValidationError(f"{instance!r} does not match {pattern!r}")


# `schema` and the return value are the same open-ended JSON Schema document
# type justified above `_validator_for` -- a mutant is that same document with
# one $defs rule altered, not a shape this module owns.
def _mutant_schema_dropping_claim_required(schema: dict, field: str) -> dict:
    mutant = copy.deepcopy(schema)
    mutant["$defs"]["Claim"]["required"] = [
        r for r in mutant["$defs"]["Claim"]["required"] if r != field
    ]
    return mutant


def main() -> int:
    if not SCHEMA_PATH.exists():
        print(f"ERROR: schema not found at {SCHEMA_PATH}")
        return 2
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    validator = _validator_for(schema)

    findings = []

    # --- 1. POSITIVE: each MUST validate clean ---
    for name in POSITIVES:
        instance = _load(name)
        errors = sorted(validator.iter_errors(instance), key=lambda e: e.path)
        if errors:
            findings.append(f"POSITIVE-REJECTED {name}: {errors[0].message}")
        else:
            print(f"OK  EvidenceResult {name}.json")

    # --- 2. NEGATIVE: each MUST fail ---
    negative_errors_by_name = {}
    for name in NEGATIVES:
        neg_instance = _load(name)
        neg_errors = list(validator.iter_errors(neg_instance))
        negative_errors_by_name[name] = neg_errors
        if not neg_errors:
            findings.append(
                f"NEGATIVE-DID-NOT-FAIL {name}: expected schema validation to reject "
                "this fixture, but it validated clean"
            )
        else:
            print(f"OK  EvidenceResult {name}.json correctly REJECTED "
                  f"({len(neg_errors)} error(s), e.g. {neg_errors[0].message!r})")

    # --- 3. MUTANT CHECKS: strip the specific rule, confirm the SAME -------
    #        negative fixture now validates, then confirm restoring makes it
    #        fail again. Proves each check 2 case is load-bearing.

    # `mutant_schema` is again the open-ended JSON Schema document type
    # justified above `_validator_for`.
    def _mutant_check(name: str, mutant_schema: dict, mutation_label: str) -> None:
        neg_instance = _load(name)
        mutant_validator = _validator_for(mutant_schema)
        mutant_errors = list(mutant_validator.iter_errors(neg_instance))
        if mutant_errors:
            findings.append(
                f"MUTANT-DID-NOT-FLIP {name}: removing {mutation_label} did not make "
                f"the fixture pass (still {len(mutant_errors)} error(s)) -- the "
                "rejection may be failing for an unrelated reason, not the rule "
                "this mutation targets"
            )
        else:
            print(f"OK  MUTANT        {name} -- with {mutation_label} removed, "
                  "the fixture now VALIDATES CLEAN (confirms the check is load-bearing)")
        restored_validator = _validator_for(schema)
        restored_errors = list(restored_validator.iter_errors(neg_instance))
        if not restored_errors:
            findings.append(
                f"MUTANT-RESTORE-FAILED {name}: after restoring {mutation_label}, "
                "the fixture validated clean instead of failing"
            )
        else:
            print(f"OK  MUTANT        {name} -- restored rule re-rejects the same fixture")

    if negative_errors_by_name["neg-untiered-claim"]:
        _mutant_check(
            "neg-untiered-claim",
            _mutant_schema_dropping_claim_required(schema, "tier"),
            "Claim.required's 'tier' entry",
        )

    if negative_errors_by_name["neg-met-with-sufficiency-gap"]:
        mutant = copy.deepcopy(schema)
        mutant["$defs"]["Claim"]["allOf"] = []
        _mutant_check(
            "neg-met-with-sufficiency-gap",
            mutant,
            "Claim's sufficiency/verdict if/then rule",
        )

    if negative_errors_by_name["neg-aggregate-without-coverage"]:
        mutant = copy.deepcopy(schema)
        mutant["$defs"]["Aggregate"]["required"] = [
            r for r in mutant["$defs"]["Aggregate"]["required"] if r != "coverage"
        ]
        _mutant_check(
            "neg-aggregate-without-coverage",
            mutant,
            "Aggregate.required's 'coverage' entry",
        )

    if negative_errors_by_name["neg-as-of-not-a-string"]:
        mutant = copy.deepcopy(schema)
        del mutant["$defs"]["EvidenceResult"]["properties"]["applicability_as_of"]["type"]
        _mutant_check("neg-as-of-not-a-string", mutant, "applicability_as_of's `type`")

    if negative_errors_by_name["neg-contract-ref-missing"]:
        _mutant_check(
            "neg-contract-ref-missing",
            _mutant_schema_dropping_claim_required(schema, "contract_ref"),
            "Claim.required's 'contract_ref' entry",
        )

    if negative_errors_by_name["neg-disclosure-carrier-under-withheld"]:
        mutant = copy.deepcopy(schema)
        # Widen DisclosureCarrier.status back to the full EvidenceStatus set,
        # removing the section 2 gate's restriction to DisclosedStatus.
        mutant["$defs"]["DisclosureCarrier"]["properties"]["status"] = {
            "$ref": "#/$defs/EvidenceStatus"
        }
        _mutant_check(
            "neg-disclosure-carrier-under-withheld",
            mutant,
            "DisclosureCarrier.status's restriction to DisclosedStatus",
        )

    # --- Claim types (2026-09-25 ruling) -----------------------------------

    if negative_errors_by_name["neg-close-agreed-without-peer"]:
        mutant = copy.deepcopy(schema)
        # Strip CloseClaim's AGREED/CONTESTED <-> peer/peer_close_ref binding.
        mutant["$defs"]["CloseClaim"]["allOf"] = []
        _mutant_check(
            "neg-close-agreed-without-peer",
            mutant,
            "CloseClaim's AGREED-or-CONTESTED-requires-peer if/then rule",
        )

    if negative_errors_by_name["neg-close-contested-without-peer-close-ref"]:
        mutant = copy.deepcopy(schema)
        # Same rule, other branch of the enum: CONTESTED must cite the
        # rebutting record. Stripping the binding must flip this one too.
        mutant["$defs"]["CloseClaim"]["allOf"] = []
        _mutant_check(
            "neg-close-contested-without-peer-close-ref",
            mutant,
            "CloseClaim's AGREED-or-CONTESTED-requires-peer if/then rule",
        )

    if negative_errors_by_name["neg-reconcile-tallies-missing-state"]:
        mutant = copy.deepcopy(schema)
        mutant["$defs"]["ReconcileTallies"]["required"] = [
            r for r in mutant["$defs"]["ReconcileTallies"]["required"] if r != "unresolved"
        ]
        _mutant_check(
            "neg-reconcile-tallies-missing-state",
            mutant,
            "ReconcileTallies.required's 'unresolved' entry",
        )

    if negative_errors_by_name["neg-unrecognized-claim-type"]:
        mutant = copy.deepcopy(schema)
        # Open the closed-world ClaimType enum to any string. The fixture's
        # claim carries no reconcile/close body, so the type<->body binding's
        # else-branch still passes -- the enum is the ONLY rule rejecting it.
        mutant["$defs"]["ClaimType"] = {"type": "string"}
        _mutant_check(
            "neg-unrecognized-claim-type",
            mutant,
            "ClaimType's closed enum",
        )

    if negative_errors_by_name["neg-close-contested-verdict-met"]:
        mutant = copy.deepcopy(schema)
        # Strip only the CONTESTED-is-never-met rule (the third Claim.allOf
        # entry, the one whose description names CONTESTED); the
        # sufficiency/verdict binding and the type<->body binding stay. The
        # fixture's bucket still lists close-1 under not_met, which the
        # schema never cross-checks, so this rule is the ONLY one rejecting
        # it.
        mutant["$defs"]["Claim"]["allOf"] = [
            rule for rule in mutant["$defs"]["Claim"]["allOf"]
            if "CONTESTED" not in rule.get("description", "")
        ]
        _mutant_check(
            "neg-close-contested-verdict-met",
            mutant,
            "Claim's CONTESTED-is-never-met if/then rule",
        )

    if negative_errors_by_name["neg-claim-evidence-empty"]:
        mutant = copy.deepcopy(schema)
        # Section 1, Traceability: a claim cites at least one record. Without
        # minItems the story claim citing nothing validates again.
        del mutant["$defs"]["Claim"]["properties"]["evidence"]["minItems"]
        _mutant_check(
            "neg-claim-evidence-empty",
            mutant,
            "Claim.evidence's minItems: 1",
        )

    if negative_errors_by_name["neg-requirements-covered-duplicate"]:
        mutant = copy.deepcopy(schema)
        # Section 3: each pair is listed once. Without uniqueItems the list
        # naming req-claim-4 twice validates again.
        del mutant["$defs"]["Coverage"]["properties"]["requirements_covered"]["uniqueItems"]
        _mutant_check(
            "neg-requirements-covered-duplicate",
            mutant,
            "Coverage.requirements_covered's uniqueItems",
        )

    # --- 8. THE x- EXTENSION SLOT (spec section 8a) ---------------------------
    for level in EXTENSION_LEVELS:
        properties = schema["$defs"][level].get("patternProperties")
        if properties != {EXTENSION_PATTERN: {"$ref": "#/$defs/Extension"}}:
            findings.append(
                f"EXTENSION-SLOT-MISSING {level}: patternProperties is {properties!r}, "
                f"expected exactly {EXTENSION_PATTERN!r} -> Extension"
            )
        if schema["$defs"][level].get("additionalProperties") is not False:
            findings.append(f"EXTENSION-LEVEL-OPEN {level}: additionalProperties is not false")

    for name, levels in EXTENSION_POSITIVES.items():
        instance = _load(name)
        for level in levels:
            mutant_errors = list(_validator_for(_without_slot(schema, (level,))).iter_errors(instance))
            if not mutant_errors:
                findings.append(
                    f"MUTANT-DID-NOT-FLIP {name}: with {level}'s x- slot removed the "
                    "fixture still validates -- it carries no x- member at that level"
                )
            else:
                print(f"OK  MUTANT        {name} -- with {level}'s x- slot removed, the "
                      f"fixture FAILS ({mutant_errors[0].message!r})")

    for name, level in EXTENSION_NEGATIVES.items():
        if not negative_errors_by_name[name]:
            continue
        _mutant_check(name, _slot_open_to_any_name(schema, level), f"{level}'s restriction of the slot to x- names")

    # x- members on every claim of the reconcile positive: still valid, and
    # an x- member inside a claim's typed body (which stays closed) is not.
    reconcile = _load("pos-example-org-reconcile-result")
    for claim in reconcile["claims"]:
        claim["x-note"] = "extension"
    if list(validator.iter_errors(reconcile)):
        findings.append("EXTENSION-REJECTED pos-example-org-reconcile-result: x- members on its claims fail the schema")
    else:
        print("OK  EXTENSION     pos-example-org-reconcile-result.json with x- members on every claim validates")
    for claim in reconcile["claims"]:
        if "reconcile" in claim:
            claim["reconcile"]["x-note"] = "extension"
    if not list(validator.iter_errors(reconcile)):
        findings.append("EXTENSION-TOO-WIDE pos-example-org-reconcile-result: an x- member inside a reconcile body validates")
    else:
        print("OK  EXTENSION     an x- member inside a reconcile body is rejected (the slot is document + claim only)")

    pre_slot = _validator_for(_without_slot(schema))
    pre_slot_fixtures = [
        name
        for name in POSITIVES + NEGATIVES + [link[0] for link in LINK_NEGATIVES]
        if name not in EXTENSION_POSITIVES and name not in EXTENSION_NEGATIVES
    ]
    for name in pre_slot_fixtures:
        instance = _load(name)
        before = not list(pre_slot.iter_errors(instance))
        after = not list(validator.iter_errors(instance))
        if before != after:
            findings.append(
                f"NOT-ADDITIVE {name}: {'valid' if before else 'rejected'} without the x- slot, "
                f"{'valid' if after else 'rejected'} with it"
            )
    print(f"OK  ADDITIVE      {len(pre_slot_fixtures)} pre-slot fixture(s) get the same verdict "
          "with and without the x- slot")

    stripped = json.dumps(_strip_extensions(_load("pos-example-org-extended-result")), indent=2, sort_keys=True) + "\n"
    if stripped.encode("utf-8") != (VECTORS_DIR / f"{POSITIVE_RESULT}.json").read_bytes():
        findings.append(
            "EXTENSION-NOT-ISOLATED pos-example-org-extended-result: with its x- members "
            f"stripped it is not {POSITIVE_RESULT}.json"
        )
    else:
        print(f"OK  IGNORED       pos-example-org-extended-result.json minus its x- members "
              f"== {POSITIVE_RESULT}.json")
    # --- PROPOSED coverage_report (spec section 7.1) -------------------------

    if negative_errors_by_name["neg-coverage-satisfied-with-gap"]:
        mutant = copy.deepcopy(schema)
        mutant["$defs"]["RequirementCoverage"]["allOf"] = []
        _mutant_check(
            "neg-coverage-satisfied-with-gap",
            mutant,
            "RequirementCoverage's status if/then rules",
        )

    if negative_errors_by_name["neg-coverage-not-found-source-with-records"]:
        mutant = copy.deepcopy(schema)
        mutant["$defs"]["SourceCoverage"]["allOf"] = []
        _mutant_check(
            "neg-coverage-not-found-source-with-records",
            mutant,
            "SourceCoverage's NOT_FOUND-exactly-when-empty rule",
        )

    if negative_errors_by_name["neg-coverage-gap-remedy-absent"]:
        mutant = copy.deepcopy(schema)
        mutant["$defs"]["CoverageGap"]["required"] = [
            r for r in mutant["$defs"]["CoverageGap"]["required"] if r != "remedy"
        ]
        _mutant_check(
            "neg-coverage-gap-remedy-absent",
            mutant,
            "CoverageGap.required's 'remedy' entry",
        )

    if negative_errors_by_name["neg-coverage-uppercase-epistemic-type"]:
        mutant = copy.deepcopy(schema)
        mutant["$defs"]["EpistemicType"] = {"type": "string"}
        _mutant_check(
            "neg-coverage-uppercase-epistemic-type",
            mutant,
            "EpistemicType's closed (lower-case) enum",
        )

    if negative_errors_by_name["neg-coverage-unknown-epistemic-type"]:
        mutant = copy.deepcopy(schema)
        mutant["$defs"]["EpistemicType"] = {"type": "string"}
        _mutant_check(
            "neg-coverage-unknown-epistemic-type",
            mutant,
            "EpistemicType's closed enum",
        )

    # PROPOSED aggregate.coverage_declaration (spec section 7.2): the kind is
    # a closed enum, and the member is additive -- removing it from its
    # positive gives the claims positive byte for byte.
    # --- Spec sections 4.2 and 1: the fourth verdict -----------------------
    def _without_claim_rule(marker: str) -> dict:
        mutant = copy.deepcopy(schema)
        mutant["$defs"]["Claim"]["allOf"] = [
            rule for rule in mutant["$defs"]["Claim"]["allOf"]
            if marker not in json.dumps(rule)
        ]
        return mutant

    out_of_scope_rule = "an out_of_scope claim's requirement allows it"
    pairing_rule = '"const": "SATISFIED"'
    for name, mutant_schema, label in (
        ("neg-out-of-scope-without-switch", _without_claim_rule(out_of_scope_rule),
         "Claim's out_of_scope if/then rule"),
        ("neg-out-of-scope-not-applicable-carrier", _without_claim_rule(out_of_scope_rule),
         "Claim's out_of_scope if/then rule"),
        ("neg-out-of-scope-on-reconcile-claim", _without_claim_rule(out_of_scope_rule),
         "Claim's out_of_scope if/then rule"),
        ("neg-out-of-scope-on-calibration-claim", _without_claim_rule(out_of_scope_rule),
         "Claim's out_of_scope if/then rule"),
        ("neg-calibration-with-close-body", _without_claim_rule("Type <-> body binding"),
         "Claim's type <-> body binding"),
        ("neg-out-of-scope-with-gap", _without_claim_rule(pairing_rule),
         "Claim's sufficiency/verdict if/then rule"),
        ("neg-satisfied-not-evaluable", _without_claim_rule(pairing_rule),
         "Claim's sufficiency/verdict if/then rule"),
    ):
        if negative_errors_by_name[name]:
            _mutant_check(name, mutant_schema, label)
    # --- Spec section 4.4: reason ----------------------------------------
    placement_rule = "`reason` appears only on a requirement claim"
    capsule_rule = "a capsule_* reason names a record"
    counterparty_rule = "a counterparty_leg_* reason explains a grade"
    open_reason = copy.deepcopy(schema)
    open_reason["$defs"]["Reason"] = {"type": "string"}
    any_reason = copy.deepcopy(schema)
    any_reason["$defs"]["Reason"] = {}
    for name, mutant_schema, label in (
        ("neg-reason-uppercase", open_reason, "Reason's token grammar"),
        ("neg-reason-list", any_reason, "Reason's one-string type"),
        ("neg-reason-capsule-code-on-satisfied-claim", _without_claim_rule(capsule_rule),
         "Claim's capsule_* reason rule"),
        ("neg-reason-counterparty-code-on-unavailable-claim", _without_claim_rule(counterparty_rule),
         "Claim's counterparty_leg_* reason rule"),
        ("neg-reason-on-countersigned-claim", _without_claim_rule(placement_rule),
         "Claim's reason placement rule"),
        ("neg-reason-on-out-of-scope-claim", _without_claim_rule(placement_rule),
         "Claim's reason placement rule"),
        ("neg-reason-on-close-claim", _without_claim_rule(placement_rule),
         "Claim's reason placement rule"),
    ):
        if negative_errors_by_name[name]:
            _mutant_check(name, mutant_schema, label)

    # Display-only (section 4.4): `reason` adds nothing to and removes
    # nothing from what is checked. Every reason positive minus its reasons
    # is its source byte for byte; and adding a permitted reason to every
    # eligible claim of every fixture leaves its schema errors and every
    # cross-element finding unchanged.
    for name, source in REASON_SOURCES.items():
        if _without_reasons(_load(name)) != _load(source):
            findings.append(f"REASON-NOT-ADDITIVE {name}: without `reason` it is not {source}")
        else:
            print(f"OK  REASON        {name} -- without `reason` it is {source}")

    def _all_findings(name: str, doc: object) -> tuple:
        records = _records_for(name) or []

        def _run(rule, *args):
            # A schema negative may be malformed past what a rule reads; the
            # failure itself must then be the same with and without reason.
            try:
                return rule(*args)
            except (KeyError, TypeError, ValueError, AttributeError) as exc:
                return f"raised {type(exc).__name__}"

        return (
            sorted(e.message for e in validator.iter_errors(doc)),
            _run(revision_findings, doc),
            _run(coverage_findings, doc),
            _run(close_state_findings, name, doc, records),
            _run(calibration_findings, name, doc, records),
        )

    every_fixture = sorted(
        {p.name.removesuffix(".json") for p in VECTORS_DIR.glob("*.json")}
        - {p.name.removesuffix(".json") for p in VECTORS_DIR.glob("*.records.json")}
    )
    changed = 0
    for name in every_fixture:
        doc = _load(name)
        if not isinstance(doc, dict) or doc.get("result_version") != "evidence-result-v0":
            continue
        reasoned = _with_permitted_reasons(_without_reasons(doc))
        if reasoned == _without_reasons(doc):
            continue
        changed += 1
        if _all_findings(name, reasoned) != _all_findings(name, _without_reasons(doc)):
            findings.append(f"REASON-NOT-DISPLAY-ONLY {name}: a permitted `reason` changed what is checked")
    print(f"OK  REASON        a permitted `reason` on every eligible claim of {changed} fixture(s) "
          "changes no schema error and no cross-element finding")
    # MUTANT: the comparison above can go red -- a reason the placement rule
    # refuses does change the schema errors.
    refused = _load("neg-reason-on-countersigned-claim")
    if _all_findings("neg-reason-on-countersigned-claim", refused) == _all_findings(
        "neg-reason-on-countersigned-claim", _without_reasons(refused)
    ):
        findings.append("MUTANT-DID-NOT-FLIP neg-reason-on-countersigned-claim: the display-only comparison "
                        "did not see a refused reason")
    else:
        print("OK  MUTANT        neg-reason-on-countersigned-claim -- the display-only comparison sees a refused reason")

    # --- Spec section 4.5: subject_bundle -----------------------------------
    def _subject_findings(name: str, doc: object) -> tuple:
        # A schema error on a claim quotes the whole claim, so the added
        # member alone would change its message; compare where each error is
        # and which rule raised it instead, plus every cross-element finding.
        schema_errors = sorted(
            (tuple(map(str, e.absolute_path)), str(e.validator), tuple(map(str, e.absolute_schema_path)))
            for e in validator.iter_errors(doc)
        )
        return (schema_errors,) + _all_findings(name, doc)[1:]

    open_subject = copy.deepcopy(schema)
    open_subject["$defs"]["Claim"]["properties"]["subject_bundle"] = {}
    for name in SUBJECT_BUNDLE_NEGATIVES:
        if negative_errors_by_name[name]:
            _mutant_check(name, open_subject, "Claim's subject_bundle digest-ref shape")
    for name, source in SUBJECT_BUNDLE_SOURCES.items():
        if _without_subject_bundles(_load(name)) != _load(source):
            findings.append(f"SUBJECT-BUNDLE-NOT-ADDITIVE {name}: without `subject_bundle` it is not {source}")
        else:
            print(f"OK  SUBJECT       {name} -- without `subject_bundle` it is {source}")
    changed = 0
    for name in every_fixture:
        doc = _load(name)
        if not isinstance(doc, dict) or doc.get("result_version") != "evidence-result-v0":
            continue
        bare = _without_subject_bundles(doc)
        bound = _with_subject_bundles(bare)
        if bound == bare:
            continue
        changed += 1
        if _subject_findings(name, bound) != _subject_findings(name, bare):
            findings.append(f"SUBJECT-BUNDLE-NOT-DISPLAY-ONLY {name}: a valid `subject_bundle` changed what is checked")
    print(f"OK  SUBJECT       a valid `subject_bundle` on every claim of {changed} fixture(s) "
          "changes no schema error and no cross-element finding")
    malformed = _load("neg-subject-bundle-string")
    if _subject_findings("neg-subject-bundle-string", malformed) == _subject_findings(
        "neg-subject-bundle-string", _without_subject_bundles(malformed)
    ):
        findings.append("MUTANT-DID-NOT-FLIP neg-subject-bundle-string: the display-only comparison "
                        "did not see a malformed subject_bundle")
    else:
        print("OK  MUTANT        neg-subject-bundle-string -- the display-only comparison sees a malformed subject_bundle")

    from agent_action_capsule.bundle import bundle_digest

    binding = json.loads((VECTORS_DIR / "binding" / "subject-bundle.json").read_text(encoding="utf-8"))
    if binding.get("count") != len(binding.get("cases", [])):
        findings.append("SUBJECT-BUNDLE-BINDING count does not match its cases")
    outcomes = set()
    for case in binding.get("cases", []):
        text = case.get("bundle_text")
        if text is not None and bundle_digest(json.loads(text)) != case.get("bundle_digest"):
            findings.append(f"SUBJECT-BUNDLE-BINDING {case['name']}: bundle_digest is not its bundle_text's")
        if _binding_outcome(case) != case.get("expect"):
            findings.append(f"SUBJECT-BUNDLE-BINDING {case['name']}: expect {case.get('expect')!r}, "
                            f"the comparison gives {_binding_outcome(case)!r}")
        outcomes.add(case.get("expect"))
    if outcomes != {"matched", "different", "not_carried", "unbound"}:
        findings.append(f"SUBJECT-BUNDLE-BINDING does not cover every outcome: {sorted(outcomes)}")
    else:
        print(f"OK  SUBJECT       binding/subject-bundle.json: {len(binding['cases'])} case(s), every outcome, "
              "each digest recomputed")

    bucket_mutant = copy.deepcopy(schema)
    bucket_mutant["$defs"]["EvidenceResult"]["allOf"] = []
    for name in ("neg-out-of-scope-bucket-absent", "neg-out-of-scope-bucket-without-switch"):
        if negative_errors_by_name[name]:
            _mutant_check(name, bucket_mutant, "EvidenceResult's out_of_scope bucket rule")
    # A not_applicable token is refused twice over: by the closed Verdict enum
    # and by the pairing rule, so the mutant opens both.
    if negative_errors_by_name["neg-not-applicable-verdict"]:
        mutant = _without_claim_rule(pairing_rule)
        mutant["$defs"]["Verdict"] = {"type": "string"}
        _mutant_check("neg-not-applicable-verdict", mutant, "the closed Verdict enum and the pairing rule")

    if negative_errors_by_name["neg-coverage-declaration-unknown-kind"]:
        mutant = copy.deepcopy(schema)
        mutant["$defs"]["CoverageKind"] = {"type": "string"}
        _mutant_check(
            "neg-coverage-declaration-unknown-kind",
            mutant,
            "CoverageKind's closed enum",
        )
    # Spec section 7.3: plan_ref and dataset_ref come together, each a closed
    # digest ref, and are additive -- removing both from their positive gives
    # the claims positive byte for byte.
    if negative_errors_by_name["neg-dataset-ref-without-plan-ref"]:
        mutant = copy.deepcopy(schema)
        del mutant["$defs"]["EvidenceResult"]["dependentRequired"]
        _mutant_check("neg-dataset-ref-without-plan-ref", mutant, "EvidenceResult's dependentRequired")
    if negative_errors_by_name["neg-plan-ref-inline-plan"]:
        mutant = copy.deepcopy(schema)
        mutant["$defs"]["EvidenceResult"]["properties"]["plan_ref"] = {"type": "object"}
        _mutant_check("neg-plan-ref-inline-plan", mutant, "plan_ref's DigestRef shape")
    referenced = _load("pos-example-org-dataset-result")
    del referenced["plan_ref"], referenced["dataset_ref"]
    if json.dumps(referenced, indent=2, sort_keys=True) + "\n" != (VECTORS_DIR / f"{POSITIVE_RESULT}.json").read_text(encoding="utf-8"):
        findings.append(
            "DATASET-REFS-NOT-ISOLATED pos-example-org-dataset-result: with plan_ref and "
            f"dataset_ref removed it is not {POSITIVE_RESULT}.json"
        )
    else:
        print("OK  ADDITIVE      pos-example-org-dataset-result.json minus plan_ref and "
              f"dataset_ref == {POSITIVE_RESULT}.json")

    declared = _load("pos-example-org-coverage-declaration-result")
    del declared["aggregate"]["coverage_declaration"]
    if json.dumps(declared, indent=2, sort_keys=True) + "\n" != (VECTORS_DIR / f"{POSITIVE_RESULT}.json").read_text(encoding="utf-8"):
        findings.append(
            "COVERAGE-DECLARATION-NOT-ISOLATED pos-example-org-coverage-declaration-result: with "
            f"aggregate.coverage_declaration removed it is not {POSITIVE_RESULT}.json"
        )
    else:
        print("OK  ADDITIVE      pos-example-org-coverage-declaration-result.json minus "
              f"aggregate.coverage_declaration == {POSITIVE_RESULT}.json")

    # EpistemicType is the record header's set exactly as the vendored copy
    # lists it: same tokens, same (lower) case, same order.
    vendored = json.loads((SCHEMAS_DIR / "vendor" / "epistemic-types.json").read_text(encoding="utf-8"))
    if schema["$defs"]["EpistemicType"]["enum"] != vendored["values"]:
        findings.append("EPISTEMIC-TYPE-DRIFT: $defs.EpistemicType differs from schemas/vendor/epistemic-types.json")
    else:
        print("OK  PARITY        $defs.EpistemicType matches schemas/vendor/epistemic-types.json")

    # Cross-element coverage rules: every positive passes; each coverage
    # negative passes the schema, fails the check, and its mutant flips it.
    for name in POSITIVES:
        cov = coverage_findings(_load(name))
        if cov:
            findings.extend(f"COVERAGE-MISMATCH {name}: {line}" for line in cov)
        elif "coverage_report" in _load(name):
            print(f"OK  COVERAGE      {name}.json -- cross-element rules hold")

    for name, cov_mutant, mutation_label in COVERAGE_NEGATIVES:
        instance = _load(name)
        schema_errors = list(validator.iter_errors(instance))
        if schema_errors:
            findings.append(
                f"COVERAGE-NEGATIVE-SCHEMA-REJECTED {name}: this fixture exists to show the "
                f"schema ALONE accepts it; it was rejected instead ({schema_errors[0].message!r})"
            )
            continue
        cov = coverage_findings(instance)
        if not cov:
            findings.append(f"COVERAGE-NEGATIVE-DID-NOT-FAIL {name}: the coverage check accepted it")
            continue
        print(f"OK  COVERAGE      {name}.json correctly REJECTED ({cov[0]!r})")
        if coverage_findings(instance, mutant=cov_mutant):
            findings.append(
                f"MUTANT-DID-NOT-FLIP {name}: under the mutant ({mutation_label}) the fixture still failed"
            )
        else:
            print(f"OK  MUTANT        {name} -- under the mutant ({mutation_label}) the fixture "
                  "PASSES (confirms the rule is load-bearing)")

    # Coverage counts evaluations (spec section 3): one per in-force claim,
    # so a requirement evaluated twice counts twice; and spec sections 4.2 and
    # 4.3's bucket, row and applicability rules. Every positive passes; each
    # revision negative passes the schema, fails the check, and its mutant
    # flips it.
    # The date grammar, case by case, as the TypeScript reader's tests pin it
    # (ts/test/result-revision.test.ts).
    for stamp, expected in (
        ("2026-09-22T23:30:00-05:00", "2026-09-23"),
        ("2026-09-22t23:30:00-05:00", "2026-09-23"),
        ("2026-09-22T00:30:00+01:00", "2026-09-21"),
        ("2026-02-30T00:00:00Z", None),
        ("2026-09-22T24:00:00Z", None),
        ("2026-09-22T10:00+00:00", None),
        ("2026-09-22X00:00:00+00:00", None),
        ("2026-09-22T00:00:00+00:00:30", None),
        ("2026-09-22", None),
        ("\u0662\u0660\u0662\u0666-09-22T00:00:00Z", None),
        ("0001-01-01T00:00:00+01:00", None),
        ("9999-12-31T23:00:00-05:00", None),
    ):
        got = _utc_date(stamp)
        if (got.isoformat() if got else None) != expected:
            findings.append(f"DATE-GRAMMAR {stamp!r}: read as {got}, expected {expected}")
    for value, ok in (("0099-01-01", True), ("2024-02-29", True), ("0000-01-01", False), ("2027-02-30", False),
                      ("\u0662\u0660\u0662\u0666-09-22", False)):
        if (_calendar_date(value) is not None) != ok:
            findings.append(f"DATE-GRAMMAR {value!r}: calendar date should be {ok}")

    count_findings = len(findings)
    for name in POSITIVES:
        for line in revision_findings(_load(name)):
            findings.append(f"REVISION-RULE {name}: {line}")
    repeated = _load("pos-example-org-repeated-requirement-result")
    rows = {(c["contract_ref"], c["requirement_ref"]) for c in repeated["claims"]}
    # Load-bearing: the same positive counted per requirement (2, not 3) is
    # what the rule refuses.
    if repeated["aggregate"]["coverage"]["evaluated_population"] == len(rows):
        findings.append("COVERAGE-COUNT-NOT-LOAD-BEARING: the repeated-requirement positive "
                        "counts as many requirements as evaluations")
    if len(findings) == count_findings:
        print(f"OK  COUNTS        every positive counts evaluations and passes the bucket, row and "
              f"applicability rules; the repeated-requirement positive has "
              f"{len(repeated['claims'])} evaluations of {len(rows)} requirements")
    # A later claim is held to its tallies too (section 4.1).
    later_claim = _load("pos-example-org-reconcile-later-result")
    later_claim["claims"][1]["reconcile"]["tallies"]["insufficient"] = 1
    if revision_findings(later_claim) != ["claims[1].sufficiency is asserted SATISFIED but the claim's tallies give GAP"]:
        findings.append("LATER-RECONCILE-NOT-RECOMPUTED: a later claim's sufficiency was not held to its tallies")
    for name, rule_mutant, mutation_label in REVISION_NEGATIVES:
        instance = _load(name)
        schema_errors = list(validator.iter_errors(instance))
        if schema_errors:
            findings.append(
                f"REVISION-NEGATIVE-SCHEMA-REJECTED {name}: this fixture exists to show the schema "
                f"ALONE accepts it; it was rejected instead ({schema_errors[0].message!r})"
            )
            continue
        rule = revision_findings(instance)
        if not rule:
            findings.append(f"REVISION-NEGATIVE-DID-NOT-FAIL {name}: the cross-element rules accepted it")
            continue
        print(f"OK  REVISION      {name}.json correctly REJECTED ({rule[0]!r})")
        if revision_findings(instance, mutant=rule_mutant):
            findings.append(
                f"MUTANT-DID-NOT-FLIP {name}: without {mutation_label} the fixture still failed "
                f"({revision_findings(instance, mutant=rule_mutant)[0]!r})"
            )
        else:
            print(f"OK  MUTANT        {name} -- without {mutation_label} the fixture PASSES "
                  "(confirms the rule is load-bearing)")

    # --- 5. CLOSE STATE IS DERIVABLE: the link walk ----------------------------
    #        Schema validation cannot see across records; this can. Every
    #        positive that carries a close claim must ship its records and
    #        pass the recompute; the link negative must pass the schema and
    #        fail the walk, with the walk proven load-bearing by a mutant
    #        that trusts the asserted field.
    for name in POSITIVES:
        instance = _load(name)
        if not any(claim.get("type") == "close" for claim in instance.get("claims", [])):
            continue
        records = _records_for(name)
        if records is None:
            findings.append(
                f"CLOSE-RECORDS-MISSING {name}: carries a close claim but no "
                f"{name}.records.json to recompute its state from"
            )
            continue
        walk = close_state_findings(name, instance, records)
        if walk:
            findings.extend(f"CLOSE-STATE-MISMATCH {line}" for line in walk)
        else:
            states = [
                claim["close"]["close_state"]
                for claim in instance["claims"]
                if claim.get("type") == "close"
            ]
            print(f"OK  LINK-WALK     {name}.json -- close_state {', '.join(states)} recomputed "
                  f"from {len(records)} record(s), matches")
        # Section 8a: the walk ignores x- members. The same document with an
        # x- member on itself and on every claim (one that names a different
        # state) gets the same findings.
        extended = json.loads(json.dumps(instance))
        extended["x-close-state"] = "AGREED"
        for claim in extended["claims"]:
            claim["x-close-state"] = "AGREED"
        extended_errors = list(validator.iter_errors(extended))
        if extended_errors:
            findings.append(
                f"EXTENSION-REJECTED {name}: with x- members on the document and every claim "
                f"it fails the schema ({extended_errors[0].message!r})"
            )
        if close_state_findings(name, extended, records) != walk:
            findings.append(f"EXTENSION-CHANGED-WALK {name}: an x- member changed the link walk's findings")
        else:
            print(f"OK  IGNORED       {name}.json -- x- members leave the link walk unchanged")

    for name, walk_mutant, mutation_label in LINK_NEGATIVES:
        instance = _load(name)
        schema_errors = list(validator.iter_errors(instance))
        if schema_errors:
            findings.append(
                f"LINK-NEGATIVE-SCHEMA-REJECTED {name}: this fixture exists to show the "
                f"schema ALONE accepts it; it was rejected by the schema "
                f"instead ({schema_errors[0].message!r})"
            )
            continue
        print(f"OK  EvidenceResult {name}.json validates against the schema "
              "(the hole: JSON Schema cannot see across records or compare digests)")
        records = _records_for(name)
        if records is None:
            findings.append(f"CLOSE-RECORDS-MISSING {name}: no {name}.records.json")
            continue
        walk = close_state_findings(name, instance, records)
        if not walk:
            findings.append(
                f"LINK-NEGATIVE-DID-NOT-FAIL {name}: the link walk accepted this fixture"
            )
            continue
        print(f"OK  LINK-WALK     {name}.json correctly REJECTED ({walk[0]!r})")
        # MUTANT: the verifier behaviour the rule replaced must accept the
        # same fixture -- otherwise the rejection is not this rule's.
        mutated = close_state_findings(name, instance, records, mutant=walk_mutant)
        if mutated:
            findings.append(
                f"MUTANT-DID-NOT-FLIP {name}: with {mutation_label} removed, the fixture "
                f"still failed ({mutated[0]!r}) -- the rejection is not the rule this "
                "mutation targets"
            )
        else:
            print(f"OK  MUTANT        {name} -- with {mutation_label} removed, the fixture "
                  "PASSES (confirms the walk rule is load-bearing)")
        restored = close_state_findings(name, instance, records)
        if not restored:
            findings.append(f"MUTANT-RESTORE-FAILED {name}: the restored walk accepted the fixture")
        else:
            print(f"OK  MUTANT        {name} -- restored walk re-rejects the same fixture")

    # --- 18. Calibration claims: the cited records' kinds -------------------
    for name in POSITIVES:
        instance = _load(name)
        if not any(claim.get("type") == "calibration" for claim in instance.get("claims", [])):
            continue
        records = _records_for(name)
        if records is None:
            findings.append(
                f"CALIBRATION-RECORDS-MISSING {name}: carries a calibration claim but no "
                f"{name}.records.json to read its cited records from"
            )
            continue
        found = calibration_findings(name, instance, records)
        if found:
            findings.extend(f"CALIBRATION-EVIDENCE {line}" for line in found)
        else:
            print(f"OK  CALIBRATION   {name}.json -- each calibration claim cites one summary "
                  f"and only ratings besides, read from {len(records)} record(s)")

    for name, cal_mutant, mutation_label in CALIBRATION_NEGATIVES:
        instance = _load(name)
        schema_errors = list(validator.iter_errors(instance))
        if schema_errors:
            findings.append(
                f"CALIBRATION-NEGATIVE-SCHEMA-REJECTED {name}: this fixture exists to show the "
                f"schema ALONE accepts it; it was rejected by the schema instead "
                f"({schema_errors[0].message!r})"
            )
            continue
        records = _records_for(name)
        if records is None:
            findings.append(f"CALIBRATION-RECORDS-MISSING {name}: no {name}.records.json")
            continue
        found = calibration_findings(name, instance, records)
        if not found:
            findings.append(f"CALIBRATION-NEGATIVE-DID-NOT-FAIL {name}: the calibration check accepted it")
            continue
        print(f"OK  CALIBRATION   {name}.json validates against the schema and is correctly "
              f"REJECTED ({found[0]!r})")
        mutated = calibration_findings(name, instance, records, mutant=cal_mutant)
        if mutated:
            findings.append(
                f"MUTANT-DID-NOT-FLIP {name}: with {mutation_label} removed, the fixture still "
                f"failed ({mutated[0]!r})"
            )
        else:
            print(f"OK  MUTANT        {name} -- with {mutation_label} removed, the fixture "
                  "PASSES (confirms the rule is load-bearing)")

    judge_validators = {
        kind: _validator_for(json.loads(path.read_text(encoding="utf-8")))
        for kind, path in JUDGE_RECORD_SCHEMA_PATHS.items()
    }
    for name in [n for n in POSITIVES if n.startswith("pos-example-org-calibration")] + [
        n for n, _, _ in CALIBRATION_NEGATIVES
    ]:
        for record in _records_for(name) or []:
            judge = judge_validators.get(record.get("record_version"))
            if judge is None:
                continue
            errors = list(judge.iter_errors(record))
            if errors:
                findings.append(
                    f"JUDGE-RECORD-INVALID {name}: {record.get('record_id')} fails its "
                    f"schemas/judge/ schema ({errors[0].message!r})"
                )

    # --- 15. Patterns read as ECMA-262 ---------------------------------------
    python_patterns = _validator_for(schema, python_patterns=True)
    for name in PATTERN_NEGATIVES:
        if not negative_errors_by_name[name]:
            continue
        if list(python_patterns.iter_errors(_load(name))):
            findings.append(
                f"MUTANT-DID-NOT-FLIP {name}: with `pattern` read by Python's re, the "
                "fixture still failed -- the rejection is not the ECMA-262 reading"
            )
        else:
            print(f"OK  MUTANT        {name} -- with `pattern` read by Python's re, "
                  "the fixture VALIDATES CLEAN (confirms the ECMA-262 reading is load-bearing)")
    converse = _load(POSITIVE_RESULT)
    converse["claims"][0]["contract_ref"] += "\x1c"
    if list(validator.iter_errors(converse)):
        findings.append("PATTERN-NOT-ECMA a contract_ref holding U+001C is refused; ECMA-262's \\s excludes it")
    elif not list(python_patterns.iter_errors(converse)):
        findings.append("PATTERN-CONVERSE-VACUOUS Python's re accepts a contract_ref holding U+001C")
    else:
        print("OK  PATTERN       a contract_ref holding U+001C validates (Python's re would refuse it)")

    # --- 17. The fixtures' Closes are close/v1 (spec section 4.1) ------------
    close_v1 = _validator_for(json.loads(CLOSE_V1_SCHEMA_PATH.read_text(encoding="utf-8")))
    for sidecar in sorted(VECTORS_DIR.glob("*.records.json")):
        name = sidecar.name.removesuffix(".records.json")
        records = _records_for(name) or []
        if not any(r.get("record_type") == "close" for r in records) and not any(
            claim.get("type") == "close" for claim in _load(name).get("claims", [])
        ):
            continue  # a calibration sidecar: no Close and no close claim
        found = close_v1_findings(name, _load(name), records, close_v1)
        findings.extend(found)
        closes = [r for r in records if r.get("record_type") == "close"]
        if not found:
            print(f"OK  CLOSE-V1      {name}.records.json -- {len(closes)} close/v1 Close record(s), "
                  "and every close claim's period is its cited Close's")
    # MUTANTS: a body missing `head`, and a claim period the Close does not
    # carry, must each be reported -- otherwise item 17 can never go red.
    name = "pos-example-org-close-agreed-result"
    instance, records = _load(name), _records_for(name) or []
    cited = instance["claims"][1]["close"]["close_ref"]["digest"]
    headless = copy.deepcopy(records)
    for record in headless:
        if json_digest(record) == cited:
            del record["statement"]["head"]
    # The mutated Close no longer hashes to close_ref, so check its body only.
    if not any(f.startswith("CLOSE-NOT-V1") for f in close_v1_findings(name, {"claims": []}, headless, close_v1)):
        findings.append(f"MUTANT-DID-NOT-FLIP {name}: a Close body without `head` was not reported CLOSE-NOT-V1")
    else:
        print(f"OK  MUTANT        {name} -- a Close body without `head` is reported CLOSE-NOT-V1")
    shifted = copy.deepcopy(instance)
    shifted["claims"][1]["close"]["period"] = MONTH_PERIOD_MUTANT
    if not any(f.startswith("CLOSE-PERIOD") for f in close_v1_findings(name, shifted, records, close_v1)):
        findings.append(f"MUTANT-DID-NOT-FLIP {name}: a claim period the cited Close does not carry was not reported CLOSE-PERIOD")
    else:
        print(f"OK  MUTANT        {name} -- a claim period the cited Close does not carry is reported CLOSE-PERIOD")
    # A reconciling Close carries exactly one `cites` link (close-v1.json).
    link = {"type": "cites", "target": "0" * 64}
    reconcile = {"tallies": dict.fromkeys(("matched", "a_only", "b_only", "conflicting", "insufficient",
                                           "unresolved"), 0), "status": "UNILATERAL"}
    body = dict(next(r for r in records if json_digest(r) == cited)["statement"], reconcile=reconcile)
    for label, links, valid in (("one", [link], True), ("no member", None, False), ("none", [], False),
                                ("two", [link, link], False)):
        candidate = body if links is None else dict(body, **{"x-evidence-links": links})
        if close_v1.is_valid(candidate) is not valid:
            findings.append(f"MUTANT-DID-NOT-FLIP {name}: a reconciling Close with {label} `cites` link(s) "
                            f"was {'refused' if valid else 'accepted'}")
        else:
            print(f"OK  MUTANT        {name} -- a reconciling Close with {label} `cites` link(s) is "
                  f"{'accepted' if valid else 'refused'}")

    if findings:
        print("\nFAIL — findings:")
        for f in findings:
            print(f"  {f}")
        return 1

    print(f"\nOK — {len(POSITIVES)} positive result(s), {len(NEGATIVES)} negative fixture(s), "
          f"{len(LINK_NEGATIVES)} link-walk negative(s), {len(CALIBRATION_NEGATIVES)} calibration "
          f"negative(s), {len(COVERAGE_NEGATIVES)} coverage "
          f"negative(s), {len(REVISION_NEGATIVES)} revision negative(s), and all mutant checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
