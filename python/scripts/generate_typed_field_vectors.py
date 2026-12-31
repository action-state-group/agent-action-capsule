# SPDX-License-Identifier: BSD-3-Clause
"""Generate the cases for a member of the wrong JSON type, or of the wrong form.

Check 1 requires REQUIRED fields "present and typed" (§6). The never-reject
rule for unregistered values (§4, §12) covers well-typed strings only: a list
or an object where a string belongs is a type error, not an unknown value, so
every verifier rejects it in check 1 with ``field_not_string``. Each case is
otherwise a verifying record, sealed with the reference compute_capsule_id;
its expected.json is derived from the reference verify() and then frozen
("reference-derived").

Two corpora:

- vectors/capsule/ (Python, Go, TypeScript and Rust): a list and an object in
  disposition.decision, effect.type and chain.relation; one shape in each of
  epoch_id, effect.external_ref and cross_party.correlator; and one shape in
  each member of a references[] entry's retention object; and the §5.5.5
  retention rules: no bound (retention_empty), not an object
  (field_not_object), declarant absent or null (missing_required_field); and
  a record whose declared values the result repeats (declared_retention); and
  the other typed members of a block, of disposition.expiry_policy, of a
  constraints[] entry and of log_coordinates, with one record that carries all
  of them well typed (build_typed_member_cases).
- provenance-mode-vectors/ (all four): one shape in each of
  provenance_mode.source_asserted_at, import_batch and imported_at on an
  otherwise well-formed backfilled record; and check 9 on strings, namely the
  RFC 3339 form of the two times and the digest form of the reference that
  supports time_rung "witnessed".

Each corpus's manifest (vectors.json) and SHA256SUMS (and vectors/SHA256SUMS
for vectors/capsule/) are updated in place; existing entries are kept.

Run:  cd python && PYTHONPATH=. python3 scripts/generate_typed_field_vectors.py
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from generate_v05_vectors import (  # noqa: E402
    OUT,
    VECTORS,
    assurance,
    expected_for,
    ident,
    policy_executed,
    seal,
    update_sums,
    write_json,
)

PM_OUT = VECTORS.parent / "provenance-mode-vectors"
HEX_1 = "1" * 64
PARENT = "a" * 64


def confirmed_effect(**overrides) -> dict:
    return {
        "status": "confirmed",
        "type": "write_order",
        "request_digest": HEX_1,
        "response_digest": HEX_1,
        "effect_attestation": "gate_executed",
        "irreversibility_class": "two_way",
        **overrides,
    }


def build_cases() -> list[dict]:
    cases = []
    for shape, decision, effect_type, relation in (
        ("list", ["accept"], ["write_order"], ["follows"]),
        ("object", {"value": "accept"}, {"value": "write_order"}, {"value": "follows"}),
    ):
        cases += [
            {
                "name": f"neg-field-not-string-decision-{shape}",
                "description": (
                    f"disposition.decision is a JSON {shape}, not a string: a type error, "
                    "not an unregistered value -> field_not_string (check 1)."
                ),
                "input": seal({
                    **ident(f"typed-decision-{shape}"),
                    "assurance": assurance("not_applicable", "standalone"),
                    "disposition": {**policy_executed(), "decision": decision},
                }),
            },
            {
                "name": f"neg-field-not-string-effect-type-{shape}",
                "description": (
                    f"effect.type is a JSON {shape}, not a string: a type error, "
                    "not an unregistered value -> field_not_string (check 1)."
                ),
                "input": seal({
                    **ident(f"typed-effect-type-{shape}"),
                    "effect": confirmed_effect(type=effect_type),
                    "assurance": assurance("confirmed", "standalone"),
                    "disposition": policy_executed(),
                }),
            },
            {
                "name": f"neg-field-not-string-chain-relation-{shape}",
                "description": (
                    f"chain.relation is a JSON {shape}, not a string: a type error, "
                    "not an unregistered value -> field_not_string (check 1)."
                ),
                "input": seal({
                    **ident(f"typed-chain-relation-{shape}"),
                    "assurance": assurance("not_applicable", "chained"),
                    "disposition": policy_executed(),
                    "chain": {"parent_capsule_id": PARENT, "relation": relation},
                }),
            },
        ]
    cases += [
        {
            "name": "neg-field-not-string-epoch-id-list",
            "description": (
                "epoch_id is a JSON list, not a string -> field_not_string (check 1)."
            ),
            "input": seal({
                **ident("typed-epoch-id-list"),
                "epoch_id": ["epoch-1"],
                "assurance": assurance("not_applicable", "standalone"),
                "disposition": policy_executed(),
            }),
        },
        {
            "name": "neg-field-not-string-external-ref-object",
            "description": (
                "effect.external_ref is a JSON object, not a string -> field_not_string (check 1)."
            ),
            "input": seal({
                **ident("typed-external-ref-object"),
                "effect": confirmed_effect(external_ref={"value": "order-7"}),
                "assurance": assurance("confirmed", "standalone"),
                "disposition": policy_executed(),
            }),
        },
        {
            "name": "neg-field-not-string-correlator-list",
            "description": (
                "cross_party.correlator is a JSON list, not a string -> field_not_string "
                "(check 1); the derived cross_party_rung is unilateral_fallback."
            ),
            "input": seal({
                **ident("typed-correlator-list"),
                "assurance": assurance("not_applicable", "standalone"),
                "disposition": policy_executed(),
                "cross_party": {
                    "initiator_ref": HEX_1,
                    "counterparty_ref": "2" * 64,
                    "correlator": ["exchange-corr-1"],
                    "substantive": False,
                },
            }),
        },
    ]
    retention_ref = {"type": "agent-action-capsule", "digest_alg": "SHA-256", "digest": "3" * 64}
    for field, shape, value in (
        ("declarant", "list", ["ACME-CO"]),
        ("retained-until", "object", {"value": "2027-01-01T00:00:00Z"}),
        ("not-retained-after", "list", ["2030-01-01T00:00:00Z"]),
    ):
        member = field.replace("-", "_")
        retention = {"declarant": "ACME-CO", "retained_until": "2027-01-01T00:00:00Z", member: value}
        # The bad entry is the second one, so the finding names references[1].
        cases.append({
            "name": f"neg-field-not-string-retention-{field}-{shape}",
            "description": (
                f"references[1].retention.{member} is a JSON {shape}, not a string -> "
                "field_not_string (check 1)."
            ),
            "input": seal({
                **ident(f"typed-retention-{field}-{shape}"),
                "assurance": assurance("not_applicable", "standalone"),
                "disposition": policy_executed(),
                "references": [
                    {**retention_ref, "digest": "4" * 64},
                    {**retention_ref, "retention": retention},
                ],
            }),
        })
    # §5.5.5 structural rules for a retention declaration, each on references[1].
    for name, retention, codes, what in (
        ("neg-retention-empty", {"declarant": "ACME-CO"}, ["retention_empty"],
         "carries neither retained_until nor not_retained_after"),
        ("neg-retention-not-object", ["ACME-CO", "2027-01-01T00:00:00Z"], ["field_not_object"],
         "is a JSON list, not an object"),
        ("neg-retention-declarant-missing", {"retained_until": "2027-01-01T00:00:00Z"}, ["missing_required_field"],
         "has no declarant, which is REQUIRED"),
        ("neg-retention-declarant-null", {"declarant": None, "retained_until": "2027-01-01T00:00:00Z"},
         ["missing_required_field"], "has a null declarant, which counts as missing (as for disposition.approver)"),
        ("neg-retention-null", None, ["field_not_object"],
         "is null: present but not an object, so its members are not checked"),
        ("neg-retention-declarant-missing-and-empty", {}, ["missing_required_field", "retention_empty"],
         "is an empty object: no declarant and no bound, reported in that order"),
    ):
        cases.append({
            "name": name,
            "expect": codes,
            "description": f"references[1].retention {what} -> {', '.join(codes)} (check 1, §5.5.5).",
            "input": seal({
                **ident(f"typed-{name[4:]}"),
                "assurance": assurance("not_applicable", "standalone"),
                "disposition": policy_executed(),
                "references": [
                    {**retention_ref, "digest": "4" * 64},
                    {**retention_ref, "retention": retention},
                ],
            }),
        })
    # The declared values are in the result as carried, in expected.json's
    # declared_retention, when the declaration passes check 1.
    cases.append({
        "name": "pos-retention-declared",
        "expect": [],
        "description": (
            "references[0], [2] and [3] declare a floor, a ceiling and both, and one entry "
            "has a member the draft does not name -> verifies clean; declared_retention repeats the three "
            "members of the draft as carried, not that one, and nothing for references[1], which declares none (§5.5.5)."
        ),
        "input": seal({
            **ident("typed-retention-declared"),
            "assurance": assurance("not_applicable", "standalone"),
            "disposition": policy_executed(),
            "references": [
                {**retention_ref, "retention": {"declarant": "ACME-CO", "retained_until": "2027-01-01T00:00:00Z"}},
                {**retention_ref, "digest": "4" * 64},
                {**retention_ref, "digest": "5" * 64,
                 "retention": {"declarant": "did:example:archive", "not_retained_after": "2030-01-01T00:00:00Z"}},
                {**retention_ref, "digest": "6" * 64,
                 "retention": {"declarant": "https://archive.example", "retained_until": "2027-01-01T00:00:00Z",
                               "not_retained_after": "2030-01-01T00:00:00Z", "x_note": "ours"}},
            ],
        }),
    })
    return cases


def build_typed_member_cases() -> list[dict]:
    """Check 1 on the typed members beyond the string-typed ones above. Each
    record is ``typed_record`` with one member replaced; the last case is that
    record as it is."""
    reference = {"type": "agent-action-capsule", "digest_alg": "SHA-256", "digest": "3" * 64}
    constraint = {"id": "caps", "check_type": "policy", "method": "exact_match", "result": "pass",
                  "severity": "blocking", "blocking": False, "evidence_digest": "5" * 64}

    def typed_record(name: str, *, disposition=(), effect=(), cross_party=(), entry=None, retention=None, index=7) -> dict:
        return seal({
            **ident(name),
            "effect": {"status": "planned", "type": "write_order", "irreversibility_class": "two_way",
                       "request_digest": HEX_1, **dict(effect)},
            "assurance": {**assurance("not_applicable", "standalone")},
            "disposition": {**policy_executed(), "decision": "deferred", "verdict_class": "deferred",
                            "reason_digest": "2" * 64,
                            "expiry_policy": {"ttl_seconds": 3600, "on_expiry": "expired"}, **dict(disposition)},
            "cross_party": {"initiator_ref": HEX_1, "counterparty_ref": "6" * 64, "correlator": "exchange-7",
                            "substantive": False, **dict(cross_party)},
            "constraints": [constraint, constraint if entry is None else entry],
            "references": [
                {**reference, "retention": retention or {"declarant": "ACME-CO", "retained_until": "2030-01-01T00:00:00Z",
                                                         "not_retained_after": "2031-01-01T00:00:00+01:00"}},
                {**reference, "digest": "4" * 64,
                 "log_coordinates": {"log_id": "log.example", "leaf_index": index, "inclusion_proof": {}}},
            ],
        })

    def policy(**members) -> dict:
        return {"disposition": {"expiry_policy": {"ttl_seconds": 3600, "on_expiry": "expired", **members}}}

    def bound(member: str, value: str) -> dict:
        return {"retention": {"declarant": "ACME-CO", member: value}}

    coordinates = "reference_log_coordinates_malformed"
    cases = []
    for name, member, what, code, change in (
        ("not-string-reason-digest-number", "disposition.reason_digest", "a JSON number, not a string",
         "field_not_string", {"disposition": {"reason_digest": 5}}),
        ("not-string-request-digest-null", "effect.request_digest", "null, not a string",
         "field_not_string", {"effect": {"request_digest": None}}),
        ("not-string-response-digest-list", "effect.response_digest", "a JSON list, not a string, on a failed effect",
         "field_not_string", None),
        ("not-bool-substantive-string", "cross_party.substantive", 'the string "yes", not a boolean',
         "field_not_bool", {"cross_party": {"substantive": "yes"}}),
        ("not-object-expiry-policy-string", "disposition.expiry_policy", "a string, not an object",
         "field_not_object", {"disposition": {"expiry_policy": "1 hour"}}),
        ("not-integer-ttl-seconds-string", "disposition.expiry_policy.ttl_seconds", "a decimal string, not an integer",
         "field_not_integer", policy(ttl_seconds="3600")),
        ("not-integer-ttl-seconds-boolean", "disposition.expiry_policy.ttl_seconds", "true, not an integer",
         "field_not_integer", policy(ttl_seconds=True)),
        ("not-string-on-expiry-list", "disposition.expiry_policy.on_expiry", "a JSON list, not a string",
         "field_not_string", policy(on_expiry=["expired"])),
        ("not-object-constraint-string", "constraints[1]", "a string, not an object",
         "field_not_object", {"entry": "caps"}),
        ("not-string-constraint-id-number", "constraints[1].id", "a JSON number, not a string",
         "field_not_string", {"entry": {**constraint, "id": 7}}),
        ("not-string-constraint-check-type-list", "constraints[1].check_type", "a JSON list, not a string",
         "field_not_string", {"entry": {**constraint, "check_type": ["policy"]}}),
        ("not-string-constraint-method-object", "constraints[1].method", "a JSON object, not a string",
         "field_not_string", {"entry": {**constraint, "method": {"name": "exact_match"}}}),
        ("not-string-constraint-evidence-digest-number", "constraints[1].evidence_digest", "a JSON number, not a string",
         "field_not_string", {"entry": {**constraint, "evidence_digest": 5}}),
        ("not-bool-constraint-blocking-string", "constraints[1].blocking", 'the string "yes", not a boolean',
         "field_not_bool", {"entry": {**constraint, "blocking": "yes"}}),
        ("not-integer-leaf-index-string", "references[1].log_coordinates.leaf_index", "a decimal string, not an integer",
         coordinates, {"index": "7"}),
        ("not-rfc3339-retained-until", "references[0].retention.retained_until", "a text that is no time",
         "field_not_rfc3339", bound("retained_until", "soon")),
        ("not-rfc3339-not-retained-after-date-only", "references[0].retention.not_retained_after", "a date alone",
         "field_not_rfc3339", bound("not_retained_after", "2031-01-01")),
        ("not-rfc3339-retained-until-no-offset", "references[0].retention.retained_until", "a time without an offset",
         "field_not_rfc3339", bound("retained_until", "2030-01-01T00:00:00")),
    ):
        case_name = f"neg-field-{name}"
        if change is None:
            record = seal({
                **ident(case_name[4:]),
                "effect": confirmed_effect(status="failed", response_digest=[HEX_1], effect_attestation="runtime_claimed"),
                "assurance": assurance("dispatched_unconfirmed", "standalone"),
                "disposition": {**policy_executed(), "verdict_class": "errored"},
            })
        else:
            record = typed_record(case_name[4:], **change)
        cases.append({
            "name": case_name,
            "expect": [code],
            "description": f"{member} is {what} -> {code} (check 1).",
            "input": record,
        })
    cases.append({
        "name": "neg-field-types-several",
        "expect": ["field_not_string", "field_not_bool", "field_not_integer", "field_not_string", "field_not_object",
                   "field_not_rfc3339", "field_not_rfc3339", coordinates],
        "description": (
            "reason_digest, substantive, ttl_seconds, on_expiry, one constraints entry, both retention bounds and "
            "leaf_index are of the wrong type or form in one record -> one finding each, in this order (check 1)."
        ),
        "input": typed_record(
            "field-types-several",
            disposition={"reason_digest": 5, "expiry_policy": {"ttl_seconds": "3600", "on_expiry": None}},
            cross_party={"substantive": 1}, entry=["caps"], index="7",
            retention={"declarant": "ACME-CO", "retained_until": "soon", "not_retained_after": "later"},
        ),
    })
    cases.append({
        "name": "pos-typed-members",
        "expect": [],
        "description": (
            "the same record with every one of these members well typed: reason_digest, request_digest, expiry_policy, "
            "substantive, two constraints entries, both retention bounds and leaf_index -> verifies clean."
        ),
        "input": typed_record("typed-members"),
    })
    return cases


def build_provenance_cases() -> list[dict]:
    cases = []
    for field, shape, value in (
        ("source-asserted-at", "object", {"value": "2026-01-01T00:00:00Z"}),
        ("import-batch", "list", ["import-2026-09"]),
        ("imported-at", "list", ["2026-09-22T00:00:00Z"]),
    ):
        member = field.replace("-", "_")
        provenance_mode = {
            "mode": "backfilled",
            "source_ref": {"type": "x-external-ledger-entry", "digest_alg": "SHA-256", "digest": "3" * 64},
            "source_asserted_at": "2026-01-01T00:00:00Z",
            "import_batch": "import-2026-09",
            "imported_at": "2026-09-22T00:00:00Z",
            member: value,
        }
        cases.append({
            "name": f"neg-field-not-string-provenance-{field}-{shape}",
            "description": (
                f"provenance_mode.{member} is a JSON {shape}, not a string, on an otherwise "
                "well-formed backfilled record -> field_not_string (check 1)."
            ),
            "input": seal({
                **ident(f"typed-provenance-{field}-{shape}"),
                "assurance": assurance("not_applicable", "standalone"),
                "disposition": policy_executed(),
                "provenance_mode": provenance_mode,
            }),
        })
    return cases


def build_provenance_form_cases() -> list[dict]:
    """Check 9 on the form of a backfilled record's times and of the
    reference that supports time_rung "witnessed"."""
    def case(name: str, what: str, codes: list[str], *, rung: str, references: list | None = None, **members) -> dict:
        result = f"-> {', '.join(codes)} (check 9)" if codes else "-> verifies clean"
        return {
            "name": name,
            "check": 9,
            "expect": codes,
            "rung": rung,
            "description": f"{what} {result}; derived.provenance_time_rung is '{rung}'.",
            "input": seal({
                **ident(f"form-{name[4:]}"),
                "assurance": assurance("not_applicable", "standalone"),
                "disposition": policy_executed(),
                "provenance_mode": {
                    "mode": "backfilled",
                    "source_ref": {"type": "x-external-ledger-entry", "digest_alg": "SHA-256", "digest": "3" * 64},
                    "source_asserted_at": "2026-01-01T00:00:00Z",
                    "import_batch": "import-2026-09",
                    "imported_at": "2026-09-22T00:00:00Z",
                    **members,
                },
                **({"references": references} if references is not None else {}),
            }),
        }

    def times(name: str, what: str, asserted: str, imported: str, bad: int) -> dict:
        return case(name, what, ["provenance_mode_time_malformed"] * bad, rung="self_attested",
                    source_asserted_at=asserted, imported_at=imported)

    def witnessed(name: str, what: str, supported: bool, *entries: tuple[str, str, str]) -> dict:
        return case(
            name, "time_rung 'witnessed' with a corroborates_source_time reference " + what,
            [] if supported else ["provenance_time_rung_overclaim"],
            rung="witnessed" if supported else "self_attested", time_rung="witnessed",
            references=[{"type": t, "digest_alg": a, "digest": d, "citation_purpose": "corroborates_source_time"}
                        for t, a, d in entries],
        )

    def source(name: str, what: str, *typed_digest: str, bad: bool) -> dict:
        ref = dict(zip(("type", "digest_alg", "digest"), typed_digest))
        return case(name, "a source_ref " + what, ["provenance_mode_source_ref_malformed"] * bad,
                    rung="self_attested", source_ref=ref)

    good, stamp = "2026-09-22T00:00:00Z", "x-witnessed-timestamp"
    return [
        times("pos-provenance-time-offset-and-fraction", "times with an offset and with a fraction",
              "2026-01-01T09:30:00+09:30", "2026-09-22T00:00:00.123456789Z", 0),
        times("pos-provenance-time-lower-case-and-leap-second", "a time in lower-case t and z, and a leap second",
              "2024-02-29t00:00:00z", "2016-12-31T23:59:60Z", 0),
        times("pos-provenance-time-year-0000", "29 February of year 0000, a leap year, and the last day of year 9999",
              "0000-02-29T00:00:00Z", "9999-12-31T23:59:59-23:59", 0),
        times("pos-provenance-time-leap-second-with-offset", "a leap second written with an offset, east and west of UTC",
              "2017-01-01T00:59:60+01:00", "2016-12-31T15:59:60-08:00", 0),
        times("neg-provenance-time-second-60-at-another-minute", "second 60 at a minute that ends no month in UTC",
              "2017-01-01T00:58:60+01:00", "2026-06-29T23:59:60Z", 2),
        times("neg-provenance-time-not-a-time", "two texts that are not times", "yesterday", "today", 2),
        times("neg-provenance-time-date-only", "source_asserted_at is a date alone", "2026-01-01", good, 1),
        times("pos-provenance-time-source-without-offset", "source_asserted_at has no offset, as its source gave it",
              "2025-06-05T16:06:37.787845", good, 0),
        times("pos-provenance-time-source-leap-second-without-offset", "source_asserted_at has second 60 and no offset",
              "2017-01-01T00:59:60", good, 0),
        times("neg-provenance-time-import-without-offset", "imported_at has no offset",
              "2026-01-01T00:00:00Z", "2026-09-22T00:00:00", 1),
        times("neg-provenance-time-source-no-such-day", "source_asserted_at has no offset and names 30 February",
              "2026-02-30T00:00:00", good, 1),
        times("neg-provenance-time-space-separator", "source_asserted_at has a space for the T",
              "2026-01-01 00:00:00Z", good, 1),
        times("neg-provenance-time-no-such-day", "imported_at names 29 February of a common year",
              "2026-01-01T00:00:00Z", "2026-02-29T00:00:00Z", 1),
        times("neg-provenance-time-hour-24", "imported_at has hour 24", "2026-01-01T00:00:00Z", "2026-09-22T24:00:00Z", 1),
        times("neg-provenance-time-offset-out-of-range", "imported_at has an offset of 24 hours",
              "2026-01-01T00:00:00Z", "2026-09-22T00:00:00+24:00", 1),
        times("neg-provenance-time-trailing-text", "imported_at ends in a line feed", "2026-01-01T00:00:00Z", good + "\n", 1),
        times("neg-provenance-time-other-digits", "source_asserted_at is written in Arabic-Indic digits",
              "2026-01-01T00:00:00Z".translate({ord(str(n)): 0x660 + n for n in range(10)}), good, 1),
        source("pos-provenance-source-ref-capsule-sha384", "to a Capsule by SHA-384",
               "agent-action-capsule", "SHA-384", "3" * 96, bad=False),
        source("pos-provenance-source-ref-foreign-digest", "of a foreign type, whose digest form that type owns",
               "x-external-ledger-entry", "SHA-256", "entry-7", bad=False),
        source("neg-provenance-source-ref-capsule-digest", "to a Capsule whose digest has another algorithm's length",
               "agent-action-capsule", "SHA-384", "3" * 64, bad=True),
        source("neg-provenance-source-ref-reanchor-digest", "to a Re-anchor Statement whose digest is upper-case hex",
               "agent-action-capsule-reanchor", "SHA-256", "A" * 64, bad=True),
        witnessed("pos-provenance-rung-sha384", "of a type this verifier does not know, by SHA-384", True,
                  ("example-timestamp", "SHA-384", "7" * 96)),
        witnessed("pos-provenance-rung-second-reference", "that is malformed and one that is not", True,
                  (stamp, "SHA-256", "zz"), (stamp, "SHA-256", "7" * 64)),
        witnessed("neg-provenance-rung-digest-not-hex", "whose digest is not hex", False, (stamp, "SHA-256", "zz")),
        witnessed("neg-provenance-rung-digest-upper-case", "whose digest is upper-case hex", False,
                  (stamp, "SHA-256", "A" * 64)),
        witnessed("neg-provenance-rung-digest-other-length", "whose digest has the length of another algorithm's", False,
                  (stamp, "SHA-384", "7" * 64)),
        witnessed("neg-provenance-rung-unknown-algorithm", "under an algorithm the profile does not define", False,
                  (stamp, "future-hash", "7" * 64)),
    ]


def update_listed_case_sums(sums: Path, root: Path, paths: list[Path]) -> None:
    """provenance-mode-vectors/SHA256SUMS style: case files only (no manifest),
    ordered by path component, so every existing line keeps its place."""
    lines = {line.split("  ", 1)[1]: line for line in sums.read_text(encoding="utf-8").splitlines()}
    for path in paths:
        if path.parent == root:
            continue
        name = path.relative_to(root).as_posix()
        lines[name] = f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {name}"
    ordered = sorted(lines, key=lambda name: tuple(name.split("/")))
    sums.write_text("".join(lines[n] + "\n" for n in ordered), encoding="utf-8")


def write_corpus(out: Path, cases: list[dict], sums: list[tuple], ensure_ascii: bool) -> None:
    """Write ``cases`` into ``out`` and its manifest; apply each (updater, SHA256SUMS, root).

    ``ensure_ascii`` is the manifest's existing style: each manifest is frozen
    byte for byte except for the entries appended here.
    """
    manifest_path = out / "vectors.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    by_name = {case["name"]: i for i, case in enumerate(manifest["cases"])}
    touched: list[Path] = []
    for case in cases:
        expected = expected_for(case["description"], case["input"])
        codes = [(f["check"], f["severity"], f["code"]) for f in expected["findings"] if f["severity"] == "error"]
        want, check = case.get("expect", ["field_not_string"]), case.get("check", 1)
        if expected["ok"] is bool(want) or codes != [(check, "error", code) for code in want]:
            raise SystemExit(f"{case['name']}: expected check-{check} {want}, got {expected['findings']}")
        if "rung" in case and expected["derived"].get("provenance_time_rung") != case["rung"]:
            raise SystemExit(f"{case['name']}: derived {expected['derived']}, not {case['rung']}")
        case_dir = out / case["name"]
        case_dir.mkdir(exist_ok=True)
        write_json(case_dir / "input.json", case["input"])
        write_json(case_dir / "expected.json", expected)
        touched += [case_dir / "input.json", case_dir / "expected.json"]
        entry = {"name": case["name"], "kind": expected["kind"], "description": case["description"],
                 "provenance": expected["provenance"]}
        if case["name"] in by_name:
            manifest["cases"][by_name[case["name"]]] = entry
        else:
            manifest["cases"].append(entry)
    manifest["count"] = len(manifest["cases"])
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=ensure_ascii) + "\n", encoding="utf-8")
    touched.append(manifest_path)
    for updater, sums_file, root in sums:
        updater(sums_file, root, touched)
    print(f"wrote {len(cases)} typed-field vectors to {out}")


def main() -> None:
    write_corpus(OUT, build_cases() + build_typed_member_cases(), [(update_sums, OUT / "SHA256SUMS", OUT),
                                      (update_sums, VECTORS / "SHA256SUMS", VECTORS)], ensure_ascii=False)
    write_corpus(PM_OUT, [*build_provenance_cases(), *build_provenance_form_cases()], [(update_listed_case_sums, PM_OUT / "SHA256SUMS", PM_OUT)],
                 ensure_ascii=True)


if __name__ == "__main__":
    main()
