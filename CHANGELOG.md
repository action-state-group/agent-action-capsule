# Changelog

This file covers the Go, Python and TypeScript packages. Each package tag has a heading that names
the package and version (`## go 0.14.0`, `## ts 0.8.0`); an entry that changed several packages is
listed under each of their tags. An entry that changed no package directory (spec, vectors, README)
is listed under the first tag of each package cut after it, and under Unreleased for a package with
no such tag. The Rust crates keep their own changelogs:
[`rust/agent-action-capsule/CHANGELOG.md`](rust/agent-action-capsule/CHANGELOG.md) and
[`rust/evidence-request/CHANGELOG.md`](rust/evidence-request/CHANGELOG.md). The headings that name
only a version (`## 0.12.0` and older) are repository-wide releases from before per-package tags;
each says which tags it matches.

## Unreleased

## go 0.41.0 — 2027-01-01

Tag `go/v0.41.0`. Every change to `go/` since the release before it.

**What passed before and now fails.** A Capsule fails check 1 from this release on, whenever it was sealed, when one of these optional members is present with the wrong JSON type, as draft -08 asks ("a member of the wrong JSON type fails this check"):

| Member | Finding | Example now refused |
|---|---|---|
| `disposition.reason_digest`, `effect.request_digest`, `effect.response_digest` | `field_not_string` | `5` |
| `cross_party.substantive` | `field_not_bool` | `"yes"` |
| `disposition.expiry_policy` | `field_not_object` | `"1 hour"` |
| `disposition.expiry_policy.ttl_seconds` | `field_not_integer` (new code) | `"3600"` |
| `disposition.expiry_policy.on_expiry` | `field_not_string` | `["expired"]` |
| an entry of `constraints` | `field_not_object` | `"caps"` |
| its `id`, `check_type`, `method`, `evidence_digest` | `field_not_string` | `7` |
| its `blocking` | `field_not_bool` | `"yes"` |
| `leaf_index` of a reference's `log_coordinates` | `reference_log_coordinates_malformed` | `"7"` |
| `retained_until`, `not_retained_after` of a reference's `retention` | `field_not_rfc3339` (new code) | `"soon"`, a date alone, a time without an offset |

`null` counts as the wrong type. Earlier releases pass such a record. Not new: a retention bound that is not a string at all, a `retention` with neither bound, and `log_coordinates` with one of its three members absent or `null` failed before too.

**What to do.** If you keep records from others, verify them again with this release; the finding names the member. The Capsule ID covers every member in the table, so such a record cannot be corrected in place: its producer seals a new one with a value of the right type. If you write records, write the typed value, `3600` and not `"3600"`. An optional member you have no value for is left out; for `log_coordinates` and `retention` leave out the whole object, since `log_coordinates` needs all three of its members and `retention` its `declarant` and at least one bound.

- **Breaking (Go):** `reanchor.Verify` refuses a Re-anchor Statement whose `issued_at` is not an RFC 3339 date-time in UTC (`statement_malformed`), and a chain whose Capsule fails `verify.Verify` (`capsule_malformed`; the detail names the checks). It took any text as `issued_at` and recomputed only the Capsule ID. A statement that names a member twice, or has text after its JSON value, is refused too (`statement_malformed`).

- The verifier reports what a record declares about retention. `DeclaredRetention` of the result has one entry per `references` entry that carries a well-formed `retention` object, with its position and the `declarant`, `retained_until` and `not_retained_after` the record gives; a member the draft does not name is left out. These are the record's own words: the verifier checks only that each is a string and each of the two times an RFC 3339 date-time, never that the promise is kept, and reporting them does not change the verdict. **Breaking for some Go code:** a `verify.VerificationResult` literal without field names no longer compiles, because the struct has a fifth field; name the fields (#1219).

- The registry data that ships with the package follows draft -08: no bare name is reserved for a constraint's `id`, `check_type` or `method`, the values are the producer's own (#1219); the effect mode `runtime_claimed` also covers a failure the runtime reported; and an absent `irreversibility_class` means that the class is not stated.

- **A checkpoint in a form this release does not know is withheld, not failed.** It takes effect with the first checkpointed-local-log release that answers `later-form`. No release does yet; this module requires v0.18.0, with which the result stays as it was. A checkpoint counts as one in a later form when its `cose` states the content type `application/cll-checkpoint-v` and a whole number from 2 without a leading zero, and its signature verifies under a checkpoint key you give for that log. Then the checkpoint result, interval coverage and per-record membership are `withheld` with the new finding `checkpoint_later_form`, the last two with `checkpoint_unverified` beside it, and the strict verdict is `INCOMPLETE` where it was `INVALID`. In a Bundle without records those two keep `no_records` alone. Carried witness receipts, a parent-log witness and a composed join whose key would come from such a checkpoint get the same finding. With no key for the log the finding is `checkpoint_unverified` alone. Every check that does not need the checkpoint's contents still runs and can still fail: a `witnesses` entry that is no receipt at all, a malformed parent-log witness block, or another log or key than the one the signed header names makes the verdict `INVALID`. Every checkpoint accepted before is still accepted, and any other wrong content type still fails (#1274).

  `StrictFailures` is empty for such a Bundle, as it already is when no given key covers a checkpoint, so a program that looks only at it takes the Bundle where it refused it before. `bundle.Verified` stays false when the Bundle's own checkpoint is in a later form; when only the parent log's checkpoint is, it is true where it was false. Whoever needs everything checked asks whether the `Verdict` that `bundle.VerifyStrict` returns is `VALID`.

## python 0.31.0 — 2027-01-01

Tag `python/v0.31.0`. Every change to `python/` since the release before it.

**What passed before and now fails.** A Capsule fails check 1 from this release on, whenever it was sealed, when one of these optional members is present with the wrong JSON type, as draft -08 asks ("a member of the wrong JSON type fails this check"):

| Member | Finding | Example now refused |
|---|---|---|
| `disposition.reason_digest`, `effect.request_digest`, `effect.response_digest` | `field_not_string` | `5` |
| `cross_party.substantive` | `field_not_bool` | `"yes"` |
| `disposition.expiry_policy` | `field_not_object` | `"1 hour"` |
| `disposition.expiry_policy.ttl_seconds` | `field_not_integer` (new code) | `"3600"` |
| `disposition.expiry_policy.on_expiry` | `field_not_string` | `["expired"]` |
| an entry of `constraints` | `field_not_object` | `"caps"` |
| its `id`, `check_type`, `method`, `evidence_digest` | `field_not_string` | `7` |
| its `blocking` | `field_not_bool` | `"yes"` |
| `leaf_index` of a reference's `log_coordinates` | `reference_log_coordinates_malformed` | `"7"` |
| `retained_until`, `not_retained_after` of a reference's `retention` | `field_not_rfc3339` (new code) | `"soon"`, a date alone, a time without an offset |

`null` counts as the wrong type. Earlier releases pass such a record. Not new: a retention bound that is not a string at all, a `retention` with neither bound, and `log_coordinates` with one of its three members absent or `null` failed before too.

**What to do.** If you keep records from others, verify them again with this release; the finding names the member. The Capsule ID covers every member in the table, so such a record cannot be corrected in place: its producer seals a new one with a value of the right type. If you write records, write the typed value, `3600` and not `"3600"`. An optional member you have no value for is left out; for `log_coordinates` and `retention` leave out the whole object, since `log_coordinates` needs all three of its members and `retention` its `declarant` and at least one bound. The builder raises `InvariantError` for a wrong type. For most of these members it did so before, when the part that holds the member is constructed; new is that `seal()` refuses one in `blocking`, `substantive` and `leaf_index`, and a retention bound that is not a date-time, which 0.30.0 sealed.

- The verifier reports what a record declares about retention. `declared_retention` of the result has one entry per `references` entry that carries a well-formed `retention` object, with its position and the `declarant`, `retained_until` and `not_retained_after` the record gives; a member the draft does not name is left out. These are the record's own words: the verifier checks only that each is a string and each of the two times an RFC 3339 date-time, never that the promise is kept, and reporting them does not change the verdict. `agent-action-capsule verify` prints them as "declared retention …, not verified", and the JSON of `verify --json` leaves the member out when there is none (#1219).

- `verify --store` says how many of the store's Capsules duplicate another one in it and so count once with it.

- A Producer Envelope with the SHA-384 content type is refused as `envelope_content_type_mismatch`, as draft -08 asks, also when its 96-hex Capsule ID is given. It was reported as `capsule_id_malformed`; such an envelope was refused before and still is (#1219).

- The registry data that ships with the package follows draft -08: no bare name is reserved for a constraint's `id`, `check_type` or `method`, the values are the producer's own (#1219); the effect mode `runtime_claimed` also covers a failure the runtime reported; and an absent `irreversibility_class` means that the class is not stated.

- **A checkpoint in a form this release does not know is withheld, not failed.** It takes effect with the first checkpointed-local-log release that answers `later-form`. No release does yet, and this package accepts only 0.24, so until a later release of this package accepts that one, the result stays as it was. A checkpoint counts as one in a later form when its `cose` states the content type `application/cll-checkpoint-v` and a whole number from 2 without a leading zero, and its signature verifies under a checkpoint key you give for that log. Then the checkpoint result, interval coverage and per-record membership are `withheld` with the new finding `checkpoint_later_form`, the last two with `checkpoint_unverified` beside it, and the strict verdict is `INCOMPLETE` where it was `INVALID`. In a Bundle without records those two keep `no_records` alone. Carried witness receipts, a parent-log witness and a composed join whose key would come from such a checkpoint get the same finding. With no key for the log the finding is `checkpoint_unverified` alone. Every check that does not need the checkpoint's contents still runs and can still fail: a `witnesses` entry that is no receipt at all, a malformed parent-log witness block, or another log or key than the one the signed header names makes the verdict `INVALID`. Every checkpoint accepted before is still accepted, and any other wrong content type still fails (#1274).

  `ok` is true for `INCOMPLETE`, as it already is when no given key covers a checkpoint, so a program that looks only at `ok` takes such a Bundle where it refused it before. Whoever needs everything checked calls `verify_bundle` with `strict=True` and asks whether `verdict` is `VALID`; without `strict=True` it is `None`.

## ts 0.31.0 — 2027-01-01

Tag `ts/v0.31.0`. Every change to `ts/` since the release before it.

**What passed before and now fails.** A Capsule fails check 1 from this release on, whenever it was sealed, when one of these optional members is present with the wrong JSON type, as draft -08 asks ("a member of the wrong JSON type fails this check"):

| Member | Finding | Example now refused |
|---|---|---|
| `disposition.reason_digest`, `effect.request_digest`, `effect.response_digest` | `field_not_string` | `5` |
| `cross_party.substantive` | `field_not_bool` | `"yes"` |
| `disposition.expiry_policy` | `field_not_object` | `"1 hour"` |
| `disposition.expiry_policy.ttl_seconds` | `field_not_integer` (new code) | `"3600"` |
| `disposition.expiry_policy.on_expiry` | `field_not_string` | `["expired"]` |
| an entry of `constraints` | `field_not_object` | `"caps"` |
| its `id`, `check_type`, `method`, `evidence_digest` | `field_not_string` | `7` |
| its `blocking` | `field_not_bool` | `"yes"` |
| `leaf_index` of a reference's `log_coordinates` | `reference_log_coordinates_malformed` | `"7"` |
| `retained_until`, `not_retained_after` of a reference's `retention` | `field_not_rfc3339` (new code) | `"soon"`, a date alone, a time without an offset |

`null` counts as the wrong type. Earlier releases pass such a record. Not new: a retention bound that is not a string at all, a `retention` with neither bound, and `log_coordinates` with one of its three members absent or `null` failed before too.

**What to do.** If you keep records from others, verify them again with this release; the finding names the member. The Capsule ID covers every member in the table, so such a record cannot be corrected in place: its producer seals a new one with a value of the right type. If you write records, write the typed value, `3600` and not `"3600"`. An optional member you have no value for is left out; for `log_coordinates` and `retention` leave out the whole object, since `log_coordinates` needs all three of its members and `retention` its `declarant` and at least one bound.

- `verifySettlements` and `structureFailures` accept the amounts of a record read with `decodeCapsuleJson`. They reported them as `amount_not_exact`, so valid settlements got no state (#1261). Read every record with `decodeCapsuleJson`, for `verifySettlements` too.

- `verifyStore` marks a backfilled Capsule chained with `chain.relation: "duplicates"` as `duplicate_collapsed`, and reports a parent that is itself backfilled as `duplicate_parent_not_contemporaneous`, as the Python, Go and Rust store checks do. Both are informational; no verdict changes.

- **A checkpoint in a form this release does not know is withheld, not failed.** It takes effect with the first checkpointed-local-log release that answers `later-form`. No release does yet, and this package accepts only 0.18, so until a later release of this package accepts that one, the result stays as it was. A checkpoint counts as one in a later form when its `cose` states the content type `application/cll-checkpoint-v` and a whole number from 2 without a leading zero, and its signature verifies under a checkpoint key you give for that log. Then the checkpoint result, interval coverage and per-record membership are `withheld` with the new finding `checkpoint_later_form`, the last two with `checkpoint_unverified` beside it, and the strict verdict is `INCOMPLETE` where it was `INVALID`. In a Bundle without records those two keep `no_records` alone. Carried witness receipts, a parent-log witness and a composed join whose key would come from such a checkpoint get the same finding. With no key for the log the finding is `checkpoint_unverified` alone. Every check that does not need the checkpoint's contents still runs and can still fail: a `witnesses` entry that is no receipt at all, a malformed parent-log witness block, or another log or key than the one the signed header names makes the verdict `INVALID`. Every checkpoint accepted before is still accepted, and any other wrong content type still fails (#1274).

  `strict.refusals` is empty for such a Bundle, as it already is when no given key covers a checkpoint, so a program that looks only at it takes the Bundle where it refused it before. `bundleVerified` stays false when the Bundle's own checkpoint is in a later form; when only the parent log's checkpoint is, it is true where it was false. When the Bundle's own checkpoint is in a later form, a verification page shows its records as incomplete and says: "This checkpoint says it's in a form this program doesn't know, so I couldn't check it. A newer version may be able to." Whoever needs everything checked calls `verifyBundle` with `strict: true` and asks whether `strict.verdict` is `VALID`.

## ts 0.30.0 — 2026-12-30

Tag `ts/v0.30.0`. Every change to `ts/` since the release before it.

Security: this release fixes a fault in earlier versions, described in [GHSA-p4c8-4pgh-8hc3](https://github.com/action-state-group/agent-action-capsule/security/advisories/GHSA-p4c8-4pgh-8hc3).

- TypeScript: `verifyClass1` and `verifyStore` refuse a record given as a JavaScript object that holds a fraction or an integer outside the safe range as a plain number, with `float_in_digest_field` or `unsafe_integer_in_digest_field`, as they do for a record read with `decodeCapsuleJson`. The checks on a record read its own members once, when the function is called; an inherited member counts as absent. Another value that has no canonical form, such as `undefined` or a BigInt, is reported as `capsule_id_uncomputable`, an existing code. Read records with `decodeCapsuleJson`, not with `JSON.parse`; for `verifySettlements`, use `JSON.parse` for now (#1261).

- `VerificationResult` has a new optional member `declaredRetention`: one entry per `references` entry that carries a well-formed `retention` object, with its position and the `declarant`, `retained_until` and `not_retained_after` the record gives. It is left out when there is none. These are the record's own words: the verifier checks only that each is a string, never that the promise is kept, and the verdict does not change (#1219).

- `verifyProducerEnvelope` refuses an envelope with the SHA-384 content type as `envelope_content_type_mismatch`, also when it is given a 96-hex Capsule ID. It reported `capsule_id_malformed` there; such an envelope was refused before and still is (#1219).

- Verification page: a file that does not verify is called a "file", not a "bundle". The line under the red box no longer repeats it: it says the records are not shown and names where the failed checks are listed, "How this page was checked" (#1249).

## go 0.40.0 — 2026-12-28

Tag `go/v0.40.0`. Every change to `go/` since the release before it.

**Disclosed values.** For a field a record marks `salted-pair/1`, give the verifier the whole `{"salt", "value"}` pair. A reader that shows the value (a page, a report) shows the value inside it; a reader of an earlier release shows the pair.

- **Disclosure verifiers follow the commitment mark (Go, Python, TypeScript, Rust), for envelopes and bundles.** A marked field matches only as its `{"salt", "value"}` pair; anything else is `disclosure_mismatch`, even when its digest equals the committed one. A field with a committed digest under a mark the reader does not know is not compared and is reported as `disclosure_unchecked`; a marked field with no committed digest stays `disclosure_no_committed_digest`, a failure. A reader of a matched marked field gets the value inside the pair. Strict Bundle verification reads an unchecked field as `INCOMPLETE` when nothing else fails (the `disclosures` claim is `withheld`), never `VALID`; a page draws such a Bundle's records and names the field under its banner. With any failed check the verdict stays `INVALID`.

- A Bundle checkpoint that encodes a small integer in the big-number form, in a claim the verifier does not read, is refused with checkpointed-local-log 0.24 (Python), 0.19 (Rust) and 0.18 (Go and TypeScript), and passes with 0.23, 0.18 and 0.17. The refusal is the correct result. This package now requires the newer versions in all four languages. Go: requires `github.com/action-state-group/checkpointed-local-log/go` v0.18.0 (was v0.17.0), and with it `github.com/fxamacker/cbor/v2` v2.10.0 and `golang.org/x/text` v0.43.0 (was v0.41.0).

- Go: `evidencerequest.ParseReply` names unknown `anchor` members in sort order, so one reply is always refused with the same text.

Go: the bundle package reads the completeness, certificate, checkpoint, membership and category_coverage members its format fixes through typed values, and each type assertion states what it relies on. No verdict, finding or digest changes.

- Go tests: state or check the invariant behind every type assertion reported by anti-slop, outside go/controllerbinding and go/cmd/cross_language (#1229).

- Go: the settlement, witness, verify and evidence-request packages read the members their formats fix through typed values, and each type assertion states what it relies on. A dataset plan whose `through_seq` was not decoded from JSON is refused instead of panicking.

- Go: `witness.ParseSignedCheckpointWithKeys`, and the bundle verifier's draft -01 read, take a checkpoint's time only from the claim named exactly `issued_at`. A further signed claim named `ISSUED_AT` was read as the time, which changed the checkpoint digest (#1232).

- Evidence commitment: the carriers text says a relative address is read from the commitment file's own address, and a new table gives two plain lines per item name (actionstate#3630).

- `spec/REGISTRY.md` §16 says that a registry row citing a deprecated derivation in a definition, such as `key-continuous-since`, keeps its meaning (#711).

- **Registry: commitment marks for a salted pair.** `agent_input_commitment` and `agent_output_commitment` (`"salted-pair/1"`) mark a digest taken over `{"salt", "value"}`; a reader accepts only the pair with the mark and only the bare value without it. A disclosed member under a mark the reader does not know is reported as `disclosure_unchecked`, which is not a pass.

- `spec/bindings/evidence-commitment-words-v0.md` has a row for `standard_history/6`, the History card a seller can commit to answering (actionstate#3344).

- CI: anti-slop-go runs on the Go code against a baseline that may only fall, and a check fails when code that moved to another repository comes back.

## python 0.30.0 — 2026-12-28

Tag `python/v0.30.0`. Every change to `python/` since the release before it.

**Disclosed values.** For a field a record marks `salted-pair/1`, give the verifier the whole `{"salt", "value"}` pair. A reader that shows the value (a page, a report) shows the value inside it; a reader of an earlier release shows the pair.

### Changed (python, breaking): `Capsule.seal()` and the typed blocks refuse a Capsule the draft does not allow

- `Capsule.seal()` runs `verify()` on the Capsule it made and raises `InvariantError` when a check fails, or when the Capsule claims an assurance mode its own bytes do not support (`anchored` before any receipt, for example). Sealing takes about 0.3 ms longer.
- `Capsule.seal()` still seals an `errored` Capsule that states no `effect`, with the `errored_effect_unknown` finding, and now warns (`FutureWarning`): a producer MUST record the `effect`, and a later release may refuse the Capsule. The CrewAI and LangChain listeners of capsule-evidence 0.23.0 to 0.27.0 write this shape for a failed crew or chain, as do those of capsule-emit up to 0.22.0 (CrewAI from 0.4.0, LangChain from 0.5.0); capsule-evidence 0.28.0 and later record the effect.
- `EffectRecord` takes only the draft's five statuses. `Disposition` refuses a `human_disposed` that is not a boolean, the verdict class `failed`, and an `expiry_policy` on anything but a deferral. `ConstraintRecord` refuses an `id`, `check_type` or `method` that is neither snake_case nor namespaced.

### Fixed (python): `parse_capsule(...).seal()` gives the Capsule's own ID

`parse_capsule` dropped the members it has no field for (`epoch_id`, `decision_id`, a reference's `retention`, a profile's own members, nulls and empty arrays), so sealing again gave another `capsule_id`. It now keeps all of them for a Capsule it accepts, and it refuses at parse time some input it used to read as a default, such as `expiry_policy: null` (`InvariantError`). A block that holds such members can be taken out of a parsed Capsule, but `seal()` refuses it when it was changed, since the change could lose them. `Capsule` has the new fields `epoch_id`, `decision_id` and `extensions`, and `ReferenceEntry` has `retention`. ([#1219](https://github.com/action-state-group/agent-action-capsule/issues/1219))

### Fixed (python): a record's text no longer breaks a line of the printed report

- `agent-action-capsule verify` and `python -m agent_action_capsule.registry_conformance` print control and format characters from a record or a file name as escapes (`\n`, `\x1b`, `\u202e`). A line break in a member used to split the report's line. `--json` output, results and exit codes are unchanged ([#1226](https://github.com/action-state-group/agent-action-capsule/issues/1226)).
- For library users: a finding's `detail` can still hold such characters, so escape them before you print it. The Python, TypeScript and Rust documentation of `Finding` now says so.

### Other changes (python)

- **Disclosure verifiers follow the commitment mark (Go, Python, TypeScript, Rust), for envelopes and bundles.** A marked field matches only as its `{"salt", "value"}` pair; anything else is `disclosure_mismatch`, even when its digest equals the committed one. A field with a committed digest under a mark the reader does not know is not compared and is reported as `disclosure_unchecked`; a marked field with no committed digest stays `disclosure_no_committed_digest`, a failure. A reader of a matched marked field gets the value inside the pair. Strict Bundle verification reads an unchecked field as `INCOMPLETE` when nothing else fails (the `disclosures` claim is `withheld`), never `VALID`; a page draws such a Bundle's records and names the field under its banner. With any failed check the verdict stays `INVALID`.

- Python: `parse_capsule` and `ModelAttestation` accept a `model_attestation` that names only its model or only its provider, as `verify()` already did (#1220).

- A Bundle checkpoint that encodes a small integer in the big-number form, in a claim the verifier does not read, is refused with checkpointed-local-log 0.24 (Python), 0.19 (Rust) and 0.18 (Go and TypeScript), and passes with 0.23, 0.18 and 0.17. The refusal is the correct result. This package now requires the newer versions in all four languages. Go: requires `github.com/action-state-group/checkpointed-local-log/go` v0.18.0 (was v0.17.0), and with it `github.com/fxamacker/cbor/v2` v2.10.0.

- Python: the `bundle` extra requires `checkpointed-local-log` `>=0.24.0,<0.25` (was `>=0.23.0,<0.25`). 0.23 is no longer accepted: one Bundle could get two verdicts by installed version.

- Evidence commitment: the carriers text says a relative address is read from the commitment file's own address, and a new table gives two plain lines per item name (actionstate#3630).

- `spec/REGISTRY.md` §16 says that a registry row citing a deprecated derivation in a definition, such as `key-continuous-since`, keeps its meaning (#711).

- **Registry: commitment marks for a salted pair.** `agent_input_commitment` and `agent_output_commitment` (`"salted-pair/1"`) mark a digest taken over `{"salt", "value"}`; a reader accepts only the pair with the mark and only the bare value without it. A disclosed member under a mark the reader does not know is reported as `disclosure_unchecked`, which is not a pass.

- `spec/bindings/evidence-commitment-words-v0.md` has a row for `standard_history/6`, the History card a seller can commit to answering (actionstate#3344).

## ts 0.29.0 — 2026-12-28

Tag `ts/v0.29.0`. Every change to `ts/` since the release before it.

**Disclosed values.** For a field a record marks `salted-pair/1`, give the verifier the whole `{"salt", "value"}` pair. A reader that shows the value (a page, a report) shows the value inside it; a reader of an earlier release shows the pair.

- **Disclosure verifiers follow the commitment mark (Go, Python, TypeScript, Rust), for envelopes and bundles.** A marked field matches only as its `{"salt", "value"}` pair; anything else is `disclosure_mismatch`, even when its digest equals the committed one. A field with a committed digest under a mark the reader does not know is not compared and is reported as `disclosure_unchecked`; a marked field with no committed digest stays `disclosure_no_committed_digest`, a failure. A reader of a matched marked field gets the value inside the pair. Strict Bundle verification reads an unchecked field as `INCOMPLETE` when nothing else fails (the `disclosures` claim is `withheld`), never `VALID`; a page draws such a Bundle's records and names the field under its banner. With any failed check the verdict stays `INVALID`.

- TypeScript reports: `reportState()` can return `"unchecked"`, `withheldReports()` counts `unchecked`, and a report has `reportsUnchecked`. A caller that handles every `ReportState` adds that case.

- A Bundle checkpoint that encodes a small integer in the big-number form, in a claim the verifier does not read, is refused with checkpointed-local-log 0.24 (Python), 0.19 (Rust) and 0.18 (Go and TypeScript), and passes with 0.23, 0.18 and 0.17. The refusal is the correct result. This package now requires the newer versions in all four languages. Go: requires `github.com/action-state-group/checkpointed-local-log/go` v0.18.0 (was v0.17.0), and with it `github.com/fxamacker/cbor/v2` v2.10.0.

- TypeScript: the optional peer `@action-state-group/cll` is `>=0.18.0 <0.19.0` (was exactly 0.17.0). 0.17.0 is no longer accepted: one Bundle could get two verdicts by installed version.

- Evidence commitment: the carriers text says a relative address is read from the commitment file's own address, and a new table gives two plain lines per item name (actionstate#3630).

- `spec/REGISTRY.md` §16 says that a registry row citing a deprecated derivation in a definition, such as `key-continuous-since`, keeps its meaning (#711).

- **Registry: commitment marks for a salted pair.** `agent_input_commitment` and `agent_output_commitment` (`"salted-pair/1"`) mark a digest taken over `{"salt", "value"}`; a reader accepts only the pair with the mark and only the bare value without it. A disclosed member under a mark the reader does not know is reported as `disclosure_unchecked`, which is not a pass.

- `spec/bindings/evidence-commitment-words-v0.md` has a row for `standard_history/6`, the History card a seller can commit to answering (actionstate#3344).

- **TypeScript: the page says why a value was not checked.** Its `disclosure_unchecked` sentence now says the record seals the field in a form this reader does not know, and gives the commitment mark. `DisclosureResult` has a new `mark` for that finding.

## python 0.29.0 — 2026-12-28

Tag `python/v0.29.0`. Every change to `python/` since the release before it.

**What passed before and now fails.** A Capsule that one of these describes fails Class 1 from this release on, whenever it was sealed:

- `verdict_class: "errored"` with a derived `effect_mode` other than `dispatched_unconfirmed` (`verdict_effect_conflict`, check 4): an errored Capsule whose effect is `planned` or `confirmed`, for example. One that carries no `effect` member still passes, see `errored_effect_unknown` below. For an action that ran and threw, a producer writes an `effect` with an `effect_attestation` and `status` `dispatched` when the final state is not known, or `failed` when the runtime reported the failure; for one that never dispatched, `engine_failure` and no effect, or a `planned` one; for one with a confirmed result, `executed`.
- A `provenance_mode.source_asserted_at` or `imported_at` that is not an RFC 3339 date-time such as `2026-01-01T00:00:00Z` (new code `provenance_mode_time_malformed`, check 9). An offset and a fraction are allowed, and second 60 only at the end of a month in UTC. `source_asserted_at` may leave out the offset: a source that states no time zone is carried as given, none is assumed, and second 60 is then allowed at any minute. A date alone, or a space for the `T`, fails: a source that gives only a day cannot be imported as a `backfilled` record, since a producer does not make up the time.
- A claimed `time_rung: "witnessed"` with no `corroborates_source_time` reference whose `digest_alg` is SHA-256 or SHA-384 and whose `digest` is lower-case hex of that algorithm's length (`provenance_time_rung_overclaim`, check 9). One such reference is enough. A Capsule that claims no rung still passes, but without such a reference its derived `provenance_time_rung` is now `self_attested`, not `witnessed`.
- A `references` entry of type `agent-action-capsule` or `agent-action-capsule-reanchor` whose `digest` is not 64 lower-case hex digits for SHA-256 or 96 for SHA-384 (`reference_malformed`, check 1), and a `provenance_mode.source_ref` of these types likewise (`provenance_mode_source_ref_malformed`, check 9). The re-anchor type is no longer reported as unresolved.
- A Capsule that declares a `digest_alg`, which this package does not implement, over a 64-hex SHA-256 ID (`digest_alg_unsupported`, check 1). No ID is computed for it, and `compute_capsule_id` and `parse_capsule` refuse it.
- JSON text in which an object, at any depth, holds one member name twice: the `verify` command, the new `loads_capsule()` and the Evidence Bundle producer refuse it. In a store, such a line is a problem, not a skipped line. Bundle fragments, receipts and Evidence Results are read as before.
- `verify --transparent` and `verify_transparent()` say `anchored` only when every registration check passed, as the Capsule draft requires (Registration and Receipts):
  - the receipt proves this statement's own log entry, which is computed from the statement. `--log-key` alone is enough; `--leaf-entry-hex` is optional and must be that entry;
  - the statement carries `iss` and `sub`;
  - its payload is the raw Capsule ID of the Capsule given with the new `--capsule <file>` (`capsule_path`), which must pass Class 1 and recompute to it;
  - the Producer Envelope that file carries (`signature` and `key_id`), if any, verifies. An ML-DSA one needs the producer's public COSE_Key: `--producer-key <file>` (`producer_keys`). An envelope can be taken out of the file without changing the Capsule ID, so `producer_signature: unclaimed` beside `anchored` means only that this file carried none.

  **Exit code 0 does not mean `anchored`.** With `--log-key` and `--leaf-entry-hex`, a verified receipt used to give `anchored` and exit 0 together; without `--capsule` the exit code is still 0 and the tier is now `self_attested`. The same holds with `--capsule` when the statement lacks `iss` or `sub`, or when the Capsule carries an ML-DSA signature and no `--producer-key` was given. A script that needs a registration reads `attestation_tier` and requires `anchored`. `--log-key` alone now asks for the receipt check, so a statement whose receipt is missing or does not verify exits 1.

  Without `--capsule`, or for a statement that carries the Capsule as JSON, a verified receipt now gives `self_attested` with a `[NOT ANCHORED]` line that says why (`tier_reasons`). For a statement over a Capsule ID, add `--capsule` to get `anchored`; for one that carries the Capsule, register its Capsule ID (`submit_anchor()` returns the statement and the keys to check it with). A receipt or a `--leaf-entry-hex` for another entry fails; a failed receipt beside one that verifies is a `receipt_findings` line that names it.

**Records you checked with an older version.** Two kinds of signed record read as `authored` there and are `invalid` now. Check again what you accepted: verify it with this version.

- A record that declares a `digest_alg` such as SHA-384 while its signature is over the SHA-256 ID. Accepted up to python 0.28.0, ts 0.27.0, go v0.38.0 and crate 0.25.0. Only the holder of the signing key can make one.
- A record signed under an Ed25519 key of small order, for which anyone can make a signature. Accepted up to python 0.21.0 with `scitt-cose` before 0.7.0, up to ts 0.19.0, up to go v0.28.0 and up to crate 0.17.0. In TypeScript it depended on the Node.js version you had: treat such a record as accepted. Refused since python 0.22.0, ts 0.20.0, go v0.29.0 and crate 0.18.0, whatever the `scitt-cose` package or Node.js.

A program that still uses an older version of this library accepts these records until it updates.

**Other changes.**

- The record signature check follows the record's `digest_alg` (#1221): `verify_record_signature` grades a signed record that declares one `invalid`, since this package does not implement SHA-384 Capsules and check 1 refuses the record. A record without `digest_alg` keeps its verdict.
- An errored Capsule that carries no `effect` member passes, as before, with the new informational finding `errored_effect_unknown` (check 4): whether the effect happened is not known, and it may have happened in part. Its derived `effect_mode` is now `dispatched_unconfirmed`, not `not_applicable`, so nobody reads it as "nothing happened". `effect: null` fails.
- Checks 1, 2 and 6 follow the Capsule draft where the four verifiers differed from it (#1214). `ok` does not change; which findings a refused Capsule gets does. A malformed `capsule_id` no longer stops the recomputation: the result carries the recomputed ID, and check 2 fails (`capsule_id_mismatch`) as well as check 1. A `chain` without `relation`, or with a malformed `parent_capsule_id`, fails check 1, not check 6. Without a store, check 6 now fails only for a `references` entry that repeats the chain parent.
- The `bundle` extra takes `checkpointed-local-log` `>=0.23.0,<0.25` (was `>=0.23.0,<0.24`). Tested with the published 0.23.0 and with the source of 0.24.0, which refuses more: an empty issuer or subject, another encoding, claims out of order.
- Spec, no change to what the implementations do: Bundle -05 says how an empty history is reported (no history as of the checkpoint's signed time, neither a pass nor a failure), that a `checkpoint` that is not an object, or whose `cose` is `null`, is malformed, and that checkpoint claims out of deterministic CBOR order fail as `checkpoint_claims_not_deterministic` unless the `checkpoint` object lacks a required member or a copied value differs; Capsule -08 check 6 says when a chain parent fails and when a bare identifier is accepted (#926).
- Vectors: 31 new cases in `vectors/capsule/`, nine of them by @actaseal (#1200), 27 in `provenance-mode-vectors/`, 18 in the new `vectors/cnsa-sha384/record/`, and `vectors/cross-language/duplicate-member-names.json`. Two cases of `vectors/cnsa-sha384/capsule` now expect the recomputed ID, and that set cites draft -08.

Pull requests: #1204, #1209, #1211, #1215, #1216, #1217, #1218, #1221.

## ts 0.28.0 — 2026-12-28

Tag `ts/v0.28.0`. Every change to `ts/` since the release before it.

**What passed before and now fails.** A Capsule that one of these describes fails Class 1 from this release on, whenever it was sealed:

- `verdict_class: "errored"` with a derived `effect_mode` other than `dispatched_unconfirmed` (`verdict_effect_conflict`, check 4): an errored Capsule whose effect is `planned` or `confirmed`, for example. One that carries no `effect` member still passes, see `errored_effect_unknown` below. For an action that ran and threw, a producer writes an `effect` with an `effect_attestation` and `status` `dispatched` when the final state is not known, or `failed` when the runtime reported the failure; for one that never dispatched, `engine_failure` and no effect, or a `planned` one; for one with a confirmed result, `executed`.
- A `provenance_mode.source_asserted_at` or `imported_at` that is not an RFC 3339 date-time such as `2026-01-01T00:00:00Z` (new code `provenance_mode_time_malformed`, check 9). An offset and a fraction are allowed, and second 60 only at the end of a month in UTC. `source_asserted_at` may leave out the offset: a source that states no time zone is carried as given, none is assumed, and second 60 is then allowed at any minute. A date alone, or a space for the `T`, fails: a source that gives only a day cannot be imported as a `backfilled` record, since a producer does not make up the time.
- A claimed `time_rung: "witnessed"` with no `corroborates_source_time` reference whose `digest_alg` is SHA-256 or SHA-384 and whose `digest` is lower-case hex of that algorithm's length (`provenance_time_rung_overclaim`, check 9). One such reference is enough. A Capsule that claims no rung still passes, but without such a reference its derived `provenance_time_rung` is now `self_attested`, not `witnessed`.
- A `references` entry of type `agent-action-capsule` or `agent-action-capsule-reanchor` whose `digest` is not 64 lower-case hex digits for SHA-256 or 96 for SHA-384 (`reference_malformed`, check 1), and a `provenance_mode.source_ref` of these types likewise (`provenance_mode_source_ref_malformed`, check 9). The re-anchor type is no longer reported as unresolved.
- A Capsule that declares a `digest_alg`, which this package does not implement, over a 64-hex SHA-256 ID (`digest_alg_unsupported`, check 1). No ID is computed for it, and `computeCapsuleId` and `sealCapsule` refuse it.

**Records you checked with an older version.** Two kinds of signed record read as `authored` there and are `invalid` now. Check again what you accepted: verify it with this version.

- A record that declares a `digest_alg` such as SHA-384 while its signature is over the SHA-256 ID. Accepted up to python 0.28.0, ts 0.27.0, go v0.38.0 and crate 0.25.0. Only the holder of the signing key can make one.
- A record signed under an Ed25519 key of small order, for which anyone can make a signature. Accepted up to python 0.21.0 with `scitt-cose` before 0.7.0, up to ts 0.19.0, up to go v0.28.0 and up to crate 0.17.0. In TypeScript it depended on the Node.js version you had: treat such a record as accepted. Refused since python 0.22.0, ts 0.20.0, go v0.29.0 and crate 0.18.0, whatever the `scitt-cose` package or Node.js.

A program that still uses an older version of this library accepts these records until it updates.

**Other changes.**

- The record signature check follows the record's `digest_alg` (#1221): `verifyRecordSignature` grades a signed record that declares one `invalid`, since this package does not implement SHA-384 Capsules and check 1 refuses the record. A record without `digest_alg` keeps its verdict.
- An errored Capsule that carries no `effect` member passes, as before, with the new informational finding `errored_effect_unknown` (check 4): whether the effect happened is not known, and it may have happened in part. Its derived `effect_mode` is now `dispatched_unconfirmed`, not `not_applicable`, so nobody reads it as "nothing happened". `effect: null` fails.
- Checks 1, 2 and 6 follow the Capsule draft where the four verifiers differed from it (#1214). `ok` does not change; which findings a refused Capsule gets does. A malformed `capsule_id` no longer stops the recomputation: the result carries the recomputed ID, and check 2 fails (`capsule_id_mismatch`) as well as check 1. A `chain` without `relation`, or with a malformed `parent_capsule_id`, fails check 1, not check 6. Without a store, check 6 now fails only for a `references` entry that repeats the chain parent.
- An unregistered `domain` or `provenance` value gives the informational finding Python gives (`domain_unknown_value`, `provenance_unknown_value`; none for a value that starts with `x-`). Reported by @actaseal (#1201).
- Spec, no change to what the implementations do: Bundle -05 says how an empty history is reported (no history as of the checkpoint's signed time, neither a pass nor a failure), that a `checkpoint` that is not an object, or whose `cose` is `null`, is malformed, and that checkpoint claims out of deterministic CBOR order fail as `checkpoint_claims_not_deterministic` unless the `checkpoint` object lacks a required member or a copied value differs; Capsule -08 check 6 says when a chain parent fails and when a bare identifier is accepted (#926).
- Vectors: 31 new cases in `vectors/capsule/`, nine of them by @actaseal (#1200), 27 in `provenance-mode-vectors/`, 18 in the new `vectors/cnsa-sha384/record/`, and `vectors/cross-language/duplicate-member-names.json`. Two cases of `vectors/cnsa-sha384/capsule` now expect the recomputed ID, and that set cites draft -08.

Pull requests: #1204, #1209, #1211, #1215, #1216, #1218, #1221.

## go 0.39.0 — 2026-12-28

Tag `go/v0.39.0`. Every change to `go/` since the release before it.

**With `capsule-evidence/go`, raise both together.** This module requires `checkpointed-local-log/go` v0.17.0 or newer, as v0.38.0 did. With it, `capsule-evidence/go` v0.13.1, v0.14.0, v0.15.0 and v0.16.0 build and then refuse intact older books as corrupt ([capsule-evidence#1431](https://github.com/action-state-group/capsule-evidence/issues/1431)). Use `capsule-evidence/go` v0.17.0 or newer.

**What passed before and now fails.** A Capsule that one of these describes fails Class 1 from this release on, whenever it was sealed:

- `verdict_class: "errored"` with a derived `effect_mode` other than `dispatched_unconfirmed` (`verdict_effect_conflict`, check 4): an errored Capsule whose effect is `planned` or `confirmed`, for example. One that carries no `effect` member still passes, see `errored_effect_unknown` below. For an action that ran and threw, a producer writes an `effect` with an `effect_attestation` and `status` `dispatched` when the final state is not known, or `failed` when the runtime reported the failure; for one that never dispatched, `engine_failure` and no effect, or a `planned` one; for one with a confirmed result, `executed`.
- A `provenance_mode.source_asserted_at` or `imported_at` that is not an RFC 3339 date-time such as `2026-01-01T00:00:00Z` (new code `provenance_mode_time_malformed`, check 9). An offset and a fraction are allowed, and second 60 only at the end of a month in UTC. `source_asserted_at` may leave out the offset: a source that states no time zone is carried as given, none is assumed, and second 60 is then allowed at any minute. A date alone, or a space for the `T`, fails: a source that gives only a day cannot be imported as a `backfilled` record, since a producer does not make up the time.
- A claimed `time_rung: "witnessed"` with no `corroborates_source_time` reference whose `digest_alg` is SHA-256 or SHA-384 and whose `digest` is lower-case hex of that algorithm's length (`provenance_time_rung_overclaim`, check 9). One such reference is enough. A Capsule that claims no rung still passes, but without such a reference its derived `provenance_time_rung` is now `self_attested`, not `witnessed`.
- A `provenance_mode.source_ref` of type `agent-action-capsule` or `agent-action-capsule-reanchor` whose `digest` is not 64 lower-case hex digits for SHA-256 or 96 for SHA-384 (`provenance_mode_source_ref_malformed`, check 9). `references` entries of these types already were held to this form.
- JSON text in which an object, at any depth, holds one member name twice: `verify.DecodeCapsuleJSON` and the Evidence Bundle producer refuse it. Bundle fragments, receipts and Evidence Results are read as before.

**Records you checked with an older version.** Two kinds of signed record read as `authored` there and are `invalid` now. Check again what you accepted: verify it with this version.

- A record that declares a `digest_alg` such as SHA-384 while its signature is over the SHA-256 ID. Accepted up to python 0.28.0, ts 0.27.0, go v0.38.0 and crate 0.25.0. Only the holder of the signing key can make one.
- A record signed under an Ed25519 key of small order, for which anyone can make a signature. Accepted up to python 0.21.0 with `scitt-cose` before 0.7.0, up to ts 0.19.0, up to go v0.28.0 and up to crate 0.17.0. In TypeScript it depended on the Node.js version you had: treat such a record as accepted. Refused since python 0.22.0, ts 0.20.0, go v0.29.0 and crate 0.18.0, whatever the `scitt-cose` package or Node.js.

A program that still uses an older version of this library accepts these records until it updates.

**Other changes.**

- The record signature check follows the record's `digest_alg` (#1221): `envelope.VerifyRecordSignature`, `VerifyRecordSignatureWithKeys` and `RecordSigner` recompute the Capsule ID under the algorithm the record declares. A record that declares SHA-384 is `authored` only under the CNSA 2.0 profile's envelope: ML-DSA-87 with a 48-byte `kid`, over the SHA-384 Capsule ID. Any other declared value is `invalid`. A record without `digest_alg` keeps its verdict.
- An errored Capsule that carries no `effect` member passes, as before, with the new informational finding `errored_effect_unknown` (check 4): whether the effect happened is not known, and it may have happened in part. Its derived `effect_mode` is now `dispatched_unconfirmed`, not `not_applicable`, so nobody reads it as "nothing happened". `effect: null` fails.
- Checks 1, 2 and 6 follow the Capsule draft where the four verifiers differed from it (#1214). `ok` does not change; which findings a refused Capsule gets does. A malformed `capsule_id` no longer stops the recomputation: the result carries the recomputed ID, and check 2 fails (`capsule_id_mismatch`) as well as check 1. A `chain` without `relation`, or with a malformed `parent_capsule_id` or one of the other digest algorithm, fails check 1, not check 6. Without a store, check 6 now fails only for a `references` entry that repeats the chain parent.
- An unregistered `domain` or `provenance` value gives the informational finding Python gives (`domain_unknown_value`, `provenance_unknown_value`; none for a value that starts with `x-`). Reported by @actaseal (#1201).
- `canonical`: JCS text is written into a pooled buffer, and the depth is checked while writing. The output is the same (#1208).
- Spec, no change to what the implementations do: Bundle -05 says how an empty history is reported (no history as of the checkpoint's signed time, neither a pass nor a failure), that a `checkpoint` that is not an object, or whose `cose` is `null`, is malformed, and that checkpoint claims out of deterministic CBOR order fail as `checkpoint_claims_not_deterministic` unless the `checkpoint` object lacks a required member or a copied value differs; Capsule -08 check 6 says when a chain parent fails and when a bare identifier is accepted (#926).
- Vectors: 31 new cases in `vectors/capsule/`, nine of them by @actaseal (#1200), 27 in `provenance-mode-vectors/`, 18 in the new `vectors/cnsa-sha384/record/`, and `vectors/cross-language/duplicate-member-names.json`. Two cases of `vectors/cnsa-sha384/capsule` now expect the recomputed ID, and that set cites draft -08.

Pull requests: #1204, #1208, #1209, #1211, #1215, #1216, #1218, #1221.

## python 0.28.0 — 2026-12-27

Tag `python/v0.28.0`. Every change to `python/` since the release before it.

- Evidence Bundles whose checkpoint is in the draft -01 claims form still pass: the signature is checked
  by `checkpointed-local-log`'s named read, and the checkpoint claim, interval coverage, per-record
  membership and a parent log witness that rests on it carry `checkpoint_earlier_form`. A composed History
  member whose anchor checkpoint is in that form reads `earlier-form` (never `verified`), keeps its join
  view, and every join derived from it carries the finding. A join whose key was read from such a
  checkpoint carries it too (#1198).
- The `bundle` extra requires `checkpointed-local-log` `>=0.23.0,<0.24` (was `>=0.19.1,<0.23`): without
  the named read nothing is labelled.

## ts 0.27.0 — 2026-12-27

Tag `ts/v0.27.0`. Every change to `ts/` since the release before it.

- Evidence Bundles whose checkpoint is in the draft -01 claims form still pass: the signature is checked
  by `checkpointed-local-log`'s named read, and the checkpoint claim, interval coverage, per-record
  membership and a parent log witness that rests on it carry `checkpoint_earlier_form`. A composed History
  member whose anchor checkpoint is in that form reads `earlier-form` (never `verified`), keeps its join
  view, and every join derived from it carries the finding. A join whose key was read from such a
  checkpoint carries it too (#1198).
- The optional peer dependency `@action-state-group/cll` moves to
  `0.17.0` (was `0.12.0`), which has the named read.
- The verification page shows such a checkpoint as `earlier-form` with the library's sentence, never as
  verified.

## go 0.38.0 — 2026-12-27

Tag `go/v0.38.0`. Every change to `go/` since the release before it.

- Evidence Bundles whose checkpoint is in the draft -01 claims form still pass: the signature is checked
  by `checkpointed-local-log`'s named read, and the checkpoint claim, interval coverage, per-record
  membership and a parent log witness that rests on it carry `checkpoint_earlier_form`. A composed History
  member whose anchor checkpoint is in that form reads `earlier-form` (never `verified`), keeps its join
  view, and every join derived from it carries the finding. A join whose key was read from such a
  checkpoint carries it too (#1198).
- Requires `checkpointed-local-log/go` `v0.17.0` (was `v0.12.0`), which has the named read.

## python 0.27.1 — 2026-12-27

Tag `python/v0.27.1`. Only the dependency bound changes.

- The `bundle` extra requires `checkpointed-local-log>=0.19.1,<0.23`. `checkpointed-local-log` 0.23.0 no longer reports a checkpoint in the draft -01 claims form as verified, and 0.27.0, which has no upper bound, would report a saved Evidence Bundle that holds one as INVALID (`checkpoint_signature_invalid`). With the bound, such a file verifies as before. ([#1198](https://github.com/action-state-group/agent-action-capsule/issues/1198))

## python 0.27.0 — 2026-12-26

Tag `python/v0.27.0`. Every change to `python/` after `python/v0.26.0`, and the specification entry since then. The Rust crates keep their own changelogs.

- `agent-action-capsule verify` states what it did not check. Under each `ok` line it prints
  `not checked: any signature`, and for a ledger `not checked: any signature, or the ledger against its
  checkpoints`; each `--json` result has a `not_checked` list, `signatures` and for a ledger
  `ledger_checkpoints`. Before, a Capsule file with an invalid signature printed `ok: True` with nothing
  said. The checks and the exit codes do not change, and `--transparent`, which checks the issuer's
  signature, prints no such line (#1168).

- The README examples run as written from the published packages, and CI runs them (#1031).

- Interop profile and Go: a request whose `profile` is the empty string names an identifier no
  responder implements, not no profile, so a responder refuses it `request_malformed` under §3.3 step
  4 of `spec/interop-profile-v3.md`. Go `evidencerequest.ParseRequest` accepted it as a request with
  no profile and now refuses it with the detail of any unsupported identifier; `ParseProfileRequest`
  already refused it, and its detail no longer says the request names no profile. The vector
  `request-empty-profile-refused` in `vectors/interop-profile-v3/` covers it (#694).

- **Breaking.** The Standard History card code is removed: the Go package `go/standardhistory`, the Python module `agent_action_capsule.standard_history` and the TypeScript exports of `standard-history-reader` (among them `checkStandardHistoryCard` and `isStandardHistoryCard`). The company that owns the specification keeps its own copy. ([#866](https://github.com/action-state-group/agent-action-capsule/issues/866))
  - The last versions that carry it, which stay installable: Go `go/v0.36.0`, PyPI `agent-action-capsule` 0.26.0 and npm `@action-state-group/agent-action-capsule` 0.25.0.
  - Go: import `github.com/action-state-group/actionstate/deal/go/standardhistory`, which has the same exported names.
  - Python: import `actionstate_deal.standard_history_card`, from the `actionstate-deal` package.
  - TypeScript: `checkCard` in `@action-state-group/capsule-viewer`. It is not a drop-in replacement: its name and signature differ from those of `checkStandardHistoryCard`.

- Spec: `evidence-interop/3` separates an unverified reply from a response received and failed (P-21). Only an envelope or refusal authenticated for the request can be received and failed; any other is noted by the requester and leaves the request pending, and a noted request whose window closes is recorded `reply_failed_verification`, never `recorded_absence` (§1, §6.4). No signing input, canonical byte rule, member name, status or §8 row of an existing message changes. ([capsule-evidence#1160](https://github.com/action-state-group/capsule-evidence/issues/1160))

## ts 0.26.0 — 2026-12-26

Tag `ts/v0.26.0`. Every change to `ts/` after `ts/v0.25.0`, and the specification and vector entries since then. The Rust crates keep their own changelogs.

- **Breaking.** A reconcile claim whose asserted `sufficiency` is not the one its tallies give now
  fails verification: `GAP` when `insufficient` is above 0, else `UNKNOWN` when `unresolved` is, else
  `SATISFIED` (`spec/evidence-result-v0.md` section 4.1). Before, it was accepted as written. A
  producer that derives the value from the tallies needs no change
  ([#1098](https://github.com/action-state-group/agent-action-capsule/issues/1098)).
  - Go: `evidenceresult.Check`, and every function that runs it, refuses the Result and names the claim.
  - TypeScript: `buildResultRoot` marks the claim `failed` and counts it under `failed`, not under its
    stated verdict. `ClaimFailure` has a new member, `"sufficiency"`, which an exhaustive `switch` over
    it must handle. A `reconcile` or `close` claim whose body cannot be read, for example with a tally
    missing, now fails too, and so does a claim of another known type that carries such a body. Before,
    its stated verdict was counted.

- **Breaking.** TypeScript `buildResultRoot` fails two more kinds of close claim, on `close_state`, that it counted under their
  stated verdict before: a `CONTESTED` one stated `met`, and an `AGREED` or `CONTESTED` one without its `peer` or
  `peer_close_ref`. A claim whose `type` the library does not know but which carries a `reconcile` or `close` body is
  judged by that body; its row stays unrecognized. The Go, Rust and Python gates already refuse all three
  ([#1181](https://github.com/action-state-group/agent-action-capsule/issues/1181)).
  - A claim of an unknown type whose `reconcile` or `close` member has a shape this version cannot read now fails, so
    this reader does not accept such a claim from a later schema that reuses those names with another shape.

- The README examples run as written from the published packages, and CI runs them (#1031).

- **Breaking.** The Standard History card code is removed: the Go package `go/standardhistory`, the Python module `agent_action_capsule.standard_history` and the TypeScript exports of `standard-history-reader` (among them `checkStandardHistoryCard` and `isStandardHistoryCard`). The company that owns the specification keeps its own copy. ([#866](https://github.com/action-state-group/agent-action-capsule/issues/866))
  - The last versions that carry it, which stay installable: Go `go/v0.36.0`, PyPI `agent-action-capsule` 0.26.0 and npm `@action-state-group/agent-action-capsule` 0.25.0.
  - Go: import `github.com/action-state-group/actionstate/deal/go/standardhistory`, which has the same exported names.
  - Python: import `actionstate_deal.standard_history_card`, from the `actionstate-deal` package.
  - TypeScript: `checkCard` in `@action-state-group/capsule-viewer`. It is not a drop-in replacement: its name and signature differ from those of `checkStandardHistoryCard`.

- Spec: `evidence-interop/3` separates an unverified reply from a response received and failed (P-21). Only an envelope or refusal authenticated for the request can be received and failed; any other is noted by the requester and leaves the request pending, and a noted request whose window closes is recorded `reply_failed_verification`, never `recorded_absence` (§1, §6.4). No signing input, canonical byte rule, member name, status or §8 row of an existing message changes. ([capsule-evidence#1160](https://github.com/action-state-group/capsule-evidence/issues/1160))

- Vectors: `vectors/bundle/record-keys/` gains `wrong-caller-key`: a caller's key that the signature's `kid` does not name selects nothing, and the signature verified under the carried key is reported with key source `bundle`.

## go 0.37.0 — 2026-12-26

Tag `go/v0.37.0`. Every change to `go/` after `go/v0.36.0`, and the specification and vector entries since then. The Rust crates keep their own changelogs.

- Go `evidenceresult.Error` has `Claims`, one entry for each of `Findings`: the index in the document of
  the claim the finding is about, or -1 for a finding about no single claim. A caller can name the claim
  at fault without showing text the document chose. `Error()` and `Findings` do not change (#1091).

- Go `witness.VerifyCOSEReceipt` still refuses an ML-DSA receipt, and its error now names the function
  that verifies one, `VerifyCOSEReceiptUnder` (#813).

- **Breaking.** A reconcile claim whose asserted `sufficiency` is not the one its tallies give now
  fails verification: `GAP` when `insufficient` is above 0, else `UNKNOWN` when `unresolved` is, else
  `SATISFIED` (`spec/evidence-result-v0.md` section 4.1). Before, it was accepted as written. A
  producer that derives the value from the tallies needs no change
  ([#1098](https://github.com/action-state-group/agent-action-capsule/issues/1098)).
  - Go: `evidenceresult.Check`, and every function that runs it, refuses the Result and names the claim.
  - TypeScript: `buildResultRoot` marks the claim `failed` and counts it under `failed`, not under its
    stated verdict. `ClaimFailure` has a new member, `"sufficiency"`, which an exhaustive `switch` over
    it must handle. A `reconcile` or `close` claim whose body cannot be read, for example with a tally
    missing, now fails too, and so does a claim of another known type that carries such a body. Before,
    its stated verdict was counted.

- Go `evidencerequest`: `Refusal.VerifyForAsked` and `CheckRefusalAsked` take the asked profile as a
  `*string`, nil for a request that named none, so a caller can check the refusal of a request whose
  `profile` is the empty string, an identifier no responder implements (`evidence-interop/3` §3.3
  step 4 and §6.3). The functions that take a string still read `""` as no profile (#1175).

- Interop profile and Go: a request whose `profile` is the empty string names an identifier no
  responder implements, not no profile, so a responder refuses it `request_malformed` under §3.3 step
  4 of `spec/interop-profile-v3.md`. Go `evidencerequest.ParseRequest` accepted it as a request with
  no profile and now refuses it with the detail of any unsupported identifier; `ParseProfileRequest`
  already refused it, and its detail no longer says the request names no profile. The vector
  `request-empty-profile-refused` in `vectors/interop-profile-v3/` covers it (#694).

- **Breaking.** The Standard History card code is removed: the Go package `go/standardhistory`, the Python module `agent_action_capsule.standard_history` and the TypeScript exports of `standard-history-reader` (among them `checkStandardHistoryCard` and `isStandardHistoryCard`). The company that owns the specification keeps its own copy. ([#866](https://github.com/action-state-group/agent-action-capsule/issues/866))
  - The last versions that carry it, which stay installable: Go `go/v0.36.0`, PyPI `agent-action-capsule` 0.26.0 and npm `@action-state-group/agent-action-capsule` 0.25.0.
  - Go: import `github.com/action-state-group/actionstate/deal/go/standardhistory`, which has the same exported names.
  - Python: import `actionstate_deal.standard_history_card`, from the `actionstate-deal` package.
  - TypeScript: `checkCard` in `@action-state-group/capsule-viewer`. It is not a drop-in replacement: its name and signature differ from those of `checkStandardHistoryCard`.

- Spec: `evidence-interop/3` separates an unverified reply from a response received and failed (P-21). Only an envelope or refusal authenticated for the request can be received and failed; any other is noted by the requester and leaves the request pending, and a noted request whose window closes is recorded `reply_failed_verification`, never `recorded_absence` (§1, §6.4). No signing input, canonical byte rule, member name, status or §8 row of an existing message changes. ([capsule-evidence#1160](https://github.com/action-state-group/capsule-evidence/issues/1160))

- Vectors: `vectors/bundle/record-keys/` gains `wrong-caller-key`: a caller's key that the signature's `kid` does not name selects nothing, and the signature verified under the carried key is reported with key source `bundle`.

## python 0.26.0 — 2026-12-25

Tag `python/v0.26.0`. Every change to `python/` after `python/v0.25.0`, and the entries since then that changed no package directory. Python changes that are listed with their other languages are under `ts 0.24.0` and `go 0.35.0` below.

**New:** Bundles over a log with the new entry hash (`mmr-profile-01`) can be read and built. The `bundle` extra now requires checkpointed-local-log 0.19.1 or later (from 0.18.0), the first release that computes that hash.

**Breaking: only `evidence-interop/3` is read and answered.** `evidence-interop/0`, `/1` and `/2` are dropped. `PROFILE_V1`, `PROFILE_V2`, `DEFAULT_REQUEST_PROFILE`, `REFUSAL_REASONS_BY_PROFILE`, `refusal_reasons_for` and `refusal_rules_met` are gone. `PROFILE_IDS` stays and now holds only `evidence-interop/3`.

**A log written with the old leaf (`cll-02`) cannot answer under `evidence-interop/3`.** It is not converted: its owner starts a new log with the `mmr-profile-01` leaf.

**Breaking for data that was accepted before:**

- A `history_card/2` whose checkpoints have the Checkpointed Local Log -01 form is now `checkpoint_invalid`. A card that lists the same signed checkpoint twice, or an equal-size checkpoint that does not name the one before it, is refused with `checkpoint_not_successor`.
- In a composed Bundle, the signature of a history answer under `evidence-interop/0`, `/1` or `/2` is no longer checked and is reported as `signature_unverified`.
- JSON that starts with a byte order mark, or is UTF-16 or UTF-32, is refused.

- Registry: `spec/REGISTRY.md` §16 registers the Evidence Request derivation `record_payload/1`, defined in Evidence Request -05 ([#1032](https://github.com/action-state-group/agent-action-capsule/issues/1032)). The `producer-key/v1` row says which key it declares: the Ed25519 key a producer countersigns with; a producer that signs its records with ML-DSA declares no ML-DSA key there ([#1063](https://github.com/action-state-group/agent-action-capsule/issues/1063)). `go/README.md` states that a Bundle does not carry ML-DSA public keys ([#1064](https://github.com/action-state-group/agent-action-capsule/issues/1064)).
- Interop composition vectors: `verify_composition.py` now finds the repository's `python/` directory when the package is not installed (the fallback import path was one directory short), recorded as a re-freeze in `FREEZE-LOG.md`, and a pytest module runs it with `check_revoked_grant.py` over the composition vectors in the Python CI job. ([#1051](https://github.com/action-state-group/agent-action-capsule/issues/1051), [#1052](https://github.com/action-state-group/agent-action-capsule/issues/1052))
- Spec and Python: `evidence-interop/3` §11.4.2 adds the manifest members `request_url`, REQUIRED when `bindings` lists `http`, and `requester_auth` (`accepted` or `required`), as ER -04 has them, so a manifest served over HTTP as the draft requires passes `manifest_form`. A manifest that lists `evidence-interop/3` with `http` and no `request_url` now fails it. Seven new cases in `vectors/interop-profile-v3/`; P-71 is rewritten. ([#1124](https://github.com/action-state-group/agent-action-capsule/issues/1124))
- Spec: Evidence Request -05 (unposted) adds ML-DSA to every signature it defines. Replies, refusals, retention commitments and unavailable-window statements MAY be signed with ML-DSA-65 or ML-DSA-87 (FIPS 204) as well as Ed25519. A new OPTIONAL member `alg` names the algorithm with its IANA JOSE name (`Ed25519`, `ML-DSA-65`, `ML-DSA-87`); it is signed when present, and an object without it is Ed25519, so every -04 object verifies unchanged and an Ed25519 signer SHOULD omit it. An ML-DSA key identifier is the SHA-256 COSE Key Thumbprint (RFC 9679) of the AKP key, the rule the capsule draft -07 gives a Producer Envelope `kid`, and the verifier selects the accepted key by it. Signers SHOULD use ML-DSA-65; verifiers implement all three, and an unknown `alg` is a reply that failed verification. The capsule reference moves to the posted -07. Section 11.2.4 (Pending and Polling) now gives one reading of `Retry-After` at the window's edges: a requester that reaches its retry cap while the window is open stops polling, the request stays pending and no absence is recorded yet; the one read after the window closes is made whatever `Retry-After` states, and `Retry-After` never extends the window (part of [#989](https://github.com/action-state-group/agent-action-capsule/issues/989)).
- Spec: `spec/mcp-evidence-extension-v0.md` (experimental, Informational, pre-Internet-Draft; not proposed upstream) gives the Evidence Request's existing MCP binding an extension identifier, `org.agentactioncapsule/evidence-request` with settings `{"revision": "v0"}`, that a server declares in `server/discover` and a client in its per-request capabilities. A server that declares it carries the exchange exactly as ER §11.4 says, under the ER's tool names, and sends the ER §11.5 wake under MCP Events. It adds no JSON-RPC method, no message and no outcome; every MCP method it uses is mapped to its ER -04 and -05 sections. It also proposes an artifact-type declaration, `mcp-event-occurrence`, so that a Capsule can cite the MCP event that triggered an action under the existing `references` rules (AAC -07/-08 §5.5.5), with no Capsule text change. Add `vectors/mcp-evidence-extension-v0/` (23 cases, generated by `python/scripts/generate_mcp_evidence_extension_vectors.py`), which reuse the request and reply octets of `vectors/interop-profile-v3/` and `vectors/interop/composition/mcp-example/`, with must-fail cases for octets altered in transit; `python/tests/test_mcp_evidence_extension_vectors.py` checks them with the package's carriage and Evidence Request code. There is no wire or verifier change.
- Registry §15: an informational "Countersignature verification states" subsection lists the words capsule-cli prints for a `countersignatures[]` entry (`invalid`, `unverified`, `not_independent`, `unresolved_signer`, `resolved`), `none` for a Bundle with no entries, and its receipt states (`verified`, `unverified`, `absent`), each beside the Evidence Bundle draft term where the draft has one. `unresolved_signer` and `resolved` follow the Evidence Bundle -05 wording: the key matches none of the producer's keys, and neither state is described as independent of the producer. They are report words, not wire values: the registered countersignature types are unchanged, and no draft text changes.

- Python `verify_bundle(..., strict=True)` reads the `record-keys/v1` extension: an ML-DSA record signature verifies under a key the Bundle carries, `key_source` says whether the key came from the caller or the Bundle, and `record_keys` reports the entries it ignored.

- The Bundle builders add `record-keys/v1`: each of the caller's ML-DSA keys that a carried record's signature names, once, at most 16; `left_out_record_keys` reports the rest. This changes the bundle digest of a Bundle built with ML-DSA `candidate_keys`.
- Vectors: `vectors/evidence-request/signature-algorithms.json` (22 cases) signs -05 replies, refusals, a commitment and a statement with Ed25519, ML-DSA-65 and ML-DSA-87 under the keys of `vectors/pq-mldsa/`, with the negatives a verifier must refuse; `go/cmd/pq_vectors` writes it and the Python generator lists it. Go: `evidencerequest.VerifyObject`, `SignObject`, `SigningInput` and `KeyIdentifier` verify and produce -05 signatures under all three algorithms. The existing Ed25519-only `Refusal` and `Envelope` methods are unchanged and refuse an ML-DSA reply; Python, Rust and TypeScript follow separately.

- Evidence Bundle -05 adds the `record-keys/v1` extension: a bundle may carry the ML-DSA public keys that its record signatures name, so those records check from the bundle's own bytes. A verifier that does not implement the kind reports them as before.

- Vectors: `vectors/bundle/record-keys/` gains `wrong-caller-key`: a caller's key that the signature's `kid` does not name selects nothing, and the signature verified under the carried key is reported with key source `bundle`.

## ts 0.25.0 — 2026-12-25

Tag `ts/v0.25.0`. Every change to `ts/` after `ts/v0.24.0`, and the `record-keys/v1` specification entry. The Rust crates keep their own changelogs.

- TypeScript `verifyBundle(..., { strict: true })` reads the `record-keys/v1` extension: an ML-DSA record signature verifies under a key the Bundle carries, `keySource` says whether the key came from the caller or the Bundle, and `recordKeys` reports the entries it ignored.

- TypeScript Bundle producers add `record-keys/v1`: each of the caller's ML-DSA keys that a carried record's signature names, once, at most 16; `leftOutRecordKeys` reports the rest. When a block is written, the bundle digest differs from before. The builders now refuse a `record-keys/v1` block passed in `extensions`; pass the keys in `candidateKeys`.

- TypeScript: the path in `JcsFloatError` and `JcsUnsafeIntegerError` writes a member name that is empty or holds `.`, `[`, `]`, a quote, a backslash, a control character or a line separator quoted and escaped (`$["a.b"]`), as Go and Rust do; before, names were joined raw. ([#1138](https://github.com/action-state-group/agent-action-capsule/issues/1138))

- Evidence Bundle -05 adds the `record-keys/v1` extension: a bundle may carry the ML-DSA public keys that its record signatures name, so those records check from the bundle's own bytes. A verifier that does not implement the kind reports them as before.

## go 0.36.0 — 2026-12-25

Tag `go/v0.36.0`. Every change to `go/` after `go/v0.35.1`. The Rust crates keep their own changelogs.

- Go `bundle.VerifyStrict` reads the `record-keys/v1` extension: an ML-DSA record signature verifies under a key the Bundle carries, `RecordResult.KeySource` says whether the key came from the caller or the Bundle, and `StrictResult.RecordKeys` reports the entries it ignored.

- Go Bundle producers add `record-keys/v1`: each of the caller's ML-DSA keys that a carried record's signature names, once, at most 16; `LeftOutRecordKeys` reports the rest. When a block is written, the bundle digest differs from before. The builders now refuse a `record-keys/v1` block passed in `Extensions`; pass the keys in `CandidateKeys`.

- Evidence Bundle -05 adds the `record-keys/v1` extension: a bundle may carry the ML-DSA public keys that its record signatures name, so those records check from the bundle's own bytes. A verifier that does not implement the kind reports them as before.

## go 0.35.1 — 2026-12-24

Tag `go/v0.35.1`. Every change to `go/` after `go/v0.35.0`. No exported API changes. The Rust crates keep their own changelogs.

- Go: the canonicalizer's float and unsafe-integer errors name the field's JSON path (`float at $.a.b[1]: ...`); before, the path was empty. A member name that is empty or holds `.`, `[`, `]`, a quote, a backslash or a control character is written quoted (`$["a.b"]`). ([capsule-evidence#1204](https://github.com/action-state-group/capsule-evidence/issues/1204))

- Go: `registries.LoadAuthoritative` now parses the embedded `spec/REGISTRY.md` table once per process via `sync.OnceValues` and returns a fresh deep copy on each call so caller mutations cannot leak to later callers. `verify.Verify` and `verify.VerifyStore` reuse a private read-only copy loaded once via `sync.OnceValues` when `regs` is `nil`, avoiding repeated registry parsing and allocations on every verification call.

- Go: `go/canonical` now compares JCS object member names in RFC 8785 §3.2.3 UTF-16 code-unit order without allocating per comparison (`slices.SortFunc` over a streaming UTF-16 comparator with an ASCII fast path instead of `utf16.Encode([]rune(s))`). Ordering is unchanged, including invalid UTF-8 and CESU-8 surrogates mapping to `U+FFFD`.

## ts 0.24.0 — 2026-12-24

Tag `ts/v0.24.0`. Every change to `ts/` after `ts/v0.23.1`, and the entries since then that changed no package directory. The Rust crates keep their own changelogs.

**New:** Bundles over a log with the new entry hash (`mmr-profile-01`) can be read and built. With an `@action-state-group/cll` before 0.12.0 installed, a proof that names this hash is refused with `CllLeafFormatError`; it is never checked by the old rule.

**Breaking for readers: three countersignature stamp kinds are renamed.** `classifyCountersignatures` now returns `none` where it returned `hollow`, `not_independent` for `not-independent`, and `unresolved_signer` for `unresolved-signer`. Code that compares `CountersignatureStamp["kind"]` with the old spellings must change.

**Peer dependency:** the peer `@action-state-group/cll` is now exactly 0.12.0 (from 0.11.0). Verifying a proof that names the `mmr-profile-01` leaf needs it, and so does building a Bundle with `proofSourceFromCll`, from a log in either leaf format.

**Breaking for a caller that builds a `WitnessReceiptResult`:** the type gains the required member `continuity` (`not_asserted`, `first_checkpoint` or `checked`), so an object literal of it must set it; `not_asserted` is the value when a receipt asserts nothing.

**Breaking for data that was accepted before:**

- A `history_card/2` whose checkpoints have the Checkpointed Local Log -01 form is now `checkpoint_invalid`. A card that lists the same signed checkpoint twice, or an equal-size checkpoint that does not name the one before it, is refused with `checkpoint_not_successor`.
- In a composed Bundle, the signature of a history answer under `evidence-interop/0`, `/1` or `/2` is no longer checked and is reported as `signature_unverified`. Only `evidence-interop/3` is read.
- JSON that starts with a byte order mark is refused.

- spec: Evidence Bundle -05 (`draft-mih-zhang-agent-disclosure-bundle-05`). The `unresolved signer` and `resolved` countersignature states describe an entry signed by a key not tied to any record key in the Bundle, and a verifier does not call such an entry independent of the producer (#961); the state names are unchanged. `producer-key/v1` declares the Ed25519 key a producer countersigns with, and a producer that signs with ML-DSA declares no ML-DSA key there (#1063). The `bundle/producer-key` vector description says the same; its cases are unchanged.
- docs: the Python, Rust and TypeScript READMEs state the #842 decision: a Bundle does not carry ML-DSA public keys, and the caller supplies them (#1064).
- spec: `draft-mih-scitt-agent-action-capsule-07` is dated 19 December 2026 for posting, and six informative references point at the current revisions: draft-ietf-scitt-receipts-ccf-profile-08, draft-mih-scitt-checkpointed-local-log-04, draft-mih-scitt-agent-action-capsule-sel-disc-01, draft-malhotra-scitt-oar-01, draft-kamimura-vap-framework-04 and draft-sato-soos-gar-09. The four bibxml references come from a refreshed `spec/.refcache`. No other text changes.
- Interop: a new ACP extension note, `docs/interop/acp-extension.md` (version `2026-12-22`), links an ACP 2026-04-17 purchase to the same evidence records, proof files and History card as the UCP extension note. The extension `org.agentactioncapsule.evidence_link@2026-12-22` adds an `evidence_link` member to ACP's checkout create and update requests (the buyer card pointer), the checkout session (deal id, terms, and a link to the merchant's evidence profile), the order embedded in the completed session (the deal id only) and the order in each order event (the deal and one record per fulfillment event or adjustment). The evidence profile (`evidence-profile/1`), a document of the extension's own, carries an ACP-only merchant's record keys and configuration, which ACP's discovery document may not; it is the merchant's as named by a session with it, and only a party to that session saw it named. Every place ACP differs from UCP is listed with the ACP text that forces it. The extension's JSON Schema is `schemas/acp-extension-v1.json`; `schemas/generate_acp_extension_examples.py` builds an end-to-end example (`schemas/examples/acp-extension/`, `vectors/acp-extension/`) with the UCP extension's generator, and `schemas/check_acp_extension_examples.py`, run by the Schemas workflow, checks it with its mutants. There is no specification, wire or verifier change (#1015).
- spec: Evidence Bundle -05 names the MMR leaf format of a log (#1023). `completeness_certificate.leaf` and, in `parent-log-witness/v1`, `parent.leaf` are `mmr-profile-01` (the leaf of checkpointed-local-log -04, whose hash covers the leaf's position) or `cll-02`, which is also what an absent member means. A verifier computes the one format named and never tries the other. Any other value fails: interval coverage and per-record membership with the new finding `leaf_format_invalid`, the parent log's entry with `parent_witness_entry_not_included`. In a producer-selected Bundle interval coverage stays withheld, and so does per-record membership when the checkpoint fails (`checkpoint_unverified`). Code that lists the strict findings adds `leaf_format_invalid`. The CLL reference is now to -04.
- Python, Go, Rust and TypeScript: the Bundle verifiers read both leaf formats, and the Bundle builders name the format of the log they read, in `leaf`, when it is not `cll-02`. Bundles over existing logs are unchanged, byte for byte. A proof source of your own can state its format: `leaf_format()` (Python), `LeafFormatSource` (Go), `ProofSource::leaf_format` (Rust), `leafFormat()` (TypeScript); without it the log is taken to have `cll-02` leaves, so a custom source, or a wrapper around one, has to state the format of a log with `mmr-profile-01` leaves, or its Bundles do not verify. A verifier released before this one cannot check a Bundle over such a log, or one witnessed through such a parent log: it reports the proofs as invalid.
- vectors: 26 cases for the two members: `vectors/bundle/certificate-mode/` goes from 9 to 24 cases, `vectors/bundle/parent-log-witness/` from 38 to 46 and `vectors/bundle/composed-key-source/` from 18 to 21. Existing cases are unchanged.
- Python: the package still works with checkpointed-local-log 0.18, which computes `cll-02` only, and gives the same results as before for a Bundle in that format. A Bundle that names `mmr-profile-01` needs a newer checkpointed-local-log. With 0.18 the result says that the check could not be made, not that a proof is wrong: `INVALID` with `completeness_verifier_unavailable` for a range or whole log, `INCOMPLETE` with `membership_verifier_unavailable` for a producer-selected Bundle or when only `parent.leaf` names it.
- Go: the module now requires checkpointed-local-log `go/v0.12.0`, the first release that lets a caller name a log's leaf format. New logs there still get `cll-02` leaves by default.
- Spec: `evidence-interop/3` gives the Evidence Contract's obligation profile one shape, the native, pack-declared one (`spec/interop-profile-v3.md` §11.3.2, P-76). **Breaking:** `schemas/evidence-contract-v0.json` drops `requirementObligationGeneric`, so an obligation cited only by `clause_ref` is refused; the profile pins the file by its new SHA-256, `bf9a1cdee27c8cf6d35b2371fe3b778cf5e1db671dd9c4bce9f503e8842cb78b`. The outcome profile keeps both shapes. `vectors/evidence-contract-obligation/` has three cases: native obligation accepted, abstract obligation refused, abstract outcome accepted. Proposed and written by Steven Mih in [#649](https://github.com/action-state-group/agent-action-capsule/pull/649). ([#568](https://github.com/action-state-group/agent-action-capsule/issues/568))
- **Breaking.** Spec and libraries: `evidence-interop/3` (`spec/interop-profile-v3.md`) replaces `evidence-interop/0`, `/1` and `/2`, which are superseded and no longer read by the Go, Python, Rust or TypeScript library. It pins Checkpointed Local Log -04 as posted: a commitment is the peaks concatenated, the leaf value is `leaf_value(index, "", entry)` of MMR -01, which commits the entry's position, sizes are complete MMR node counts, the consistency proof is read from the signed checkpoint (the material kind `cll-consistency-proof` is gone), and Ed25519 (-19, -8), ML-DSA-65 and ML-DSA-87 checkpoint signatures are checked. A responder of the profile refuses a request that names no profile `request_malformed`, with a `detail` that lists the supported identifiers, by calling Go `ParseProfileRequest` or Python `refuse_unsupported_profile`; `ParseRequest`, `parse_request` and Rust's `parse_json` and `parse_cbor` read such a request as the Evidence Request draft alone does. Removed names: Go `ProfileIDv1`, `ProfileIDv2` and `KindCLLConsistencyProof`; Python `PROFILE_V1`, `PROFILE_V2`, `REFUSAL_REASONS_BY_PROFILE`, `refusal_reasons_for` and `DEFAULT_REQUEST_PROFILE`. Go `LogKey` gains `Alg` and `PublicKey` and Python's interop `TrustPolicy` gains `log_public_keys`, the full key an ML-DSA checkpoint needs; an unkeyed Go `LogKey` literal must name its fields. The controller binding, person signature, Bundle -05, adapter and binding specs cite `/3`; the vector sets of the superseded revisions are removed, and `vectors/interop-profile-v3/README.md` maps the v2 cases. ([#1023](https://github.com/action-state-group/agent-action-capsule/issues/1023))
- **Breaking.** Libraries: `history_card/2` checks read each checkpoint in the Checkpointed Local Log -04 form. A card whose checkpoints are in the -01 form (a CBOR array of peaks) is `checkpoint_invalid`. ([#1023](https://github.com/action-state-group/agent-action-capsule/issues/1023))
- Libraries: a requester's check of a `record_payload/1` answer over a `record` subject, from the request octets, the reply, the responder and log keys it trusts and its pinned anchor to the payload octets or a verified refusal: Go `evidencerequest.VerifyRecordPayloadReply`, Python `evidence_request.verify_record_payload_reply`, TypeScript `verifyRecordPayloadReply`. `vectors/evidence-request/record-payload.json` and `checkpoint-forms.json` hold 108 shared cases. ([#1023](https://github.com/action-state-group/agent-action-capsule/issues/1023), [#1032](https://github.com/action-state-group/agent-action-capsule/issues/1032))
- Python: `history_card/2` and interop readers refuse `NaN`, `Infinity` and an unpaired surrogate in a carried record, and report a time near year 1 with an offset as malformed instead of raising. ([#1023](https://github.com/action-state-group/agent-action-capsule/issues/1023))
- Docs: `go/README.md` lists `standard_history/8`. ([#1082](https://github.com/action-state-group/agent-action-capsule/issues/1082))
- **Breaking.** Libraries: a consistency proof must have exactly the shape its two tree sizes imply (MMR -01 §8.1.1): each path has the implied length, and paths that lead to one peak reach the same value. Before, a proof that broke this could verify. Go `evidencerequest.MMRConsistentRoots` takes the two tree sizes and returns an error. ([#1023](https://github.com/action-state-group/agent-action-capsule/issues/1023))
- Libraries: a checkpoint `issued_at` whose offset is over 23 hours or 59 minutes, or whose instant is outside years 1 to 9999, is malformed in every language. The profile's time form covers years 1 to 9999 and has no leap second; Go's `ParseProfileTime` read year 0, and the Go, Python and TypeScript profile checks read a leap second. ([#1023](https://github.com/action-state-group/agent-action-capsule/issues/1023))
- **Breaking.** Libraries: `cll-inclusion-proof` material is checked against that leaf only. A proof from a log written with the leaf SHA-256(0x00 || entry), which `evidence-interop/0` to `/2` read, fails, and such a log is not converted: only a log started with the new leaf answers under `evidence-interop/3`. Go `evidencerequest.CLLLeafValue` takes the leaf's node index. ([#1023](https://github.com/action-state-group/agent-action-capsule/issues/1023))
- Spec: Evidence Request -05 (`spec/draft-mih-agent-evidence-request-05.md`, unposted) opens from -04 as posted on 2026-12-12, which stays unchanged, and `spec/Makefile` now builds -05. It registers the derivation `record_payload/1` over a `record` subject: the artifact is the payload the record's Evidence Layer header commits, exactly as held, so its digest is the header's one payload commitment; the verification material is the record as committed (a Capsule's preimage), its header when the record only commits it, the anchor checkpoint and the inclusion proof, so a requester holding only the anchor can verify; the declared fields are the payload, the record and its header (full tier). The record binds its header by commitment (a Capsule's `agent_input_digest`) or by carrying it, never both; the requester checks that the material's checkpoint is the anchor, the record's inclusion, the header binding, that the header names exactly one payload commitment and that the artifact hashes to it. A requester the responder will not disclose the payload, record or header to, or a withheld or undisclosed payload, is refused `not_authorized` or `policy_declined` first, before any other refusal; one not held, partial or deleted `no_such_subject` (`retention_expired` under a lapsed commitment); an answer that would otherwise be granted but is too large `capacity_exceeded`; never missing, partial or substituted bytes. A retention commitment on the record covers this answer, except that refusing a record that never had a payload answer (no single header or payload commitment) is not a breach; Retention Commitments states the same exception. Caller Invariance and the artifact response now state the invariant question as the subject, derivation and honored categories under one anchor, so a plain `record` answer and a `record_payload/1` answer differ by design; a payload withheld after a commitment's `until` is still refused by policy, not `retention_expired`. A plain `record` answer is unchanged. Vectors, library consumers and the `evidence-interop/3` verification method follow in [#1023](https://github.com/action-state-group/agent-action-capsule/issues/1023). ([#1032](https://github.com/action-state-group/agent-action-capsule/issues/1032))
- docs: the `examples/erc8183-base-sepolia` README installs `capsulectl` from the newest `capsulectl/*` release of capsule-evidence, with a checksum check, instead of pointing at capsule-cli releases, which stop attaching it. The `examples/erc8004-base-sepolia` README links that install block instead of naming a capsule-cli version, and the `capsulectl` row of `IMPLEMENTATIONS.md` now names capsule-evidence, its release and its vector sets (issue https://github.com/action-state-group/agent-action-capsule/issues/1034).
- docs: `IMPLEMENTATIONS.md` names the producer by its current repository and package, capsule-evidence (formerly capsule-emit), and links the current repository.
- docs: `README.md` names the producer by its current repository and package, capsule-evidence (formerly capsule-emit), and links the current repository.
- go, ts: the standard-history card readers (`go/standardhistory`, `checkStandardHistoryCard` and the deal checks in `ts/src/standard-history-reader.ts`) read `standard_history/7`, the `/6` card with each ruled dispute counted once as provisional or final as of the card's time (`by_outcome` split, `condition_claims.lost` counting final losses only), as the company spec §16 defines it; `Finality` (Go) and `standardHistoryFinality` (TS) are the §16.1 rule (#1042).
- JSON text encoding: the four JSON readers of a Capsule, a record or a Bundle (Python `loads_bounded`, TypeScript `decodeCapsuleJson` and `decodeFragment`, Go `DecodeCapsuleJSON`, Rust `decode_capsule_json`) read a JSON text as UTF-8 with no byte order mark and refuses a leading EF BB BF, UTF-16, UTF-32 and invalid UTF-8 as malformed, so one input gets one answer in all four; other readers are tracked in [#1044](https://github.com/action-state-group/agent-action-capsule/issues/1044). Go and Rust already refused them. Python `loads_bounded` no longer detects UTF-16 or UTF-32, decodes strict UTF-8 (a UTF-8 encoded lone surrogate is refused), and refuses a leading mark, whether the input is bytes or text. TypeScript `decodeStrictJson` (so `decodeCapsuleJson` and `decodeFragment`) and the settlement, Rekor receipt and carried-original readers refuse a leading mark instead of dropping it. A file that an editor saved with a mark is now refused where it was read before. WebAuthn client data keeps its own rule (`spec/person-signature-v0.md` section 6.2, step 5). New vectors `vectors/json-encoding/` run in all four languages. Python verification also stops reporting `capsule_id_malformed` beside `field_not_string` for a `capsule_id` that is not a string, as the other three already did. The normative text follows in a separate change to the next capsule draft revision. ([#1043](https://github.com/action-state-group/agent-action-capsule/issues/1043))
- JSON text encoding in the other readers: Go settlement and witness (`decodeJSON` and `ParseDirectory`) now refuse invalid UTF-8 inside a string through `canonical.CheckJSONText` instead of reading it as U+FFFD. The Evidence Request readers (Rust `strict_json`, Go `interop_json`, Python `parse_json`) already followed the rule and now run every `vectors/json-encoding/` case in a test. Each language's encoding test also runs `NaN`, `Infinity`, other floats and escaped lone surrogates and requires the reader to refuse them at decode or `verify` to report `float_in_digest_field` or `capsule_id_uncomputable`. `VECTORS.md`, the vectors README and the manifest cite `spec/draft-mih-scitt-agent-action-capsule-08.md`. ([#1044](https://github.com/action-state-group/agent-action-capsule/issues/1044))
- docs: `docs/examples/mcp-tool-call-worked-example.md` follows one MCP `tools/call` through four situations (both sides hold a capsule, one side missing, a signed refusal and a retention answer as two separate signed answers, and a grant revoked before the action ran), quoting bytes from `vectors/interop/composition/mcp-example/` and from earlier vectors by path and commit.
- vectors: `vectors/interop/composition/` adds a candidate case for a grant revoked before the action ran, with two twins (revoked after the action: permitted; order not established: undecided) and fifteen negatives (thirteen validly signed, two changed after signing) that each fail at one named stage, a staged checker (`verify_revoked_grant.py`), a generator and a check script. The grant, revocation and time receipt formats are local to the case; no spec text changes, and no second party has run it.
- Docs: the Rust `BuildOptions.producer_key` and Go `BuildOptions.ProducerKey` comments say the key is the Ed25519 key the producer countersigns with, since a `countersign/v1` signer is always Ed25519. A producer whose records are signed with ML-DSA declares that Ed25519 key or none, and passes its ML-DSA keys as candidate keys. New Rust and Go tests build and strictly verify such a Bundle over ML-DSA-65 and ML-DSA-87 records, and a TypeScript test checks that its record key adds no producer key while its declared Ed25519 key marks its own countersignature not independent. The Rust `verify_bundle_strict_with_keys`, `verify_composed_with_keys` and `build_evidence_bundle_with_keys` and the Go composed `CandidateKeys` comments now say a Bundle does not carry ML-DSA public keys (#842 decided it). No new extension kind is added: a declared ML-DSA key could never match a `countersign/v1` signer (#1062). No wire or verifier change.
- evidence-request (Go, Python, TypeScript): `CheckHistoryCard2WithKeys`, `check_history_card_2_with_keys` and `checkHistoryCard2WithKeys` check a `history_card/2` (ER -03 §8.1.2) under the checkpoint keys the requester trusts for each log: Ed25519 (-8, -19), ML-DSA-65 (-49) or ML-DSA-87 (-50), as the Rust `check_history_card_2_with_keys` already does. A checkpoint verifies only under a key whose log identifier is its CWT `iss` and whose identifier under its `alg` is its `kid` (the raw key for Ed25519, the RFC 9679 SHA-256 COSE Key Thumbprint for ML-DSA); `crit`, any other algorithm and an empty key list are `checkpoint_invalid`. A runtime with no ML-DSA verifier raises `BackendUnavailable` (Python) or rejects with `SignatureNotChecked` (TypeScript) and never reports the card valid. The Ed25519-only entry points are unchanged. The shared corpus `vectors/evidence-request/history-card-mldsa.json` (42 cases) was written once by the Rust crate. No wire or specification change ([#1069](https://github.com/action-state-group/agent-action-capsule/issues/1069), [#1070](https://github.com/action-state-group/agent-action-capsule/issues/1070), [#1071](https://github.com/action-state-group/agent-action-capsule/issues/1071)).
- go, ts: the standard-history card readers (`go/standardhistory`, `checkStandardHistoryCard` and the deal checks in `ts/src/standard-history-reader.ts`) read `standard_history/8`, the `/7` card with two seller tallies over the deals the holder provided, as the company spec §17 defines it: `unanswered` (`of`, `count`, `waiting`: disputes received still unanswered with the response window passed, or still waiting) and `agreed_forums` (`of`, `none` and each forum class those deals' agreements name). A `/8` deal entry carries `forums` and each dispute `answer`; a malformed one is the caller's error. The card stays counts only, with no ruling digest (#1075).
- evidence-request: the Ed25519-only history card checks in Go (`CheckHistoryCard2`), Python (`check_history_card_2`) and TypeScript (`checkHistoryCard2`) now report `checkpoint_invalid` for a checkpoint whose CWT `iss` or `sub` is not a text string, as Rust and the keyed checks already do. The `alg-8-iss-not-text` and `alg-8-sub-not-text` cases of `history-card-mldsa.json` carry `log_keys` and `expect_unkeyed`.
- Docs: section 15 of the UCP extension note (`docs/interop/ucp-extension.md`) now points to the ACP extension note (`docs/interop/acp-extension.md`) for an ACP-only merchant's evidence profile and the buyer's card pointer. No normative text changes (#1081).

### Fixed

- `history_card/2` readers (Python, Rust, Go, TypeScript) refuse a card that
  lists the same signed checkpoint twice, or an equal-size checkpoint that does
  not name the one before it, with the new finding `checkpoint_not_successor`
  (ER -05 §8.1.2 check 4, not yet posted; the posted -04 accepts these cards)
  ([#1089](https://github.com/action-state-group/agent-action-capsule/issues/1089)).
  Cards whose log grows at every step are unaffected. No time order is
  required. In Rust,
  `history_card::FINDINGS` is now 12 entries long.
- `vectors/controller-binding-v0/`: a new case, `nostr-created-at-negative-zero`, 66 in all. A
  `created_at` written `-0` is the integer 0, so the Nostr signature over 0 passes.
  ([#1117](https://github.com/action-state-group/agent-action-capsule/issues/1117))
- Conformance vectors for an Ed25519 key of small order (#322):
  `vectors/producer-envelope/small-order-key/`, the settlement case
  `neg-envelope-small-order-key` and
  `vectors/evidence-request/refusal-small-order-key.json`, read by the Python,
  Go, Rust and TypeScript tests. The verifiers refuse them since #947, which
  added the small-order checks that were missing. `vectors/evidence-result/` gains
  `neg-as-of-not-a-string.json`, an `applicability_as_of` that is not a string
  (#790). `schemas/generate_result_examples.py` runs again without the
  evidence-dataset generator removed in #861.
  `python/tests/test_result_examples_generator.py` now runs that generator and
  compares its output with the committed fixtures (#1104).
- ts: **breaking, the countersignature stamp's `kind` values.** `classifyCountersignatures` now emits the state names registered in `spec/REGISTRY.md` section 15, so its `kind` changes: `hollow` becomes `none` (no `countersignatures[]` entries), `not-independent` becomes `not_independent`, and `unresolved-signer` becomes `unresolved_signer`. `resolved`, `invalid` and `unverified` are unchanged. Code that compares `CountersignatureStamp["kind"]` with the old spellings must use the new ones (#414).
- Settlement vectors: six new cases in `vectors/settlement/cases.json` (27 to 33), an ordinary EUR transfer joined by `iso20022.uetr`, contributed by Laurent Lemonnier as an interop and vector contribution. `state-uetr-both-report-150-terms-120` is the first case where both sides agree on 150.00 EUR against terms of 120.00 EUR: `agreed`, `terms_amount` `differs` (§9.2). Its companions cover equal terms, a one-cent mismatch, a payer-only claim and a payee envelope with one signature bit flipped (`envelope_invalid`, `payer_stated`). The Python, Go, TypeScript and Rust settlement tests read all 33. ([#875](https://github.com/action-state-group/agent-action-capsule/issues/875))
- docs: `CONFORMANCE.md` states what an implementation must match to claim conformance to each draft: the vector sets, the fields that count, the independent runs on public record, the gaps, and a run-record template.
- `scripts/cll_source.py` prints what `npm ci` said when it fails, and runs it once more only when the network failed (actionstate#2692).
- Docs: CONFORMANCE.md lists the capsule draft as posted at -07 (Datatracker, 2026-12-20), so its corpus targets are -04 to -07, and adds `vectors/json-encoding/` (15) for -08, with what a run must match: `accept`, and `jcs_sha256` for an accepted case.
- TypeScript: a witness receipt result now says what the Receipt asserts about continuity (`continuity`: `not_asserted`, `first_checkpoint` or `checked`), as Go's `witness.Continuity` does. A fact for the caller, not a verdict: statuses and reasons are unchanged.

### Added

- Registry: `spec/REGISTRY.md` §11 registers the `citation_purpose` value `judged_from`, the record a judgment (a model judge's or a human expert's) was made from, cited by digest. The judged record is never also the citing Capsule's chain parent.
- ts: a proof that names the `mmr-profile-01` leaf is refused with `CllLeafFormatError` when the
  installed `@action-state-group/cll` cannot compute that leaf (before 0.12.0). Earlier it was
  checked by the `cll-02` rule.

## go 0.35.0 — 2026-12-24

Tag `go/v0.35.0`. Every change to `go/` after `go/v0.34.0`. The Rust crates keep their own changelogs.

**This version drops the profile versions `evidence-interop/0`, `/1` and `/2`.** It reads and answers `evidence-interop/3` only.

**A log written with the old leaf (`cll-02`) cannot answer under `evidence-interop/3`.** It is not converted: its owner starts a new log with the `mmr-profile-01` leaf.

- **Breaking.** In `evidencerequest`, `ProfileID` is `evidence-interop/3`, `Profiles` lists it alone, and `ProfileIDv1`, `ProfileIDv2` and `KindCLLConsistencyProof` are removed ([#1103](https://github.com/action-state-group/agent-action-capsule/pull/1103)).
- **Breaking.** `evidencerequest.CLLLeafValue` takes the leaf's node index, and `evidencerequest.MMRConsistentRoots` takes the two tree sizes and returns an error. A consistency proof whose shape its two sizes do not imply is refused ([#1103](https://github.com/action-state-group/agent-action-capsule/pull/1103)).
- **Breaking.** `ParseRequest` still accepts a request that names no profile, as the Evidence Request draft does, but leaves `Request.Profile` empty; before, it set `evidence-interop/0`. A responder of the profile calls the new `ParseProfileRequest`, which refuses such a request ([#1103](https://github.com/action-state-group/agent-action-capsule/pull/1103)).
- **Breaking.** `Refusal.Conforming` and `Refusal.VerifyFor` read a refusal as the draft alone does, so they now also accept the reasons `capacity_exceeded` and `request_unauthenticated`. For the answer to a request that names a profile, call `VerifyForProfile`, which also checks a signed `policy_digest` ([#1103](https://github.com/action-state-group/agent-action-capsule/pull/1103)).
- `evidencerequest.LogKey` gains `Alg` and `PublicKey`; an ML-DSA log key needs both. Write the struct with field names, since a literal without them no longer compiles ([#1103](https://github.com/action-state-group/agent-action-capsule/pull/1103)).
- New `evidencerequest.VerifyRecordPayloadReply` checks a `record_payload/1` answer, and `CLLCheckpoint.VerifyConsistency` checks a checkpoint's own consistency proof ([#1103](https://github.com/action-state-group/agent-action-capsule/pull/1103)).
- **Breaking.** `history_card/2` checks read checkpoints in the form of Checkpointed Local Log -04, where a commitment is the peaks concatenated. A card whose checkpoints have the -01 form, an array of peaks, is `checkpoint_invalid`. So is a checkpoint whose own consistency proof does not hold; `inferencehistory` and `personalhistory` check that proof too ([#1103](https://github.com/action-state-group/agent-action-capsule/pull/1103)).
- Times: a time in the profile's own form is refused in year 0 or with a leap second. A checkpoint's `issued_at` may have a leap second, and is refused with an offset over 23:59 or an instant outside years 1 to 9999 ([#1103](https://github.com/action-state-group/agent-action-capsule/pull/1103)).
- `bundle` reads and builds Evidence Bundles over logs with either leaf format, `cll-02` or `mmr-profile-01`, named in `leaf`. Bundles over existing logs are unchanged. A proof source of your own over an `mmr-profile-01` log has to implement `bundle.LeafFormatSource`, or its Bundles do not verify. An earlier version of this module cannot verify a Bundle over such a log ([#1111](https://github.com/action-state-group/agent-action-capsule/pull/1111)).
- An unknown `leaf` value fails with the new finding `leaf_format_invalid`, or with `parent_witness_entry_not_included` for a parent log. Code that lists the strict findings adds the new one ([#1111](https://github.com/action-state-group/agent-action-capsule/pull/1111)).
- The module requires checkpointed-local-log `go/v0.12.0` ([#1128](https://github.com/action-state-group/agent-action-capsule/pull/1128)) and names the toolchain `go1.27.5`; a consumer still needs Go 1.27.0 or later ([#1123](https://github.com/action-state-group/agent-action-capsule/pull/1123)).
- The embedded `REGISTRY.md` lists `record_payload/1` ([#1102](https://github.com/action-state-group/agent-action-capsule/pull/1102)) and the `citation_purpose` value `judged_from` ([#1127](https://github.com/action-state-group/agent-action-capsule/pull/1127)).

## go 0.34.0 — 2026-12-23

Tag `go/v0.34.0`. Every change to `go/` after `go/v0.33.0`. The Rust crates keep their own changelogs.

- `witness.ReceiptResult.Continuity` says what a verified Receipt asserts about the checkpoint's continuity: `ContinuityChecked`, `ContinuityFirstCheckpoint` or `ContinuityNotAsserted`. Verdicts are unchanged: a Receipt that asserts nothing still passes ([#1094](https://github.com/action-state-group/agent-action-capsule/pull/1094)).
- `witness.COSEReceipt.Continuity` is the signed claim as it stands, or nil. It can name another checkpoint, so read `ReceiptResult.Continuity` for the answer about yours. Both structs gain a field: write them with field names ([#1094](https://github.com/action-state-group/agent-action-capsule/pull/1094)).

## go 0.33.0 — 2026-12-23

Tag `go/v0.33.0`. Every change to `go/` after `go/v0.32.0`. The Rust crates keep their own changelogs.

- `history_card/2` readers refuse a card that lists the same signed checkpoint twice, or an equal-size checkpoint that does not name the one before it, with the new finding `checkpoint_not_successor` ([#1090](https://github.com/action-state-group/agent-action-capsule/pull/1090), issue #1089).
- `standardhistory` reads `standard_history/7` ([#1049](https://github.com/action-state-group/agent-action-capsule/pull/1049)) and `standard_history/8` ([#1083](https://github.com/action-state-group/agent-action-capsule/pull/1083)).
- `evidencerequest.CheckHistoryCard2WithKeys` checks a `history_card/2` under the checkpoint keys the requester trusts, Ed25519, ML-DSA-65 or ML-DSA-87 ([#1077](https://github.com/action-state-group/agent-action-capsule/pull/1077)).
- `CheckHistoryCard2` reports `checkpoint_invalid` for a checkpoint whose CWT `iss` or `sub` is not a text string ([#1079](https://github.com/action-state-group/agent-action-capsule/pull/1079)).
- `evidencerequest.VerifyObject`, `SignObject`, `SigningInput` and `KeyIdentifier` verify and produce Evidence Request -05 signatures with Ed25519, ML-DSA-65 and ML-DSA-87, with `ObjectAlg` naming an object's algorithm and `ErrUnresolved`; `cmd/pq_vectors` writes their vectors ([#1066](https://github.com/action-state-group/agent-action-capsule/pull/1066)).
- JSON text is read as UTF-8 with no byte order mark: tests now pin that `DecodeCapsuleJSON` refuses a leading BOM, UTF-16, UTF-32 and invalid UTF-8, as it already did ([#1045](https://github.com/action-state-group/agent-action-capsule/pull/1045)), and the settlement and witness readers refuse invalid UTF-8 inside a string ([#1047](https://github.com/action-state-group/agent-action-capsule/pull/1047)).
- `bundle`: a producer signing with ML-DSA declares its Ed25519 countersigning key or none, and passes its ML-DSA keys as candidate keys ([#1065](https://github.com/action-state-group/agent-action-capsule/pull/1065)).
- The embedded `REGISTRY.md` lists the countersignature verification states in §15 ([#565](https://github.com/action-state-group/agent-action-capsule/pull/565)).

## ts 0.23.1 — 2026-12-18

Tag `ts/v0.23.1`. Everything after `ts/v0.23.0`, which was tagged but never published to npm (its publish run failed the verifier-batch tests against `@action-state-group/cll` 0.9.0).

- ts: the `@action-state-group/cll` dev and peer dependency, and the README install line, move from 0.9.0 to 0.11.0, the release the -04 checkpoint reader tests need; no source change.

## ts 0.23.0 — 2026-12-18

Not published: `ts/v0.23.0` is tagged, but its publish run failed (see ts 0.23.1). Tag `ts/v0.23.0`. Everything after `ts/v0.22.0`. Issues: #812, #994, #1000, #1009, #1011, #1014, #1017, #1021, #1027. The Rust crates keep their own changelogs.

- Interop: the UCP extension note `docs/interop/ucp-extension.md` gets version `2026-12-16`, with its schema at `schemas/ucp-extension-v1.json`. The record types become protocol-neutral: `commerce.terms`, `commerce.deal` and `commerce.order_entry`. The deal states its protocol once, as one typed reference (`ucp.checkout` or `acp.checkout_session`), and the AP2 mandate becomes an optional `ap2.checkout_mandate` reference. A deal or order entry record may link a proof file (`record-proofs/1`). It holds witness stamps (a CLL checkpoint, the record's inclusion and `cll-witness-receipt`s) and countersignatures in the interop-profile-v2 §11.1.4 acceptance receipt form. The merchant profile may link the merchant's own History card and its Evidence Request endpoint. The same records serve an ACP 2026-04-17 purchase. The example shows that ACP's published schema, vendored in `schemas/vendor/acp/` (Apache-2.0), rejects the member and admits it once its location is allowed (agentic-commerce-protocol#340). A deal begun under `2026-12-06` keeps its `ucp.*` names. `schemas/ucp-extension-v0.json` is unchanged. The example, `vectors/ucp-extension/` and `schemas/check_ucp_extension_examples.py` are regenerated and extended to match. There is no specification, wire or verifier change (#1000).
- Fix: the Go and TypeScript `standard_history/6` readers report `denominator: FAIL` for a card whose `disputes.raised` has no `of`, instead of panicking (Go) or throwing a `TypeError` (TypeScript). The SH §15.3 comparison of `condition_claims.of` with `disputes.raised.of` now runs after the per-side check that fails a missing `of`. The Python reader stops at `/5` and the Rust crate has no standard_history reader, so neither is affected. Tests check the evidencebook `counts-by-kind` card, intact, with `disputes.raised.of` deleted, and with `condition_claims.of` raised above it (#1009).
- vectors: the strict Evidence Bundle ML-DSA-65 inputs and every bundle vector that carries a COSE checkpoint are regenerated for checkpointed-local-log's current checkpoint wire form (the `commitment` claim is the peaks concatenated; checkpointed-local-log#351). Only bytes change (COSE statements, digests, receipts); no expected result changes. The ML-DSA signatures are re-signed with the public test seed `0x41*32` and no key is stored. The Rust `evidence-request` test fixtures now write their checkpoints in the interop profile's form (`commitment` as the CBOR array of the peaks, CLL -01), which `anchor_inclusion` step 7 still requires, and a new test refuses the concatenated form that checkpointed-local-log main writes. The verifier is unchanged (#1011).
- Interop profile v0, v1 and v2 (`anchor_inclusion` step 7): state that the profile reads CLL -01's checkpoint commitment form only, so a `commitment`, or a non-empty `prev_commitment`, of concatenated peaks (CLL -04 §4.2) is a `FAIL`, and that a later profile version admits it by pinning CLL -04 or later. No verifier or vector changes.
- Docs: the `verify independently` line on the verification page, the AAC vs AEP comparison, two interop notes and two `ts/` comments no longer call the log, witness directory or verify service neutral. They say Action State Group runs the hosted witness and verify services as a free community service (#1017).
- spec: draft -07 defines `decision_id` as an OPTIONAL top-level Capsule field, an opaque producer-chosen string that groups the Capsules of one decision or transaction with or without an Effect Record. It proves nothing about a group's completeness or shared meaning, `external_ref` keeps its per-effect meaning, and it is never a user, account or session identifier; earlier text called it an Effect Record field (#1021).
- verify: the Go, Python, Rust and TypeScript verifiers report `field_not_string` (check 1) for a non-string top-level `decision_id`, as for `epoch_id`. A Capsule without the field is unchanged; one that carried a non-string `decision_id` now fails. Three `vectors/capsule/` cases cover it: a no-effect Capsule carrying it, a tampered copy (check 2) and a non-string value (check 1); the TypeScript runner now compares each finding's check and severity as well as its code (#1021).
- Fix: `scripts/check_touched.py` now runs the `scripts/test_*.py` tests, the ones the `index` CI job runs, whenever it runs `check_vector_index.py`, so a change to only VECTORS.md, `vectors/` or `provenance-mode-vectors/` no longer passes the local check and fails CI (#1027).
- spec: `spec/interop-profile-v2.md` §6.2.2 (the `cll-witness-receipt`; new P-73) admits alg -19 (Ed25519, RFC 9864) beside EdDSA (-8) and ES256 (-7) in a receipt's protected header; -19 takes an Ed25519 key and the same strict check as -8. `vectors/bundle/strict/README.md` "COSE Receipts" says the same, and the `anchor-witness-v1` vectors name v2 as their source. The frozen `interop-profile-v1.md` is not edited. The Producer Envelope algorithm set and the checkpoint statement's alg rule (step 8) are unchanged and do not admit -19 (#994).
- Spec: `draft-mih-scitt-agent-action-capsule-07`'s CNSA 2.0 profile now moves every digest the document defines to SHA-384. A Capsule under the profile declares `digest_alg: "SHA-384"`; its Capsule ID (96 hex) and every JSON digest it carries are SHA-384; its envelopes are ML-DSA-87 (-50) with a 48-byte thumbprint `kid` over the 48-byte ID under the new media type `application/agent-action-capsule-id-sha384`; a chain never mixes digest algorithms; a typed digest names each artifact under its own algorithm, and a Re-anchor Statement may declare SHA-384 and is named by the new type `agent-action-capsule-reanchor`. A table in "Signature algorithms" decides each digest site. SHA-256 stays the default and is never declared; every SHA-256 Capsule, envelope and receipt verifies unchanged, with the same Capsule ID. A verifier without the profile rejects a SHA-384 Capsule at check 1 without recomputing it.
- Vectors: `vectors/cnsa-sha384/` (15 capsule, 8 envelope and 8 re-anchor chain cases, among them a positive two-statement chain), written by `go/cmd/pq_vectors` beside `vectors/pq-mldsa/` and checked byte for byte by its test. `vectors/pq-mldsa/`'s cases are unchanged; its README no longer says that no type names a statement, and now names the Python and TypeScript readers of its envelope corpus (#812).
- Not yet conforming to the profile: the Python, TypeScript and Rust verifiers reject a SHA-384 Capsule as `capsule_id_malformed` rather than `digest_alg_unsupported`, and do not read `vectors/cnsa-sha384/`.

## python 0.25.0 — 2026-12-18

Tag `python/v0.25.0`. Everything after `python/v0.24.0`. Issues: #812, #994, #1000, #1011, #1014, #1021, #1027. The Rust crates keep their own changelogs.

- Interop: the UCP extension note `docs/interop/ucp-extension.md` gets version `2026-12-16`, with its schema at `schemas/ucp-extension-v1.json`. The record types become protocol-neutral: `commerce.terms`, `commerce.deal` and `commerce.order_entry`. The deal states its protocol once, as one typed reference (`ucp.checkout` or `acp.checkout_session`), and the AP2 mandate becomes an optional `ap2.checkout_mandate` reference. A deal or order entry record may link a proof file (`record-proofs/1`). It holds witness stamps (a CLL checkpoint, the record's inclusion and `cll-witness-receipt`s) and countersignatures in the interop-profile-v2 §11.1.4 acceptance receipt form. The merchant profile may link the merchant's own History card and its Evidence Request endpoint. The same records serve an ACP 2026-04-17 purchase. The example shows that ACP's published schema, vendored in `schemas/vendor/acp/` (Apache-2.0), rejects the member and admits it once its location is allowed (agentic-commerce-protocol#340). A deal begun under `2026-12-06` keeps its `ucp.*` names. `schemas/ucp-extension-v0.json` is unchanged. The example, `vectors/ucp-extension/` and `schemas/check_ucp_extension_examples.py` are regenerated and extended to match. There is no specification, wire or verifier change (#1000).
- vectors: the strict Evidence Bundle ML-DSA-65 inputs and every bundle vector that carries a COSE checkpoint are regenerated for checkpointed-local-log's current checkpoint wire form (the `commitment` claim is the peaks concatenated; checkpointed-local-log#351). Only bytes change (COSE statements, digests, receipts); no expected result changes. The ML-DSA signatures are re-signed with the public test seed `0x41*32` and no key is stored. The Rust `evidence-request` test fixtures now write their checkpoints in the interop profile's form (`commitment` as the CBOR array of the peaks, CLL -01), which `anchor_inclusion` step 7 still requires, and a new test refuses the concatenated form that checkpointed-local-log main writes. The verifier is unchanged (#1011).
- Interop profile v0, v1 and v2 (`anchor_inclusion` step 7): state that the profile reads CLL -01's checkpoint commitment form only, so a `commitment`, or a non-empty `prev_commitment`, of concatenated peaks (CLL -04 §4.2) is a `FAIL`, and that a later profile version admits it by pinning CLL -04 or later. No verifier or vector changes.
- spec: draft -07 defines `decision_id` as an OPTIONAL top-level Capsule field, an opaque producer-chosen string that groups the Capsules of one decision or transaction with or without an Effect Record. It proves nothing about a group's completeness or shared meaning, `external_ref` keeps its per-effect meaning, and it is never a user, account or session identifier; earlier text called it an Effect Record field (#1021).
- verify: the Go, Python, Rust and TypeScript verifiers report `field_not_string` (check 1) for a non-string top-level `decision_id`, as for `epoch_id`. A Capsule without the field is unchanged; one that carried a non-string `decision_id` now fails. Three `vectors/capsule/` cases cover it: a no-effect Capsule carrying it, a tampered copy (check 2) and a non-string value (check 1); the TypeScript runner now compares each finding's check and severity as well as its code (#1021).
- Fix: `scripts/check_touched.py` now runs the `scripts/test_*.py` tests, the ones the `index` CI job runs, whenever it runs `check_vector_index.py`, so a change to only VECTORS.md, `vectors/` or `provenance-mode-vectors/` no longer passes the local check and fails CI (#1027).
- spec: `spec/interop-profile-v2.md` §6.2.2 (the `cll-witness-receipt`; new P-73) admits alg -19 (Ed25519, RFC 9864) beside EdDSA (-8) and ES256 (-7) in a receipt's protected header; -19 takes an Ed25519 key and the same strict check as -8. `vectors/bundle/strict/README.md` "COSE Receipts" says the same, and the `anchor-witness-v1` vectors name v2 as their source. The frozen `interop-profile-v1.md` is not edited. The Producer Envelope algorithm set and the checkpoint statement's alg rule (step 8) are unchanged and do not admit -19 (#994).
- Spec: `draft-mih-scitt-agent-action-capsule-07`'s CNSA 2.0 profile now moves every digest the document defines to SHA-384. A Capsule under the profile declares `digest_alg: "SHA-384"`; its Capsule ID (96 hex) and every JSON digest it carries are SHA-384; its envelopes are ML-DSA-87 (-50) with a 48-byte thumbprint `kid` over the 48-byte ID under the new media type `application/agent-action-capsule-id-sha384`; a chain never mixes digest algorithms; a typed digest names each artifact under its own algorithm, and a Re-anchor Statement may declare SHA-384 and is named by the new type `agent-action-capsule-reanchor`. A table in "Signature algorithms" decides each digest site. SHA-256 stays the default and is never declared; every SHA-256 Capsule, envelope and receipt verifies unchanged, with the same Capsule ID. A verifier without the profile rejects a SHA-384 Capsule at check 1 without recomputing it.
- Vectors: `vectors/cnsa-sha384/` (15 capsule, 8 envelope and 8 re-anchor chain cases, among them a positive two-statement chain), written by `go/cmd/pq_vectors` beside `vectors/pq-mldsa/` and checked byte for byte by its test. `vectors/pq-mldsa/`'s cases are unchanged; its README no longer says that no type names a statement, and now names the Python and TypeScript readers of its envelope corpus (#812).
- Not yet conforming to the profile: the Python, TypeScript and Rust verifiers reject a SHA-384 Capsule as `capsule_id_malformed` rather than `digest_alg_unsupported`, and do not read `vectors/cnsa-sha384/`.

## go 0.32.0 — 2026-12-18

Tag `go/v0.32.0`. Everything after `go/v0.31.0`. Issues: #812, #994, #1000, #1006, #1009, #1011, #1014, #1019, #1021, #1027. The Rust crates keep their own changelogs.

- Interop: the UCP extension note `docs/interop/ucp-extension.md` gets version `2026-12-16`, with its schema at `schemas/ucp-extension-v1.json`. The record types become protocol-neutral: `commerce.terms`, `commerce.deal` and `commerce.order_entry`. The deal states its protocol once, as one typed reference (`ucp.checkout` or `acp.checkout_session`), and the AP2 mandate becomes an optional `ap2.checkout_mandate` reference. A deal or order entry record may link a proof file (`record-proofs/1`). It holds witness stamps (a CLL checkpoint, the record's inclusion and `cll-witness-receipt`s) and countersignatures in the interop-profile-v2 §11.1.4 acceptance receipt form. The merchant profile may link the merchant's own History card and its Evidence Request endpoint. The same records serve an ACP 2026-04-17 purchase. The example shows that ACP's published schema, vendored in `schemas/vendor/acp/` (Apache-2.0), rejects the member and admits it once its location is allowed (agentic-commerce-protocol#340). A deal begun under `2026-12-06` keeps its `ucp.*` names. `schemas/ucp-extension-v0.json` is unchanged. The example, `vectors/ucp-extension/` and `schemas/check_ucp_extension_examples.py` are regenerated and extended to match. There is no specification, wire or verifier change (#1000).
- go: `witness.ParseSignedCheckpoint` refuses a checkpoint whose unprotected header is not empty, as the interop profile fixes the `cll-checkpoint` form (tag 18, an empty unprotected header; a non-empty one is not well formed) and as the TypeScript, Python and Rust readers already do. checkpointed-local-log main now accepts content there, so the Go bundle no longer relies on it for this check (#1006).
- Fix: the Go and TypeScript `standard_history/6` readers report `denominator: FAIL` for a card whose `disputes.raised` has no `of`, instead of panicking (Go) or throwing a `TypeError` (TypeScript). The SH §15.3 comparison of `condition_claims.of` with `disputes.raised.of` now runs after the per-side check that fails a missing `of`. The Python reader stops at `/5` and the Rust crate has no standard_history reader, so neither is affected. Tests check the evidencebook `counts-by-kind` card, intact, with `disputes.raised.of` deleted, and with `condition_claims.of` raised above it (#1009).
- vectors: the strict Evidence Bundle ML-DSA-65 inputs and every bundle vector that carries a COSE checkpoint are regenerated for checkpointed-local-log's current checkpoint wire form (the `commitment` claim is the peaks concatenated; checkpointed-local-log#351). Only bytes change (COSE statements, digests, receipts); no expected result changes. The ML-DSA signatures are re-signed with the public test seed `0x41*32` and no key is stored. The Rust `evidence-request` test fixtures now write their checkpoints in the interop profile's form (`commitment` as the CBOR array of the peaks, CLL -01), which `anchor_inclusion` step 7 still requires, and a new test refuses the concatenated form that checkpointed-local-log main writes. The verifier is unchanged (#1011).
- Interop profile v0, v1 and v2 (`anchor_inclusion` step 7): state that the profile reads CLL -01's checkpoint commitment form only, so a `commitment`, or a non-empty `prev_commitment`, of concatenated peaks (CLL -04 §4.2) is a `FAIL`, and that a later profile version admits it by pinning CLL -04 or later. No verifier or vector changes.
- go: `reanchor.Verify` no longer rejects an original receipt whose protected `kid` is present but not a thumbprint length for its alg, such as the deployed witness's 16-byte text key id; it treats that `kid` as absent and tries each trusted key whose type matches `alg`, as AAC -07 (Receipt key identification) says for the original receipt. A Re-anchor Statement's receipt keeps the strict thumbprint rule. New vectors `pos-original-receipt-text-kid`, `neg-statement-receipt-text-kid` and `neg-original-receipt-thumbprint-kid-unresolved` in `vectors/pq-mldsa/reanchor` (#1019).
- spec: draft -07 defines `decision_id` as an OPTIONAL top-level Capsule field, an opaque producer-chosen string that groups the Capsules of one decision or transaction with or without an Effect Record. It proves nothing about a group's completeness or shared meaning, `external_ref` keeps its per-effect meaning, and it is never a user, account or session identifier; earlier text called it an Effect Record field (#1021).
- verify: the Go, Python, Rust and TypeScript verifiers report `field_not_string` (check 1) for a non-string top-level `decision_id`, as for `epoch_id`. A Capsule without the field is unchanged; one that carried a non-string `decision_id` now fails. Three `vectors/capsule/` cases cover it: a no-effect Capsule carrying it, a tampered copy (check 2) and a non-string value (check 1); the TypeScript runner now compares each finding's check and severity as well as its code (#1021).
- Fix: `scripts/check_touched.py` now runs the `scripts/test_*.py` tests, the ones the `index` CI job runs, whenever it runs `check_vector_index.py`, so a change to only VECTORS.md, `vectors/` or `provenance-mode-vectors/` no longer passes the local check and fails CI (#1027).
- spec: `spec/interop-profile-v2.md` §6.2.2 (the `cll-witness-receipt`; new P-73) admits alg -19 (Ed25519, RFC 9864) beside EdDSA (-8) and ES256 (-7) in a receipt's protected header; -19 takes an Ed25519 key and the same strict check as -8. `vectors/bundle/strict/README.md` "COSE Receipts" says the same, and the `anchor-witness-v1` vectors name v2 as their source. The frozen `interop-profile-v1.md` is not edited. The Producer Envelope algorithm set and the checkpoint statement's alg rule (step 8) are unchanged and do not admit -19 (#994).
- Spec: `draft-mih-scitt-agent-action-capsule-07`'s CNSA 2.0 profile now moves every digest the document defines to SHA-384. A Capsule under the profile declares `digest_alg: "SHA-384"`; its Capsule ID (96 hex) and every JSON digest it carries are SHA-384; its envelopes are ML-DSA-87 (-50) with a 48-byte thumbprint `kid` over the 48-byte ID under the new media type `application/agent-action-capsule-id-sha384`; a chain never mixes digest algorithms; a typed digest names each artifact under its own algorithm, and a Re-anchor Statement may declare SHA-384 and is named by the new type `agent-action-capsule-reanchor`. A table in "Signature algorithms" decides each digest site. SHA-256 stays the default and is never declared; every SHA-256 Capsule, envelope and receipt verifies unchanged, with the same Capsule ID. A verifier without the profile rejects a SHA-384 Capsule at check 1 without recomputing it.
- Go: `canonical.ComputeCapsuleID` hashes with the Capsule's declared `digest_alg`, and the new `canonical.DigestAlg`, `JSONDigestUnder`, `HexLength` and `IsHexDigest` read and apply it. `verify` reports the new findings `digest_alg_unsupported` (check 1) and `chain_digest_alg_mixed` (check 6) and checks `capsule_id`, `response_digest`, `counterparty_ref` and `chain.parent_capsule_id` at the declared length. Behaviour changes: a Capsule carrying a top-level `digest_alg` used to be hashed with SHA-256 whatever its value; now `"SHA-384"` selects SHA-384 and any other value fails check 1. A 96-hex chain parent under a SHA-256 Capsule used to be `chain_parent_malformed` and is now `chain_digest_alg_mixed`. A `references` entry of type `agent-action-capsule-reanchor` used to be `reference_type_unresolved` and is now accepted. An `agent-action-capsule-reanchor` entry, or an `agent-action-capsule` entry under `SHA-384`, whose digest is not of its `digest_alg`'s length is now `reference_malformed`. `envelope.VerifyUnder` verifies an envelope over a Capsule ID of a given digest algorithm, with the new finding `envelope_profile_mismatch`; `VerifyWithKeys` and `Verify` are SHA-256 as before. In `reanchor`, a statement's digest follows its `digest_alg`, a subject must name a statement by type `agent-action-capsule-reanchor` and each artifact under its own digest algorithm, and `Hop` gains `DigestAlg`. The bundle and settlement verifiers still pass every envelope a SHA-256 Capsule ID.
- Vectors: `vectors/cnsa-sha384/` (15 capsule, 8 envelope and 8 re-anchor chain cases, among them a positive two-statement chain), written by `go/cmd/pq_vectors` beside `vectors/pq-mldsa/` and checked byte for byte by its test. `vectors/pq-mldsa/`'s cases are unchanged; its README no longer says that no type names a statement, and now names the Python and TypeScript readers of its envelope corpus (#812).
- Not yet conforming to the profile: the Python, TypeScript and Rust verifiers reject a SHA-384 Capsule as `capsule_id_malformed` rather than `digest_alg_unsupported`, and do not read `vectors/cnsa-sha384/`.

## ts 0.22.0 — 2026-12-16

Tag `ts/v0.22.0`. Everything after `ts/v0.21.0`. Pull requests: #986, #998 (pure-JavaScript ML-DSA fallback for Safari), #993, #995 (COSE alg -19). The Rust crates keep their own changelogs.

- ts: the verification page's "not checked" sentence for an ML-DSA record now says "because this browser cannot check ML-DSA signatures (producer_signature_unchecked)" instead of "no ML-DSA verifier is available here"; the reason code is unchanged (#985).

- ts: ML-DSA-65 and ML-DSA-87 producer signatures are now checked in browsers without WebCrypto ML-DSA (Safari, iOS) by a pure-JavaScript verifier, `@noble/post-quantum` 0.7.1 (a new dependency, verification only, not independently audited). WebCrypto is still used first; a fallback that cannot load or throws leaves the signature `unchecked`, never verified. `verifyProducerEnvelope` results carry `checker` (`webcrypto` or `noble-post-quantum`); new `verifyWithKeyChecked` and `probeMlDsaNative`; `probeMlDsa` and `mldsaAvailable` now count the fallback. The Node floor is 20.19 (noble's). The valid and forged vectors run through the fallback in WebKit (#987).

- go, ts: the standard-history card readers (`go/standardhistory`, `checkStandardHistoryCard` and the deal checks in `ts/src/standard-history-reader.ts`) read `standard_history/6`, the commerce card with counts by kind (`returns`, `condition_claims`, `deliveries`, `kind_not_stated`), as the company spec §15 defines it (#992).

- go, ts, python, rust, evidence-request: every COSE receipt verifier accepts alg -19 (Ed25519, RFC 9864) beside -8 (EdDSA). A -19 receipt is held to an Ed25519 key and to the same strict Ed25519 check as -8; a -8 receipt verifies as before. This covers the witness receipts (`VerifyCOSEReceipt`, `VerifyCOSEReceiptUnder`, the anchor and re-anchor paths, `verify_transparent`, the anchor client) and the OKP COSE_Key `alg` label. Producer Envelopes stay at -8 (AAC draft -07): `-19` is a receipt-only alias and an envelope carrying it is still `envelope_algorithm_mismatch`. python: the `transparent`, `anchor` and `dev` extras need scitt-cose `>=0.6.0`, the first release that verifies an Ed25519 receipt under -19. New shared vectors: `pos-witness-cll-alg-19`, `neg-witness-cll-alg-19-bad-signature` and `neg-witness-cll-alg-19-small-order-key` in `vectors/bundle/strict/`, and five `*ed25519-19*` cases in `vectors/anchor-witness-v1/`. The witness itself keeps emitting -8 until these are released (#994).

## python 0.24.0 — 2026-12-16

Tag `python/v0.24.0`. Everything after `python/v0.23.0`. Pull requests: #995 (COSE alg -19). The Rust crates keep their own changelogs.

- go, ts, python, rust, evidence-request: every COSE receipt verifier accepts alg -19 (Ed25519, RFC 9864) beside -8 (EdDSA). A -19 receipt is held to an Ed25519 key and to the same strict Ed25519 check as -8; a -8 receipt verifies as before. This covers the witness receipts (`VerifyCOSEReceipt`, `VerifyCOSEReceiptUnder`, the anchor and re-anchor paths, `verify_transparent`, the anchor client) and the OKP COSE_Key `alg` label. Producer Envelopes stay at -8 (AAC draft -07): `-19` is a receipt-only alias and an envelope carrying it is still `envelope_algorithm_mismatch`. python: the `transparent`, `anchor` and `dev` extras need scitt-cose `>=0.6.0`, the first release that verifies an Ed25519 receipt under -19. New shared vectors: `pos-witness-cll-alg-19`, `neg-witness-cll-alg-19-bad-signature` and `neg-witness-cll-alg-19-small-order-key` in `vectors/bundle/strict/`, and five `*ed25519-19*` cases in `vectors/anchor-witness-v1/`. The witness itself keeps emitting -8 until these are released (#994).

## go 0.31.0 — 2026-12-16

Tag `go/v0.31.0`. Everything after `go/v0.30.0`. Pull requests: #991, #993, #995 (COSE alg -19). The Rust crates keep their own changelogs.

- Go (`inferencehistory`) and Rust (`inference_history`): `inference-service-history/4` and a closed list of check kinds for the optional count members of a Standard History (#990; evidencebook `spec/inference-service-history-profile-v0.md` §4.3, §5.3, §5.4). `/4` is `/3` plus the optional member `receipt_audit_counts` (check `receipt_audit`, signed by `requesting_node`, unit `receipt_audits`): per period one cell for `passed` and one for `failed`, dimension `{"result"}` alone, no model and no total, withheld `below_floor` under the floor, labelled `self_reported` and never added to the referee count. `verdict_counts` is unchanged, so a definition that names only it keeps its digest and its count; each member names exactly its own check and signer, a definition may carry either member or both, and before `/4` a member of that name is the host's own (Rust refuses it at `definition_form`, Go leaves it unread).
- **Breaking**, Rust: `PROFILE_4`, `CheckKind`, `KINDS`, `REFEREE_VERDICT`, `RECEIPT_AUDIT` and `AUDIT_RESULTS` are new, `Counts` gains `audits`, `Definition::has_receipt_audit_counts` reads the member, `receipt_audit_counts` derives it from the results of the audits the caller counts, and `artifact_with_members` builds an artifact that carries any of the kinds. `artifact`, `artifact_with_verdicts` and their witnessed forms refuse (`capacity_exceeded`) a definition that also counts audits.
- Go: `Profile4` is new, `period_fixed` covers each kind's member, and `receipt_audits` joins the unit list.

- go, ts: the standard-history card readers (`go/standardhistory`, `checkStandardHistoryCard` and the deal checks in `ts/src/standard-history-reader.ts`) read `standard_history/6`, the commerce card with counts by kind (`returns`, `condition_claims`, `deliveries`, `kind_not_stated`), as the company spec §15 defines it (#992).

- go, ts, python, rust, evidence-request: every COSE receipt verifier accepts alg -19 (Ed25519, RFC 9864) beside -8 (EdDSA). A -19 receipt is held to an Ed25519 key and to the same strict Ed25519 check as -8; a -8 receipt verifies as before. This covers the witness receipts (`VerifyCOSEReceipt`, `VerifyCOSEReceiptUnder`, the anchor and re-anchor paths, `verify_transparent`, the anchor client) and the OKP COSE_Key `alg` label. Producer Envelopes stay at -8 (AAC draft -07): `-19` is a receipt-only alias and an envelope carrying it is still `envelope_algorithm_mismatch`. python: the `transparent`, `anchor` and `dev` extras need scitt-cose `>=0.6.0`, the first release that verifies an Ed25519 receipt under -19. New shared vectors: `pos-witness-cll-alg-19`, `neg-witness-cll-alg-19-bad-signature` and `neg-witness-cll-alg-19-small-order-key` in `vectors/bundle/strict/`, and five `*ed25519-19*` cases in `vectors/anchor-witness-v1/`. The witness itself keeps emitting -8 until these are released (#994).

## ts 0.21.0 — 2026-12-15

Tag `ts/v0.21.0`. Everything after `ts/v0.20.1`. The Rust crates keep their own changelogs.

- Bundle strict verification (Go, Python, TypeScript and the Rust crate, #978): a checkpoint that checkpointed-local-log refuses only for the key order of its claims (`claims-not-deterministic`) now has its stated copies (`log_id`, `mmr_size`, `root`, `key_id`, `timestamp`, `prev_size`, `prev_root`, and the completeness certificate's `log_id`) held to the signed claims, as a verified checkpoint's are. Only a Bundle whose copies match still reads `checkpoint_claims_not_deterministic`; one whose copy differs or is missing now gets `checkpoint_field_mismatch:<name>` or `checkpoint_field_missing:<name>`. The refusal itself and the finding code are unchanged, and the statement is still never a passing checkpoint. Needs checkpointed-local-log Python 0.16.0, TypeScript 0.9.0, Go 0.8.0 or Rust 0.10.0, which return an order-only statement's claims (`checkpoint_outcome_detail`, `checkpointOutcomeDetail`, `StatementOutcomeDetail`): Python and TypeScript raise when the installed one has none, so an older one never reports the order for a Bundle whose copies differ.

- Vectors: `vectors/bundle/strict` `checkpoint_outcomes` gains four reordered-statement cases (a changed `root` under no key list and a covering key, a missing `mmr_size`, another certificate `log_id`).

## python 0.23.0 — 2026-12-15

Tag `python/v0.23.0`. Everything after `python/v0.22.0`. The Rust crates keep their own changelogs.

- Result v0 (`spec/evidence-result-v0.md` §1) now says which sufficiency a `not_evaluable` claim carries: `INSUFFICIENT` when the evaluation found the records a requirement needs but its rule or judge could not decide, `GAP` when it established that no such record was found, and `UNKNOWN`, as before, when it could not establish whether such records exist. Existing mappings (`WITHHELD`/`NOT_COMMITTED` to `GAP`, the reconcile derivation, profile projections) are unchanged, and no schema, vector or verifier output changes (#756).

- Bundle strict verification (Go, Python, TypeScript and the Rust crate, #978): a checkpoint that checkpointed-local-log refuses only for the key order of its claims (`claims-not-deterministic`) now has its stated copies (`log_id`, `mmr_size`, `root`, `key_id`, `timestamp`, `prev_size`, `prev_root`, and the completeness certificate's `log_id`) held to the signed claims, as a verified checkpoint's are. Only a Bundle whose copies match still reads `checkpoint_claims_not_deterministic`; one whose copy differs or is missing now gets `checkpoint_field_mismatch:<name>` or `checkpoint_field_missing:<name>`. The refusal itself and the finding code are unchanged, and the statement is still never a passing checkpoint. Needs checkpointed-local-log Python 0.16.0, TypeScript 0.9.0, Go 0.8.0 or Rust 0.10.0, which return an order-only statement's claims (`checkpoint_outcome_detail`, `checkpointOutcomeDetail`, `StatementOutcomeDetail`): Python and TypeScript raise when the installed one has none, so an older one never reports the order for a Bundle whose copies differ.

- Vectors: `vectors/bundle/strict` `checkpoint_outcomes` gains four reordered-statement cases (a changed `root` under no key list and a covering key, a missing `mmr_size`, another certificate `log_id`).

## go 0.30.0 — 2026-12-15

Tag `go/v0.30.0`. Everything after `go/v0.29.0`. The Rust crates keep their own changelogs.

- Result v0 (`spec/evidence-result-v0.md` §1) now says which sufficiency a `not_evaluable` claim carries: `INSUFFICIENT` when the evaluation found the records a requirement needs but its rule or judge could not decide, `GAP` when it established that no such record was found, and `UNKNOWN`, as before, when it could not establish whether such records exist. Existing mappings (`WITHHELD`/`NOT_COMMITTED` to `GAP`, the reconcile derivation, profile projections) are unchanged, and no schema, vector or verifier output changes (#756).

- Go (`inferencehistory`) and Rust (`inference_history`): `inference-service-history/3` (evidencebook `spec/inference-service-history-profile-v0.md` §4.1, §5.2, §8.2, §8.4, §8.5), `/2` plus the artifact member `witness_named`, with every rule of `/2` kept (#977). A `/3` definition's `reads` ends with `WitnessRead` and it lists no member named `witness_named`; a `/3` artifact carries `witness_named` as a boolean outside `declared`, and a `/2` or earlier artifact carrying a `witness_named` its definition does not list fails `artifact_form`.

- **Breaking**, Go: `Profile3`, `WitnessRead`, `NoWitness` and `WitnessPending` are new; `Exchange.WitnessReceipts` takes the receipts a reply carries beside the envelope, which a `/3` History counts once per checkpoint and witness key only when they cover a checkpoint of the card and verify; `WitnessShown` gains `Revision`, `WitnessNamed` and `NoReceipt` (the pack key shown where no receipt is carried); and `NotCounted.Checkpoint` is now a `*int`, nil for a receipt that covers no checkpoint of the card, which is shown not counted and does not count as carried.

- Bundle strict verification (Go, Python, TypeScript and the Rust crate, #978): a checkpoint that checkpointed-local-log refuses only for the key order of its claims (`claims-not-deterministic`) now has its stated copies (`log_id`, `mmr_size`, `root`, `key_id`, `timestamp`, `prev_size`, `prev_root`, and the completeness certificate's `log_id`) held to the signed claims, as a verified checkpoint's are. Only a Bundle whose copies match still reads `checkpoint_claims_not_deterministic`; one whose copy differs or is missing now gets `checkpoint_field_mismatch:<name>` or `checkpoint_field_missing:<name>`. The refusal itself and the finding code are unchanged, and the statement is still never a passing checkpoint. Needs checkpointed-local-log Python 0.16.0, TypeScript 0.9.0, Go 0.8.0 or Rust 0.10.0, which return an order-only statement's claims (`checkpoint_outcome_detail`, `checkpointOutcomeDetail`, `StatementOutcomeDetail`): Python and TypeScript raise when the installed one has none, so an older one never reports the order for a Bundle whose copies differ.

- Vectors: `vectors/bundle/strict` `checkpoint_outcomes` gains four reordered-statement cases (a changed `root` under no key list and a covering key, a missing `mmr_size`, another certificate `log_id`).

## ts 0.20.1 — 2026-12-15

Tag `ts/v0.20.1`. Everything after `ts/v0.20.0`. The Rust crates keep their own changelogs.

- TypeScript: a SubtleCrypto digest rejected with `NotSupportedError` or `DataError` is now a
  `ComputationFailedError`, like any other rejected digest. Before, a runtime without the hash
  could read a valid record as invalid, or a matching disclosure as a mismatch (#975).

- Result v0 (`spec/evidence-result-v0.md` §1) now says which sufficiency a `not_evaluable` claim carries: `INSUFFICIENT` when the evaluation found the records a requirement needs but its rule or judge could not decide, `GAP` when it established that no such record was found, and `UNKNOWN`, as before, when it could not establish whether such records exist. Existing mappings (`WITHHELD`/`NOT_COMMITTED` to `GAP`, the reconcile derivation, profile projections) are unchanged, and no schema, vector or verifier output changes (#756).

## python 0.22.0 — 2026-12-14

Tag `python/v0.22.0`. Everything after `python/v0.21.0`. The Rust crates keep their own changelogs.

- The `bundle` extra's floor stays `checkpointed-local-log>=0.13.0`: nothing here needs checkpointed-local-log 0.14.0.

- Ed25519 verification refuses a key of small order, in any encoding of the eight points, on the producer envelope and COSE key paths of the Python, Go, Rust and TypeScript libraries, and the Go evidence-request reply verifiers (`VerifySignature`, `Envelope.Verify`, `Refusal.VerifyUnder`, `CheckRefusalUnder`) now verify under strict Ed25519 as `evidence-interop/2` requires and the Python and Rust implementations already did. Before, such a key verified a forged signature over any message on those paths (agent-action-capsule#322).
- `schemas/check_ucp_extension_examples.py` accepts ML-DSA-65 and ML-DSA-87 record keys in `record_kids` and attributes a record by AAC's `key_id` rule; check 8b covers a right key, a wrong key and no key for each (agent-action-capsule#923).
- `spec/interop-profile-v2.md` now states `evidence-interop/2` in full instead of as a difference from `spec/interop-profile-v1.md`. No rule, signing input, byte rule, member or token changes (agent-action-capsule#864).
- `vectors/coverage-declaration-v0/` has its own copy of the History run it is built from, and no longer needs the personal-history Basic set; its expected results are unchanged. It and `vectors/cll-material/` name `spec/interop-profile-v2.md` (agent-action-capsule#863, #864).
- The Personal-Agent History Basic level moved to the company home (evidencebook, `testdata/personal-history-basic-v0/` and its profile spec, generator and History frame documents). Removed here: `vectors/personal-history-basic-v0/`, `spec/personal-agent-history-profile-v0.md`, `spec/history-frame/`, `python/scripts/generate_personal_history_basic_v0_vectors.py`, `python/scripts/history_frame.py` and their tests. `go/personalhistory` stays; its corpus tests now run in evidencebook against the pinned `go` module, and the tests that need no corpus stay here as `parsefile_test.go`. `scripts/check_moved_to_company.py` now keeps the moved files out (agent-action-capsule#863).
- Evidence commitment carriers v0 (`spec/bindings/evidence-commitment-carriers-v0.md`) now says which checkpoint a commitment carries (#880). It is the checkpoint one stapled card is anchored at (the last checkpoint the card lists). With cards of several streams, the responder picks which card's anchor; the others stay anchored on their own logs. A responder MUST carry such a checkpoint and MUST NOT carry a checkpoint of a log no stapled card covers. A verifier still compares the checkpoint with no card. The summary, §4, §5.4 and §9 no longer say "latest checkpoint", and a carrier digest now goes stale whenever the commitment is re-issued. No existing vector changes.
- **Breaking:** §6 V3 refuses a commitment whose `checkpoint.bytes` is empty, as `staple_digest` (#881, following Sherlock2's ruling on capsule-cli#788). New MUST-reject vector `empty-checkpoint` (valid signature, empty bytes with their SHA-256) in `vectors/adapters/evidence-commitment-carriers/` (37 cases), and the Python check of that set, the UCP extension checker (`schemas/check_ucp_extension_examples.py`, with a new mutant) and the ERC-8004 example (`examples/erc8004-base-sepolia/erc8004_carrier.py`) refuse it.
- **Breaking**, strict verification (Python, Go, TypeScript and Rust): a checkpoint whose signature holds (with no key list, or under a covering key) but whose claims are not in deterministic CBOR key order, as checkpointed-local-log (Rust) 0.2.0 and earlier wrote them, now fails the strict checkpoint claim as `checkpoint_claims_not_deterministic` instead of `checkpoint_signature_malformed` (#939). The Bundle is still refused (verdict `INVALID`); the finding tells the reader it is the encoding, never tampering. With an empty key list, or a signature that does not hold, the claim is `checkpoint_signature_malformed` as before. A parent-log-witness checkpoint out of key order still reads as malformed. The TypeScript verification page says: "Not valid: the signature holds, but the checkpoint's claims are not in deterministic CBOR order, as the format requires. checkpointed-local-log (Rust) 0.2.0 and earlier wrote this order. Nothing here shows the content was changed after signing." Pins moved by hand because the code needs the new outcome: checkpointed-local-log go v0.7.0, python 0.13.0 (`bundle` extra `>=0.13.0`), ts 0.7.0 and crate 0.9.0 (both Rust crates). New shared vectors: `eddsa-claims-out-of-order-*` in `checkpoint_outcomes` of `vectors/bundle/strict/`, and `neg-earlier-checkpoint-claims-out-of-order` and `neg-parent-checkpoint-claims-out-of-order` in `vectors/bundle/parent-log-witness/`.
- **Breaking**, verification (Python, Go, TypeScript and Rust): an empty-history Bundle whose `checkpoint` is present but not an object (a string, `null` or an array) now fails graph closure with `checkpoint_authentication_invalid`, as a stated `null` `cose` already did, instead of reading as an absent checkpoint with a history of state `none` (#960). A Bundle with no `checkpoint` member is unchanged. New shared vectors: `empty-records-with-string-checkpoint`, `empty-records-with-null-checkpoint` and `empty-records-with-array-checkpoint` in `vectors/bundle/verifier-batch/`.
- **Breaking**, strict verification (Python, Go, TypeScript and Rust): a `checkpoint.cose` that is present with JSON `null` now fails the strict checkpoint claim as `checkpoint_signature_malformed`, as plain verification already read it, instead of reading as an absent signature (`withheld`, `checkpoint_signature_absent`) (#950). A Bundle with no `cose` member is unchanged. Verdicts that change: a range Bundle was already `INVALID` through its interval and membership claims and stays so with the checkpoint claim now failed; a Bundle whose `completeness.selection` the verifier does not implement was `INCOMPLETE` and is now `INVALID`; a producer selection's per-record membership over a `null` is now `withheld` (`checkpoint_unverified`), or `fail` (`completeness_certificate_invalid`) when its certificate carries a range member without a range, as over any other malformed `cose`; plain verification still reports a bad proof. New shared vectors: `checkpoint-cose-null-unknown-selection` and `checkpoint-cose-null-selected-bad-proof` in `vectors/bundle/strict/`.
- `vectors/bundle/bundles/` publishes the Bundle of each of the 14 cases of `vectors/bundle/vectors.json` as a JSON file, so an implementer no longer builds them from the case descriptions; `test_bundle_vectors.py` fails when a file differs by a byte from the reference builder or gives a result other than the case's `expected` (agent-action-capsule#954). The README's quoted digest of the valid Bundle's countersignatures-omitted JCS form is corrected to the value of its published file (`79e607f4...`); the earlier value did not match the file and no test checked it.
- **Breaking:** plain Evidence Bundle verification (Python, Go, TypeScript and Rust) no longer passes interval coverage or per-record membership over a checkpoint with no signature (`checkpoint.cose` absent) (#910). A claim whose proofs hold is now `withheld` with `checkpoint_unverified`, as it already was in strict mode, for range and producer-selected Bundles alike. A producer selection's interval coverage now also carries `checkpoint_unverified` whenever its checkpoint was not authenticated, and it is then never verified, even when its only failure is a record not yet checkpointed.
- What still fails over such a checkpoint: a proof that does not hold. `checkpoint.cose: null` is not an absent signature but a bad one in plain verification: a range Bundle's two claims fail, and a producer selection's per-record membership fails.
- The minimum-necessary Bundle vectors now state the checkpoint's `log_id` and the other members its signature covers, so strict verification and a page accept the internal-audit and external-auditor Bundles (#919).
- Conformance cases that lived beside one implementation's tests are now published vector sets (#909): checkpoint outcomes in `vectors/bundle/strict/`, ML-DSA settlement cases in `vectors/settlement/mldsa-cases.json`, and the shared Bundle cases in `vectors/bundle/verifier-batch/`.
- Controller Binding v0 adds the `p256` key type (agent-action-capsule#948): a P-256 key identifier is the SEC 1 compressed point as 66 lowercase hexadecimal characters starting `02` or `03`, and the key signs with ECDSA P-256 and SHA-256 over the same signed octets an `ed25519` key signs, `sig` being r || s as 128 lowercase hexadecimal characters with s at most n/2 (low-S; DER and the high-S twin do not verify). A record naming a `p256` key carries a `nonce` of at least 32 lowercase hexadecimal characters, as a `bip340` one does (§9.5). A key in another form is malformed; a key in its form that is not a curve point, and every signature defect, fail `controller_binding_signatures`. The Go, Python, TypeScript and Rust verifiers implement it (Python and TypeScript in plain integer arithmetic; Rust through `p256` 0.13 under `evidence-request`'s `controller-binding` feature), `vectors/controller-binding-v0/` gains 23 cases, every earlier case unchanged, and the provisional key type registry lists `p256`. A P-256 signature over other octets, such as a JWS signing input or a WebAuthn assertion, is not a binding signature: the key holders sign the record itself.
- Evidence Request -04 (`spec/draft-mih-agent-evidence-request-04.md`, unposted) is recast as request and response messages plus an HTTP API, with no new wire protocol. HTTP, A2A and MCP are the normative bindings. The relay mailbox and the peer-to-peer stream `evidence-request/1` move to an informative appendix, with a route example over the Delegated Routing V1 HTTP API, and the reserved registry-query binding is deleted. New sections: the HTTP API (the manifest at `/.well-known/evidence-manifest` with a new `request_url` member and an optional `requester_auth`, a 200 carrying the request's media type as the only reply, problem details that are never refusals, retries answered with the stored reply, optional deferral with 202 and an opaque `Location`, a gateway for a responder without inbound reachability, `no-store` caching), responder keys (accepted sources; a key read from the manifest is self-asserted), and optional requester authentication with HTTP Message Signatures. The wake is defined once and bound to the MCP Events extension. JSON is mandatory and CBOR optional over the normative bindings. IANA Considerations add the `evidence-manifest` well-known URI. The request map (apart from the wire form of its values), the subject forms, the registries' tokens, the history cards and the A2A and MCP message shapes are unchanged. Posted -00 to -03 are untouched.
- Interoperability profile v2 (`spec/interop-profile-v2.md`): new open point P-71 records that ER -04 adopts the manifest path and adds `request_url` and `requester_auth`. The profile still pins ER -02, so `evidence-interop/2` and its vectors are unchanged.
- Evidence Request -04 defines the reply bytes itself, in a new Reply Encoding section: the value encodings, the request digest rule, and the members and signing input of the artifact envelope, the signed refusal and the retention commitment, taken from the interoperability profile with the same signing input, so every existing envelope vector, and every refusal vector that does not sign the profile's `policy_digest`, verifies unchanged. One signature format, Ed25519 over JCS: no format is left to a deployment, and unavailable-window statements are signed as refusals are. CBOR carries the same members. Also: the responder key and the checkpoint key need not be the same, and a history card shows a log's history, not whose log it is; a retention commitment MAY state an answer time (`answers_within`), and an absence on a shorter window is not chargeable; `Retry-After` on 202 and 204 with the SCRAPI retry rule, a stored reply kept at its `Location` for at least 24 hours past the later of storage and the deadline, and one read of the `Location` before an absence is recorded. The manifest drops its `retention` member and adds an optional `answers_within`.
- Interoperability profile v2: new open point P-72 records what ER -04 now defines and what a profile revision that re-pins ER to it replaces; `evidence-interop/2`, its pin and its vectors are unchanged.
- Disclosure bundle -04 (unposted): cites Evidence Request -04, and no longer says that ER leaves the refusal and envelope signature format to the deployment.

## ts 0.20.0 — 2026-12-14

Tag `ts/v0.20.0`. Everything after `ts/v0.19.0`. The Rust crates keep their own changelogs.

- **Dependency:** `@action-state-group/cll` is pinned at 0.8.0 (was 0.7.0), as a dev and an optional peer dependency. The `ComputationFailedError` paths below catch `HashFailureError`, which only checkpointed-local-log 0.8.0 throws; 0.7.0 swallowed hash failures, so this release needs 0.8.0 for them to apply.

- Ed25519 verification refuses a key of small order, in any encoding of the eight points, on the producer envelope and COSE key paths of the Python, Go, Rust and TypeScript libraries, and the Go evidence-request reply verifiers (`VerifySignature`, `Envelope.Verify`, `Refusal.VerifyUnder`, `CheckRefusalUnder`) now verify under strict Ed25519 as `evidence-interop/2` requires and the Python and Rust implementations already did. Before, such a key verified a forged signature over any message on those paths (agent-action-capsule#322).
- `spec/interop-profile-v2.md` now states `evidence-interop/2` in full instead of as a difference from `spec/interop-profile-v1.md`. No rule, signing input, byte rule, member or token changes (agent-action-capsule#864).
- `vectors/coverage-declaration-v0/` has its own copy of the History run it is built from, and no longer needs the personal-history Basic set; its expected results are unchanged. It and `vectors/cll-material/` name `spec/interop-profile-v2.md` (agent-action-capsule#863, #864).
- The Personal-Agent History Basic level moved to the company home (evidencebook, `testdata/personal-history-basic-v0/` and its profile spec, generator and History frame documents). Removed here: `vectors/personal-history-basic-v0/`, `spec/personal-agent-history-profile-v0.md`, `spec/history-frame/`, `python/scripts/generate_personal_history_basic_v0_vectors.py`, `python/scripts/history_frame.py` and their tests. `go/personalhistory` stays; its corpus tests now run in evidencebook against the pinned `go` module, and the tests that need no corpus stay here as `parsefile_test.go`. `scripts/check_moved_to_company.py` now keeps the moved files out (agent-action-capsule#863).
- Evidence commitment carriers v0 (`spec/bindings/evidence-commitment-carriers-v0.md`) now says which checkpoint a commitment carries (#880). It is the checkpoint one stapled card is anchored at (the last checkpoint the card lists). With cards of several streams, the responder picks which card's anchor; the others stay anchored on their own logs. A responder MUST carry such a checkpoint and MUST NOT carry a checkpoint of a log no stapled card covers. A verifier still compares the checkpoint with no card. The summary, §4, §5.4 and §9 no longer say "latest checkpoint", and a carrier digest now goes stale whenever the commitment is re-issued. No existing vector changes.
- **Breaking:** §6 V3 refuses a commitment whose `checkpoint.bytes` is empty, as `staple_digest` (#881, following Sherlock2's ruling on capsule-cli#788). New MUST-reject vector `empty-checkpoint` (valid signature, empty bytes with their SHA-256) in `vectors/adapters/evidence-commitment-carriers/` (37 cases), and the Python check of that set, the UCP extension checker (`schemas/check_ucp_extension_examples.py`, with a new mutant) and the ERC-8004 example (`examples/erc8004-base-sepolia/erc8004_carrier.py`) refuse it.
- TypeScript `buildEvidenceGraph`: a Bundle with no `disclosures` member is read as one with none, as the verifier and the Result-root gate read it, instead of failing as malformed; a present `disclosures` that is not an object still fails (#927).
- TypeScript: the documentation of the `unresolved-signer` and `resolved` countersignature stamps no longer calls the signer "independent". Both mean a verified signature by a key not tied to any record key in this Bundle; a countersigner listing only names the key. Classification and the exported stamp kinds are unchanged (#929).
- **Breaking**, strict verification (Python, Go, TypeScript and Rust): a checkpoint whose signature holds (with no key list, or under a covering key) but whose claims are not in deterministic CBOR key order, as checkpointed-local-log (Rust) 0.2.0 and earlier wrote them, now fails the strict checkpoint claim as `checkpoint_claims_not_deterministic` instead of `checkpoint_signature_malformed` (#939). The Bundle is still refused (verdict `INVALID`); the finding tells the reader it is the encoding, never tampering. With an empty key list, or a signature that does not hold, the claim is `checkpoint_signature_malformed` as before. A parent-log-witness checkpoint out of key order still reads as malformed. The TypeScript verification page says: "Not valid: the signature holds, but the checkpoint's claims are not in deterministic CBOR order, as the format requires. checkpointed-local-log (Rust) 0.2.0 and earlier wrote this order. Nothing here shows the content was changed after signing." Pins moved by hand because the code needs the new outcome: checkpointed-local-log go v0.7.0, python 0.13.0 (`bundle` extra `>=0.13.0`), ts 0.7.0 and crate 0.9.0 (both Rust crates). New shared vectors: `eddsa-claims-out-of-order-*` in `checkpoint_outcomes` of `vectors/bundle/strict/`, and `neg-earlier-checkpoint-claims-out-of-order` and `neg-parent-checkpoint-claims-out-of-order` in `vectors/bundle/parent-log-witness/`.
- **Breaking**, verification (Python, Go, TypeScript and Rust): an empty-history Bundle whose `checkpoint` is present but not an object (a string, `null` or an array) now fails graph closure with `checkpoint_authentication_invalid`, as a stated `null` `cose` already did, instead of reading as an absent checkpoint with a history of state `none` (#960). A Bundle with no `checkpoint` member is unchanged. New shared vectors: `empty-records-with-string-checkpoint`, `empty-records-with-null-checkpoint` and `empty-records-with-array-checkpoint` in `vectors/bundle/verifier-batch/`.
- TypeScript: with CLL 0.7.0 or later, a browser build verifies an ML-DSA-65 checkpoint under the caller's trusted key (`VALID`), and the API comment says so; Node `buildVerifiedBundleContext` has taken `checkpointKeys` since #908 (#902).
- **Breaking**, strict verification (Python, Go, TypeScript and Rust): a `checkpoint.cose` that is present with JSON `null` now fails the strict checkpoint claim as `checkpoint_signature_malformed`, as plain verification already read it, instead of reading as an absent signature (`withheld`, `checkpoint_signature_absent`) (#950). A Bundle with no `cose` member is unchanged. Verdicts that change: a range Bundle was already `INVALID` through its interval and membership claims and stays so with the checkpoint claim now failed; a Bundle whose `completeness.selection` the verifier does not implement was `INCOMPLETE` and is now `INVALID`; a producer selection's per-record membership over a `null` is now `withheld` (`checkpoint_unverified`), or `fail` (`completeness_certificate_invalid`) when its certificate carries a range member without a range, as over any other malformed `cose`; plain verification still reports a bad proof. New shared vectors: `checkpoint-cose-null-unknown-selection` and `checkpoint-cose-null-selected-bad-proof` in `vectors/bundle/strict/`.
- `vectors/bundle/bundles/` publishes the Bundle of each of the 14 cases of `vectors/bundle/vectors.json` as a JSON file, so an implementer no longer builds them from the case descriptions; `test_bundle_vectors.py` fails when a file differs by a byte from the reference builder or gives a result other than the case's `expected` (agent-action-capsule#954). The README's quoted digest of the valid Bundle's countersignatures-omitted JCS form is corrected to the value of its published file (`79e607f4...`); the earlier value did not match the file and no test checked it.
- TypeScript: `buildResultRoot` (the signer check of a linking record), `resolveCarriedInput` and `carriedCapsuleCommitment`, `checkHistoryCard2` and `verifyRetainedHead` reject with `ComputationFailedError` when a WebCrypto call fails inside them, or a cll hash does (with `@action-state-group/cll` at the release carrying checkpointed-local-log#311 or later; the released 0.7.0 swallows hash failures) (a `DataError` or `NotSupportedError` stays an answer, as in #967), as #967 did for the other verification entry points. Before, the failed call read as a key that does not verify, a disclosure mismatch, an invalid checkpoint or receipt, or a malformed consistency proof. An error cll raises that is not a failed hash, such as a malformed proof, still reads as a malformed proof. (agent-action-capsule#968).
- **Breaking**, TypeScript: a rejected WebCrypto call is no longer reported as an invalid or mismatched record. `verifyClass1`, `verifyStore`, `verifyRecordSignature`, `verifyProducerEnvelope`, `verifyBundle`, `buildVerifiedBundleContext` and `verifyDisclosureEnvelope` now reject with `ComputationFailedError` (exported), including functions that did not reject before, unless the input is proven wrong without the failed call; then they return the negative result, and no check that could not be computed is reported as passed or failed. No finding code, verdict or status is new. An Ed25519 or ML-DSA capability probe whose call failed now rejects and is tried again. Before, the failure was remembered as an answer about the runtime. Python, Go and Rust hash in process and are unchanged (#966).
- **Breaking:** plain Evidence Bundle verification (Python, Go, TypeScript and Rust) no longer passes interval coverage or per-record membership over a checkpoint with no signature (`checkpoint.cose` absent) (#910). A claim whose proofs hold is now `withheld` with `checkpoint_unverified`, as it already was in strict mode, for range and producer-selected Bundles alike. A producer selection's interval coverage now also carries `checkpoint_unverified` whenever its checkpoint was not authenticated, and it is then never verified, even when its only failure is a record not yet checkpointed.
- What still fails over such a checkpoint: a proof that does not hold. `checkpoint.cose: null` is not an absent signature but a bad one in plain verification: a range Bundle's two claims fail, and a producer selection's per-record membership fails.
- Callers that move from accept to withheld or refused: Go `bundle.Verified` and TypeScript `bundleVerified` are false for an unsigned Bundle, so a caller that requires the two claims to pass now refuses it. Among them is capsule-cli's `VerifyProducedBundle` (capsule-cli#813); the capsule-viewer gates already refuse such a Bundle (capsule-viewer#1398). A page still draws it, as incomplete (`bundle.Drawable`, `bundleDrawable`; a TypeScript page without Ed25519 still holds a producer selection back), including a range Bundle with a record not yet checkpointed. The Go page entry and the TypeScript page context agree with strict verification on such Bundles (#917).
- The minimum-necessary Bundle vectors now state the checkpoint's `log_id` and the other members its signature covers, so strict verification and a page accept the internal-audit and external-auditor Bundles (#919).
- Conformance cases that lived beside one implementation's tests are now published vector sets (#909): checkpoint outcomes in `vectors/bundle/strict/`, ML-DSA settlement cases in `vectors/settlement/mldsa-cases.json`, and the shared Bundle cases in `vectors/bundle/verifier-batch/`.
- Go `bundle.Verified` and TypeScript `bundleVerified` refuse a failed category coverage form, signature or consistency property themselves, so a TypeScript page without Ed25519 refuses such a Bundle and says why, instead of reporting a per-record membership whose proofs hold as failed (#951).
- Controller Binding v0 adds the `p256` key type (agent-action-capsule#948): a P-256 key identifier is the SEC 1 compressed point as 66 lowercase hexadecimal characters starting `02` or `03`, and the key signs with ECDSA P-256 and SHA-256 over the same signed octets an `ed25519` key signs, `sig` being r || s as 128 lowercase hexadecimal characters with s at most n/2 (low-S; DER and the high-S twin do not verify). A record naming a `p256` key carries a `nonce` of at least 32 lowercase hexadecimal characters, as a `bip340` one does (§9.5). A key in another form is malformed; a key in its form that is not a curve point, and every signature defect, fail `controller_binding_signatures`. The Go, Python, TypeScript and Rust verifiers implement it (Python and TypeScript in plain integer arithmetic; Rust through `p256` 0.13 under `evidence-request`'s `controller-binding` feature), `vectors/controller-binding-v0/` gains 23 cases, every earlier case unchanged, and the provisional key type registry lists `p256`. A P-256 signature over other octets, such as a JWS signing input or a WebAuthn assertion, is not a binding signature: the key holders sign the record itself.
- Evidence Request -04 (`spec/draft-mih-agent-evidence-request-04.md`, unposted) is recast as request and response messages plus an HTTP API, with no new wire protocol. HTTP, A2A and MCP are the normative bindings. The relay mailbox and the peer-to-peer stream `evidence-request/1` move to an informative appendix, with a route example over the Delegated Routing V1 HTTP API, and the reserved registry-query binding is deleted. New sections: the HTTP API (the manifest at `/.well-known/evidence-manifest` with a new `request_url` member and an optional `requester_auth`, a 200 carrying the request's media type as the only reply, problem details that are never refusals, retries answered with the stored reply, optional deferral with 202 and an opaque `Location`, a gateway for a responder without inbound reachability, `no-store` caching), responder keys (accepted sources; a key read from the manifest is self-asserted), and optional requester authentication with HTTP Message Signatures. The wake is defined once and bound to the MCP Events extension. JSON is mandatory and CBOR optional over the normative bindings. IANA Considerations add the `evidence-manifest` well-known URI. The request map (apart from the wire form of its values), the subject forms, the registries' tokens, the history cards and the A2A and MCP message shapes are unchanged. Posted -00 to -03 are untouched.
- Interoperability profile v2 (`spec/interop-profile-v2.md`): new open point P-71 records that ER -04 adopts the manifest path and adds `request_url` and `requester_auth`. The profile still pins ER -02, so `evidence-interop/2` and its vectors are unchanged.
- Evidence Request -04 defines the reply bytes itself, in a new Reply Encoding section: the value encodings, the request digest rule, and the members and signing input of the artifact envelope, the signed refusal and the retention commitment, taken from the interoperability profile with the same signing input, so every existing envelope vector, and every refusal vector that does not sign the profile's `policy_digest`, verifies unchanged. One signature format, Ed25519 over JCS: no format is left to a deployment, and unavailable-window statements are signed as refusals are. CBOR carries the same members. Also: the responder key and the checkpoint key need not be the same, and a history card shows a log's history, not whose log it is; a retention commitment MAY state an answer time (`answers_within`), and an absence on a shorter window is not chargeable; `Retry-After` on 202 and 204 with the SCRAPI retry rule, a stored reply kept at its `Location` for at least 24 hours past the later of storage and the deadline, and one read of the `Location` before an absence is recorded. The manifest drops its `retention` member and adds an optional `answers_within`.
- Interoperability profile v2: new open point P-72 records what ER -04 now defines and what a profile revision that re-pins ER to it replaces; `evidence-interop/2`, its pin and its vectors are unchanged.
- Disclosure bundle -04 (unposted): cites Evidence Request -04, and no longer says that ER leaves the refusal and envelope signature format to the deployment.

## go 0.29.0 — 2026-12-14

Tag `go/v0.29.0`. Everything after `go/v0.28.0`. The Rust crates keep their own changelogs.

- `go.mod` stays on checkpointed-local-log/go v0.7.0 (no Go change there since).

- Ed25519 verification refuses a key of small order, in any encoding of the eight points, on the producer envelope and COSE key paths of the Python, Go, Rust and TypeScript libraries, and the Go evidence-request reply verifiers (`VerifySignature`, `Envelope.Verify`, `Refusal.VerifyUnder`, `CheckRefusalUnder`) now verify under strict Ed25519 as `evidence-interop/2` requires and the Python and Rust implementations already did. Before, such a key verified a forged signature over any message on those paths (agent-action-capsule#322).
- `spec/interop-profile-v2.md` now states `evidence-interop/2` in full instead of as a difference from `spec/interop-profile-v1.md`. No rule, signing input, byte rule, member or token changes (agent-action-capsule#864).
- `vectors/coverage-declaration-v0/` has its own copy of the History run it is built from, and no longer needs the personal-history Basic set; its expected results are unchanged. It and `vectors/cll-material/` name `spec/interop-profile-v2.md` (agent-action-capsule#863, #864).
- The Personal-Agent History Basic level moved to the company home (evidencebook, `testdata/personal-history-basic-v0/` and its profile spec, generator and History frame documents). Removed here: `vectors/personal-history-basic-v0/`, `spec/personal-agent-history-profile-v0.md`, `spec/history-frame/`, `python/scripts/generate_personal_history_basic_v0_vectors.py`, `python/scripts/history_frame.py` and their tests. `go/personalhistory` stays; its corpus tests now run in evidencebook against the pinned `go` module, and the tests that need no corpus stay here as `parsefile_test.go`. `scripts/check_moved_to_company.py` now keeps the moved files out (agent-action-capsule#863).
- Evidence commitment carriers v0 (`spec/bindings/evidence-commitment-carriers-v0.md`) now says which checkpoint a commitment carries (#880). It is the checkpoint one stapled card is anchored at (the last checkpoint the card lists). With cards of several streams, the responder picks which card's anchor; the others stay anchored on their own logs. A responder MUST carry such a checkpoint and MUST NOT carry a checkpoint of a log no stapled card covers. A verifier still compares the checkpoint with no card. The summary, §4, §5.4 and §9 no longer say "latest checkpoint", and a carrier digest now goes stale whenever the commitment is re-issued. No existing vector changes.
- **Breaking:** §6 V3 refuses a commitment whose `checkpoint.bytes` is empty, as `staple_digest` (#881, following Sherlock2's ruling on capsule-cli#788). New MUST-reject vector `empty-checkpoint` (valid signature, empty bytes with their SHA-256) in `vectors/adapters/evidence-commitment-carriers/` (37 cases), and the Python check of that set, the UCP extension checker (`schemas/check_ucp_extension_examples.py`, with a new mutant) and the ERC-8004 example (`examples/erc8004-base-sepolia/erc8004_carrier.py`) refuse it.
- **Breaking**, Go `inferencehistory`: `period_fixed` now also compares the `verdict_counts` member between Histories at the same or a later anchor, so Go now fails Histories it passed when a verdict period published earlier is changed or gone later. The Inference Service History profile counts verdicts as period counts (§5.3, §6.3 `period_fixed`: "every period of a History is carried, with the same cells, by every History at the same or a later anchor"). `period_fixed` exists in Go only; Rust leaves it to the caller (#927).
- **Breaking**, strict verification (Python, Go, TypeScript and Rust): a checkpoint whose signature holds (with no key list, or under a covering key) but whose claims are not in deterministic CBOR key order, as checkpointed-local-log (Rust) 0.2.0 and earlier wrote them, now fails the strict checkpoint claim as `checkpoint_claims_not_deterministic` instead of `checkpoint_signature_malformed` (#939). The Bundle is still refused (verdict `INVALID`); the finding tells the reader it is the encoding, never tampering. With an empty key list, or a signature that does not hold, the claim is `checkpoint_signature_malformed` as before. A parent-log-witness checkpoint out of key order still reads as malformed. The TypeScript verification page says: "Not valid: the signature holds, but the checkpoint's claims are not in deterministic CBOR order, as the format requires. checkpointed-local-log (Rust) 0.2.0 and earlier wrote this order. Nothing here shows the content was changed after signing." Pins moved by hand because the code needs the new outcome: checkpointed-local-log go v0.7.0, python 0.13.0 (`bundle` extra `>=0.13.0`), ts 0.7.0 and crate 0.9.0 (both Rust crates). New shared vectors: `eddsa-claims-out-of-order-*` in `checkpoint_outcomes` of `vectors/bundle/strict/`, and `neg-earlier-checkpoint-claims-out-of-order` and `neg-parent-checkpoint-claims-out-of-order` in `vectors/bundle/parent-log-witness/`.
- **Breaking**, verification (Python, Go, TypeScript and Rust): an empty-history Bundle whose `checkpoint` is present but not an object (a string, `null` or an array) now fails graph closure with `checkpoint_authentication_invalid`, as a stated `null` `cose` already did, instead of reading as an absent checkpoint with a history of state `none` (#960). A Bundle with no `checkpoint` member is unchanged. New shared vectors: `empty-records-with-string-checkpoint`, `empty-records-with-null-checkpoint` and `empty-records-with-array-checkpoint` in `vectors/bundle/verifier-batch/`.
- **Breaking**, strict verification (Python, Go, TypeScript and Rust): a `checkpoint.cose` that is present with JSON `null` now fails the strict checkpoint claim as `checkpoint_signature_malformed`, as plain verification already read it, instead of reading as an absent signature (`withheld`, `checkpoint_signature_absent`) (#950). A Bundle with no `cose` member is unchanged. Verdicts that change: a range Bundle was already `INVALID` through its interval and membership claims and stays so with the checkpoint claim now failed; a Bundle whose `completeness.selection` the verifier does not implement was `INCOMPLETE` and is now `INVALID`; a producer selection's per-record membership over a `null` is now `withheld` (`checkpoint_unverified`), or `fail` (`completeness_certificate_invalid`) when its certificate carries a range member without a range, as over any other malformed `cose`; plain verification still reports a bad proof. New shared vectors: `checkpoint-cose-null-unknown-selection` and `checkpoint-cose-null-selected-bad-proof` in `vectors/bundle/strict/`.
- `vectors/bundle/bundles/` publishes the Bundle of each of the 14 cases of `vectors/bundle/vectors.json` as a JSON file, so an implementer no longer builds them from the case descriptions; `test_bundle_vectors.py` fails when a file differs by a byte from the reference builder or gives a result other than the case's `expected` (agent-action-capsule#954). The README's quoted digest of the valid Bundle's countersignatures-omitted JCS form is corrected to the value of its published file (`79e607f4...`); the earlier value did not match the file and no test checked it.
- **Breaking:** plain Evidence Bundle verification (Python, Go, TypeScript and Rust) no longer passes interval coverage or per-record membership over a checkpoint with no signature (`checkpoint.cose` absent) (#910). A claim whose proofs hold is now `withheld` with `checkpoint_unverified`, as it already was in strict mode, for range and producer-selected Bundles alike. A producer selection's interval coverage now also carries `checkpoint_unverified` whenever its checkpoint was not authenticated, and it is then never verified, even when its only failure is a record not yet checkpointed.
- What still fails over such a checkpoint: a proof that does not hold. `checkpoint.cose: null` is not an absent signature but a bad one in plain verification: a range Bundle's two claims fail, and a producer selection's per-record membership fails.
- Callers that move from accept to withheld or refused: Go `bundle.Verified` and TypeScript `bundleVerified` are false for an unsigned Bundle, so a caller that requires the two claims to pass now refuses it. Among them is capsule-cli's `VerifyProducedBundle` (capsule-cli#813); the capsule-viewer gates already refuse such a Bundle (capsule-viewer#1398). A page still draws it, as incomplete (`bundle.Drawable`, `bundleDrawable`; a TypeScript page without Ed25519 still holds a producer selection back), including a range Bundle with a record not yet checkpointed. The Go page entry and the TypeScript page context agree with strict verification on such Bundles (#917).
- The minimum-necessary Bundle vectors now state the checkpoint's `log_id` and the other members its signature covers, so strict verification and a page accept the internal-audit and external-auditor Bundles (#919).
- Conformance cases that lived beside one implementation's tests are now published vector sets (#909): checkpoint outcomes in `vectors/bundle/strict/`, ML-DSA settlement cases in `vectors/settlement/mldsa-cases.json`, and the shared Bundle cases in `vectors/bundle/verifier-batch/`.
- Go `bundle.Verified` and TypeScript `bundleVerified` refuse a failed category coverage form, signature or consistency property themselves, so a TypeScript page without Ed25519 refuses such a Bundle and says why, instead of reporting a per-record membership whose proofs hold as failed (#951).
- Controller Binding v0 adds the `p256` key type (agent-action-capsule#948): a P-256 key identifier is the SEC 1 compressed point as 66 lowercase hexadecimal characters starting `02` or `03`, and the key signs with ECDSA P-256 and SHA-256 over the same signed octets an `ed25519` key signs, `sig` being r || s as 128 lowercase hexadecimal characters with s at most n/2 (low-S; DER and the high-S twin do not verify). A record naming a `p256` key carries a `nonce` of at least 32 lowercase hexadecimal characters, as a `bip340` one does (§9.5). A key in another form is malformed; a key in its form that is not a curve point, and every signature defect, fail `controller_binding_signatures`. The Go, Python, TypeScript and Rust verifiers implement it (Python and TypeScript in plain integer arithmetic; Rust through `p256` 0.13 under `evidence-request`'s `controller-binding` feature), `vectors/controller-binding-v0/` gains 23 cases, every earlier case unchanged, and the provisional key type registry lists `p256`. A P-256 signature over other octets, such as a JWS signing input or a WebAuthn assertion, is not a binding signature: the key holders sign the record itself.
- Evidence Request -04 (`spec/draft-mih-agent-evidence-request-04.md`, unposted) is recast as request and response messages plus an HTTP API, with no new wire protocol. HTTP, A2A and MCP are the normative bindings. The relay mailbox and the peer-to-peer stream `evidence-request/1` move to an informative appendix, with a route example over the Delegated Routing V1 HTTP API, and the reserved registry-query binding is deleted. New sections: the HTTP API (the manifest at `/.well-known/evidence-manifest` with a new `request_url` member and an optional `requester_auth`, a 200 carrying the request's media type as the only reply, problem details that are never refusals, retries answered with the stored reply, optional deferral with 202 and an opaque `Location`, a gateway for a responder without inbound reachability, `no-store` caching), responder keys (accepted sources; a key read from the manifest is self-asserted), and optional requester authentication with HTTP Message Signatures. The wake is defined once and bound to the MCP Events extension. JSON is mandatory and CBOR optional over the normative bindings. IANA Considerations add the `evidence-manifest` well-known URI. The request map (apart from the wire form of its values), the subject forms, the registries' tokens, the history cards and the A2A and MCP message shapes are unchanged. Posted -00 to -03 are untouched.
- Interoperability profile v2 (`spec/interop-profile-v2.md`): new open point P-71 records that ER -04 adopts the manifest path and adds `request_url` and `requester_auth`. The profile still pins ER -02, so `evidence-interop/2` and its vectors are unchanged.
- Evidence Request -04 defines the reply bytes itself, in a new Reply Encoding section: the value encodings, the request digest rule, and the members and signing input of the artifact envelope, the signed refusal and the retention commitment, taken from the interoperability profile with the same signing input, so every existing envelope vector, and every refusal vector that does not sign the profile's `policy_digest`, verifies unchanged. One signature format, Ed25519 over JCS: no format is left to a deployment, and unavailable-window statements are signed as refusals are. CBOR carries the same members. Also: the responder key and the checkpoint key need not be the same, and a history card shows a log's history, not whose log it is; a retention commitment MAY state an answer time (`answers_within`), and an absence on a shorter window is not chargeable; `Retry-After` on 202 and 204 with the SCRAPI retry rule, a stored reply kept at its `Location` for at least 24 hours past the later of storage and the deadline, and one read of the `Location` before an absence is recorded. The manifest drops its `retention` member and adds an optional `answers_within`.
- Interoperability profile v2: new open point P-72 records what ER -04 now defines and what a profile revision that re-pins ER to it replaces; `evidence-interop/2`, its pin and its vectors are unchanged.
- Disclosure bundle -04 (unposted): cites Evidence Request -04, and no longer says that ER leaves the refusal and envelope signature format to the deployment.

## python 0.21.0 — 2026-12-11

Tag `python/v0.21.0`. Everything after `python/v0.20.0`. The Rust crates keep their own changelogs.

### Breaking and verdict changes

- **Breaking**, checkpoints: this release builds on checkpointed-local-log 0.12.0, which refuses more checkpoint statements than earlier releases, so a Bundle that verified before can now fail. Among them: a checkpoint whose claims are not in deterministic CBOR order, as the checkpointed-local-log crate 0.2.0 and earlier signed them, and an `issued_at` that is not an RFC 3339 date-time with upper-case `T` and `Z`. The full list is in the checkpointed-local-log changelog. checkpointed-local-log 0.12.0 does not install on Python 3.9.0 or 3.9.1. A checkpoint with claims out of that order reads `checkpoint_signature_malformed`: **its signature holds; this is the encoding, not a sign of tampering.** A finding of its own follows checkpointed-local-log#299.

- **Breaking**, check 6 (Python, Go, TypeScript): an object in the store counts
  as a chain parent only when its content matches the `capsule_id` it carries.
  One that does not (altered after sealing, or an id with nothing behind it) is
  the new error `chain_parent_invalid`, so a child that verified before can now
  fail, and a `duplicates` child of such a parent is no longer collapsed. A parent
  that matches its id but fails another check still counts. A
  bare id string in the store is accepted as asserted by the caller
  ([#338](https://github.com/action-state-group/agent-action-capsule/issues/338)).

- **Verdict change**, Evidence Bundle strict verification (Python, Go,
  TypeScript; a caller gating on `INVALID` no longer stops these): a well-formed
  empty-history Bundle is `INCOMPLETE`, not `INVALID`; its record, signature,
  coverage and membership claims read `withheld` `no_records`, and the
  TypeScript page says there is no history, with the signed checkpoint time when
  the checkpoint verifies
  ([#925](https://github.com/action-state-group/agent-action-capsule/issues/925)).
  An empty history whose `checkpoint.cose` is `null` stays `INVALID`, and plain verification now reports it as `checkpoint_authentication_invalid` with no history.

- **Breaking:** `REGISTRY.md` no longer registers `standard_history/1` to `/5` or the `adjudicated` predicate, whose definitions moved; `key-continuous-since` no longer lists a Standard History card as a source (edited in place, no new version: the table is not yet a specification).

- Evidence Bundle verification (Python, Go, TypeScript, Rust): a checkpoint no
  key covers (an ML-DSA checkpoint with no key list, or any checkpoint under a
  key list with no key for it, an empty list included) was not checked, so it is
  no longer reported as failed. Strict mode gives `INCOMPLETE` with the
  `checkpoint` claim withheld as `checkpoint_unverified`; plain coverage and
  membership are `withheld` with `checkpoint_unverified`, so a caller that reads
  only the status still does not take them as passed; and a
  `parent-log-witness/v1` block with such a checkpoint is withheld
  ([#907](https://github.com/action-state-group/agent-action-capsule/issues/907)).
  An unsigned checkpoint is reported as before.
  A covering key with a bad signature is still `checkpoint_signature_invalid`,
  and a statement that does not decode is `checkpoint_signature_malformed`.

- A checkpoint swapped in under a key the verifier does not know can therefore
  turn `VALID` into `INCOMPLETE` rather than `INVALID`. A viewer or other
  consumer must not treat anything short of `VALID` as checked.

- Evidence Bundle verification (Python, Go, TypeScript, Rust): under a
  checkpoint no key covers, a Bundle with a completeness certificate whose
  `log_id` and `checkpoint.log_id` are not the same string is `INVALID` with
  `checkpoint_field_mismatch:log_id`, not `INCOMPLETE`
  ([#915](https://github.com/action-state-group/agent-action-capsule/issues/915)).

- Go, Python, TypeScript and spec: an ML-DSA (-49, -50) record whose envelope `kid` no candidate COSE_Key matches (`envelope_key_unresolved`) now grades `unchecked`, a check that could not run, instead of `invalid`, as AAC -07 Key discovery requires ("a failure distinct from an invalid signature") ([#859](https://github.com/action-state-group/agent-action-capsule/issues/859)).
  - It holds only when `key_id` could name that key. A `key_id` of a length its algorithm does not allow, or a value other than `kid` under `kid`'s own hash, stays `invalid`.
  - The message is `producer envelope key not resolved (envelope_key_unresolved): ...` in every language.
  - `envelope_key_mismatch` (a candidate that matches `kid` but has another `kty` or `alg`) stays `invalid`, now worded `producer envelope key error (envelope_key_mismatch): ...`. A signature that fails under the matching key also stays `invalid`.
  - Strict Bundle verification reports `producer_signature_unchecked:<capsule_id>`. The `signatures` claim is withheld, so the verdict is `INCOMPLETE`, or fails (`INVALID`) with `require_signature`. An honest ML-DSA Bundle opened without its producer's keys no longer reads as a forgery.
  - `BuildUnprovenBundle`, `build_unproven_bundle` and `buildUnprovenBundle` now carry such a record (unchecked, never a pass) instead of refusing it. The log-backed producers still refuse an envelope that does not verify under the given keys.
  - The verification page names the key such a record names (`producer_signature_unchecked`) instead of calling the record unsigned ([#860](https://github.com/action-state-group/agent-action-capsule/issues/860)).
  - Bundle -04 gains one sentence separating "no candidate matched" from "does not verify".
  - Vectors: `vectors/pq-mldsa/record/` +7 cases. `vectors/bundle/strict/` +3 cases and +1 record signature, with an optional `options.candidate_keys` and `expect_without_mldsa`.

### Other changes

- Python and TypeScript: the Evidence Bundle producers (`build_evidence_bundle`, `build_unproven_bundle`, `buildEvidenceBundle`, `buildUnprovenBundle`) take caller-supplied ML-DSA candidate COSE_Keys (`candidate_keys` / `candidateKeys`), as the Go and Rust producers do. When a producer takes a record from a store, it sets an ML-DSA record's `key_id` from the envelope's `kid`. Ed25519 records are unchanged. ([#841](https://github.com/action-state-group/agent-action-capsule/issues/841))

- CI: the ERC-8183 adapter, Nostr mailbox and evidence commitment carrier drift checks now run in
  `vectors.yml`, and their three workflows are removed (agent-action-capsule#848). CI only; no change
  to the package.

- Python: the `bundle` extra now needs `checkpointed-local-log>=0.12.0`
  (was `>=0.9.0`). The verifier asks it why a checkpoint did not verify, which
  earlier releases cannot say: with 0.11.0, 36 of the strict-vector and
  checkpoint cases fail, and with 0.9.0 or 0.10.0 the checkpoint cases do not
  run.

- `spec/adapters/erc-8183-v0.md` takes the `contract_ref` and report rules from `evidence-result-v0.md` §1 and `schemas/judge/evaluation-report-v1.json`; the company judge spec is only its informative pointer (#853).

- Specs outside the AAIF proposal moved to the company spec home (agent-action-capsule#853): `contract-report-v1`, `deal-reconcile-contract-v0`, `evidence-plan-ir-v0`, `history-frame-v0`, `inference-service-history-profile-v0`, `judgment-extension-v1`, `personal-agent-history-outcome-v0`, `standard-history-v0`, `verification-display-v0` and `spec/check-verification-display-terms.py` are no longer here, and the two `presentation-*` pointer stubs are deleted (the presentation contract is capsule-viewer's). Their vector sets moved with them: `judgment`, `deal-reconcile-v0`, `evidence-dataset`, `viewer-core-text`, `history-frame-v0`, `standard-history-v0`, `standard-history-reader`, `card-registration-v0`, `personal-history-outcome-v0` and the six `inference-service-history-*` sets, with the tests and generators that only run them. The Go, Python, Rust and TypeScript library code stays. `evidence-result-v0` now states its `tier` values and its `contract_ref` rule itself; `REGISTRY.md` entries that point at a moved spec say so. `scripts/check_moved_to_company.py` keeps the moved paths out. Following Steven's ruling on #862, `judge-record-family-v1`, `vectors/judge`, their tooling and the four judge schemas no donated check reads moved too; `evidence-result-v0` section 4.6 now defines the `close/v1`, `calibration-summary/v1` and `x-evidence-links` parts it reads. `shelf-forms-v0` stays.

- `shelf-forms-v0` stands on its own (agent-action-capsule#865): its text is normative for the shelf forms, and the evidencebook library is named only as a reference implementation whose citations are informative. Sentences that described the library's behavior now state the document's own rule or leave the question open. Where the text and the reference implementation disagreed, the text now says what the implementation does: a stamp proof covers records once the counted prefix reaches the book checkpoint's number of entries (not its MMR size), offers are dropped to meet the sender's bounds before the total ones, and the stamp proof check of the fact's form checks members and types, not §3.2's value rules. Section 5.3 states the root and inclusion check it used to take from CLL's Go module; a new open point SF-10 records that the checkpoint statement form is CLL Go v0.4.0's, which departs from the CLL drafts. Section 3.6 fixes the order of facts with the same `book_id` (by `log_id`), and section 1 defines "book fact" and the journal. The nouns "book fact" and "shelf" and every wire name stay.

- Python Evidence Bundle verification and building take the caller's checkpoint keys, so a Bundle whose log signs checkpoints with ML-DSA-65 or ML-DSA-87 can be verified: `verify_bundle` and `build_evidence_bundle` accept `checkpoint_keys`, `ComposedOptions` and `verify_parent_log_witness` take them too (`cll.checkpoint.sigprofile.TrustedKey`; needs `checkpointed-local-log>=0.12.0`). Without them an Ed25519 checkpoint still verifies under its own key, subject to the new checkpoint refusals and verdicts above; with them a Bundle checkpoint verifies only under a listed key for its log, while a carried History's anchor checkpoint stays Ed25519 as its profile fixes (#883).

- Release workflows: the Python and TypeScript publishers check out the triggering event's full tag ref
  and SHA, and Release · Tag dispatches them on `refs/tags/<tag>`, so a branch named like a release tag
  cannot be built or published in its place (agent-action-capsule#884).

- Evidence Request signing refuses a signer whose key identifier or signature is not in the Ed25519 form every evidence-interop verifier reads, so an ML-DSA key now fails at signing time instead of producing a reply that never verifies: Python `sign_refusal`, `sign_envelope` and `answer()` raise `ValueError`; Go `Refusal.Sign`, `SignUnder` and `Envelope.Sign` return `ErrInvalid` (#889).

- **The settlement check verifies ML-DSA legs** (#911), an extension beyond
  AAC -06, which has Ed25519 only; the next revision of the AAC draft defines
  it. Go
  `settlement.VerifyWithKeys(in, candidates)`, Python
  `verify_settlements(..., keys=...)`, TypeScript
  `verifySettlements(capsules, { keys })` and Rust
  `verify_settlements_with_keys` take candidate keys for ML-DSA-65 and
  ML-DSA-87 legs; Ed25519 legs need none and read as before. The report's
  `keys` and the key policy name an ML-DSA key by its SHA-256 COSE Key
  Thumbprint (for ML-DSA-87 the policy may use the SHA-384 one). An ML-DSA leg
  no candidate covers is now `envelope_key_unresolved` instead of
  `envelope_invalid`; where Python or TypeScript cannot check ML-DSA at all it
  is `envelope_unchecked`. Neither counts toward a payment.

- UCP evidence_link design note and extension schema description: `config.record_kids` may name
  an ML-DSA key, published in the profile's `keys[]` as an RFC 9964 public JWK (`kty` `AKP`,
  `alg` `ML-DSA-65` or `ML-DSA-87`), as well as an Ed25519 key. This changes the note and the
  schema description only. A verifier that implements Ed25519 alone, the example checker
  included, does not attribute an ML-DSA record and may reject a profile that names an ML-DSA
  key, so a merchant lists one only once its readers support it
  ([#922](https://github.com/action-state-group/agent-action-capsule/issues/922)).

- Per-record membership findings are the same on every run and in every
  language when two records claim one `seq`: records order, then membership ids
  that name no record
  ([#399](https://github.com/action-state-group/agent-action-capsule/issues/399)).

- `schemas/judge/evaluation-report-v1.json`: the descriptions now match the schema. A report carries one `judge_pin` for all cases and each case carries `method`; there is no per-case `basis`. No constraint changed.

## ts 0.19.0 — 2026-12-11

Tag `ts/v0.19.0`. Everything after `ts/v0.18.0`. The Rust crates keep their own changelogs.

### Breaking and verdict changes

- **Breaking**, checkpoints: this release builds on checkpointed-local-log 0.6.0 (`@action-state-group/cll`, the exact peer pin), which refuses more checkpoint statements than earlier releases, so a Bundle that verified before can now fail. Among them: a protected header not in its shortest encoding, which was accepted when no key list was given; a `log_size` of 2^50 or more; and a content type, `iss` or `sub` that matched only because a leading byte order mark was dropped. The full list is in the checkpointed-local-log changelog. It also accepts some statements it refused: with no key list an Ed25519 checkpoint under `alg` -19, an unknown claim such as `iat`, an otherwise permitted protected header label that `crit` does not name, a supported `crit` list, and a `cadence` of 0 or an invalid one. A checkpoint whose claims are not in deterministic CBOR order, as the checkpointed-local-log crate 0.2.0 and earlier signed them, is refused as `checkpoint_signature_malformed`: **its signature holds; this is the encoding, not a sign of tampering.** A finding of its own follows checkpointed-local-log#299.
- **Breaking**: `@action-state-group/cll` 0.6.0 no longer installs the storage drivers. A project that imports one of its stores installs that store's driver itself (`pg`, `mysql2`, `better-sqlite3` or `fs-ext`).

- **Breaking**, check 6 (Python, Go, TypeScript): an object in the store counts
  as a chain parent only when its content matches the `capsule_id` it carries.
  One that does not (altered after sealing, or an id with nothing behind it) is
  the new error `chain_parent_invalid`, so a child that verified before can now
  fail, and a `duplicates` child of such a parent is no longer collapsed. A parent
  that matches its id but fails another check still counts. A
  bare id string in the store is accepted as asserted by the caller
  ([#338](https://github.com/action-state-group/agent-action-capsule/issues/338)).

- **Verdict change**, Evidence Bundle strict verification (Python, Go,
  TypeScript; a caller gating on `INVALID` no longer stops these): a well-formed
  empty-history Bundle is `INCOMPLETE`, not `INVALID`; its record, signature,
  coverage and membership claims read `withheld` `no_records`, and the
  TypeScript page says there is no history, with the signed checkpoint time when
  the checkpoint verifies
  ([#925](https://github.com/action-state-group/agent-action-capsule/issues/925)).
  An empty history whose `checkpoint.cose` is `null` stays `INVALID`, and plain verification now reports it as `checkpoint_authentication_invalid` with no history.

- **Verdict change**, Evidence Bundle page (Go, TypeScript): a refused Bundle no longer lists
  per-record membership as failed when its proofs hold. A TypeScript runtime
  with no Ed25519 reads a record bound to no log position as incomplete, not
  failed, where it read failed before
  ([#917](https://github.com/action-state-group/agent-action-capsule/issues/917)).

- **Breaking:** `REGISTRY.md` no longer registers `standard_history/1` to `/5` or the `adjudicated` predicate, whose definitions moved; `key-continuous-since` no longer lists a Standard History card as a source (edited in place, no new version: the table is not yet a specification).

- Evidence Bundle verification (Python, Go, TypeScript, Rust): a checkpoint no
  key covers (an ML-DSA checkpoint with no key list, or any checkpoint under a
  key list with no key for it, an empty list included) was not checked, so it is
  no longer reported as failed. Strict mode gives `INCOMPLETE` with the
  `checkpoint` claim withheld as `checkpoint_unverified`; plain coverage and
  membership are `withheld` with `checkpoint_unverified`, so a caller that reads
  only the status still does not take them as passed; and a
  `parent-log-witness/v1` block with such a checkpoint is withheld
  ([#907](https://github.com/action-state-group/agent-action-capsule/issues/907)).
  An unsigned checkpoint is reported as before.
  A covering key with a bad signature is still `checkpoint_signature_invalid`,
  and a statement that does not decode is `checkpoint_signature_malformed`.

- A checkpoint swapped in under a key the verifier does not know can therefore
  turn `VALID` into `INCOMPLETE` rather than `INVALID`. A viewer or other
  consumer must not treat anything short of `VALID` as checked.

- Evidence Bundle page gate (TypeScript `bundleVerified` and `bundleDrawable`,
  Go `bundle.Verified` and `bundle.Drawable`): false for every Bundle whose
  strict verdict is `INVALID` (one exception, in the next entry), including a failure only the strict checks make
  (a producer signature, the signed checkpoint, a witness receipt, the
  parent-log witness, a category coverage property). Such a page now refuses the
  records instead of drawing them under a failed banner, and says which checks
  failed (`strict.refusals`, Go `StrictFailures`)
  ([#913](https://github.com/action-state-group/agent-action-capsule/issues/913)).

- One exception: when nothing failed but records that claim no log position (not
  yet checkpointed), the Bundle is still accepted and drawn, and its banner now
  reads incomplete instead of failed, with per-record membership listed as not
  checked.

- Evidence Bundle verification (Python, Go, TypeScript, Rust): under a
  checkpoint no key covers, a Bundle with a completeness certificate whose
  `log_id` and `checkpoint.log_id` are not the same string is `INVALID` with
  `checkpoint_field_mismatch:log_id`, not `INCOMPLETE`
  ([#915](https://github.com/action-state-group/agent-action-capsule/issues/915)).

- Go, Python, TypeScript and spec: an ML-DSA (-49, -50) record whose envelope `kid` no candidate COSE_Key matches (`envelope_key_unresolved`) now grades `unchecked`, a check that could not run, instead of `invalid`, as AAC -07 Key discovery requires ("a failure distinct from an invalid signature") ([#859](https://github.com/action-state-group/agent-action-capsule/issues/859)).
  - It holds only when `key_id` could name that key. A `key_id` of a length its algorithm does not allow, or a value other than `kid` under `kid`'s own hash, stays `invalid`.
  - The message is `producer envelope key not resolved (envelope_key_unresolved): ...` in every language.
  - `envelope_key_mismatch` (a candidate that matches `kid` but has another `kty` or `alg`) stays `invalid`, now worded `producer envelope key error (envelope_key_mismatch): ...`. A signature that fails under the matching key also stays `invalid`.
  - Strict Bundle verification reports `producer_signature_unchecked:<capsule_id>`. The `signatures` claim is withheld, so the verdict is `INCOMPLETE`, or fails (`INVALID`) with `require_signature`. An honest ML-DSA Bundle opened without its producer's keys no longer reads as a forgery.
  - `BuildUnprovenBundle`, `build_unproven_bundle` and `buildUnprovenBundle` now carry such a record (unchecked, never a pass) instead of refusing it. The log-backed producers still refuse an envelope that does not verify under the given keys.
  - The verification page names the key such a record names (`producer_signature_unchecked`) instead of calling the record unsigned ([#860](https://github.com/action-state-group/agent-action-capsule/issues/860)).
  - Bundle -04 gains one sentence separating "no candidate matched" from "does not verify".
  - Vectors: `vectors/pq-mldsa/record/` +7 cases. `vectors/bundle/strict/` +3 cases and +1 record signature, with an optional `options.candidate_keys` and `expect_without_mldsa`.

### Other changes

- TypeScript: `VERIFICATION_BANNER_LINES.witnessCheckedByVerifier`, "A witness
  vouched for this log; your verifier checked it, not this page". The library
  never selects it: a host shows it on an owner's page whose own verifier
  checked the witness answer, never on a visitor's page or copy.

- `spec/adapters/erc-8183-v0.md` takes the `contract_ref` and report rules from `evidence-result-v0.md` §1 and `schemas/judge/evaluation-report-v1.json`; the company judge spec is only its informative pointer (#853).

- Specs outside the AAIF proposal moved to the company spec home (agent-action-capsule#853): `contract-report-v1`, `deal-reconcile-contract-v0`, `evidence-plan-ir-v0`, `history-frame-v0`, `inference-service-history-profile-v0`, `judgment-extension-v1`, `personal-agent-history-outcome-v0`, `standard-history-v0`, `verification-display-v0` and `spec/check-verification-display-terms.py` are no longer here, and the two `presentation-*` pointer stubs are deleted (the presentation contract is capsule-viewer's). Their vector sets moved with them: `judgment`, `deal-reconcile-v0`, `evidence-dataset`, `viewer-core-text`, `history-frame-v0`, `standard-history-v0`, `standard-history-reader`, `card-registration-v0`, `personal-history-outcome-v0` and the six `inference-service-history-*` sets, with the tests and generators that only run them. The Go, Python, Rust and TypeScript library code stays. `evidence-result-v0` now states its `tier` values and its `contract_ref` rule itself; `REGISTRY.md` entries that point at a moved spec say so. `scripts/check_moved_to_company.py` keeps the moved paths out. Following Steven's ruling on #862, `judge-record-family-v1`, `vectors/judge`, their tooling and the four judge schemas no donated check reads moved too; `evidence-result-v0` section 4.6 now defines the `close/v1`, `calibration-summary/v1` and `x-evidence-links` parts it reads. `shelf-forms-v0` stays.

- TypeScript: the package root and `/bundle` now load without the optional peer `@action-state-group/cll`
  (agent-action-capsule#856). A plain `npm i` failed with `ERR_MODULE_NOT_FOUND` on the root import
  because four modules imported cll at top level. cll is now loaded on first use. Without it, a
  Bundle with no checkpoint verifies as before, a Bundle with a checkpoint and a well-formed completeness certificate fails closed (interval coverage and per-record membership alike, plain or strict)
  as `completeness_verifier_unavailable` (never a pass, never `completeness_certificate_invalid`), a
  producer-selected membership is withheld as `membership_verifier_unavailable`, and
  `buildEvidenceBundle`, `proofSourceFromCll`, `verifyRetainedHead` and `verifyParentLogWitness`
  throw an error naming `@action-state-group/cll`: a `CllUnavailableError` (new, exported from the root and `/bundle`), except `buildEvidenceBundle`, which keeps its `BundleBuildError`. `check-package.mjs` now imports the packed root
  and `/bundle` with no cll installed.

- `shelf-forms-v0` stands on its own (agent-action-capsule#865): its text is normative for the shelf forms, and the evidencebook library is named only as a reference implementation whose citations are informative. Sentences that described the library's behavior now state the document's own rule or leave the question open. Where the text and the reference implementation disagreed, the text now says what the implementation does: a stamp proof covers records once the counted prefix reaches the book checkpoint's number of entries (not its MMR size), offers are dropped to meet the sender's bounds before the total ones, and the stamp proof check of the fact's form checks members and types, not §3.2's value rules. Section 5.3 states the root and inclusion check it used to take from CLL's Go module; a new open point SF-10 records that the checkpoint statement form is CLL Go v0.4.0's, which departs from the CLL drafts. Section 3.6 fixes the order of facts with the same `book_id` (by `log_id`), and section 1 defines "book fact" and the journal. The nouns "book fact" and "shelf" and every wire name stay.

- Release workflows: the Python and TypeScript publishers check out the triggering event's full tag ref
  and SHA, and Release · Tag dispatches them on `refs/tags/<tag>`, so a branch named like a release tag
  cannot be built or published in its place (agent-action-capsule#884).

- The Go, TypeScript and Rust Evidence Bundle verifiers and builders take the caller's checkpoint keys, as Python does, so a Bundle whose log signs checkpoints with ML-DSA-65 or ML-DSA-87 can be verified: Go `CheckpointKeys` on `Options` and `BuildOptions`, TypeScript `checkpointKeys`, Rust the `_with_checkpoint_keys` entry points. With keys a checkpoint verifies only under a listed key for its log. The TypeScript browser build takes Ed25519 keys and the empty list. These need checkpointed-local-log Go 0.6.0, TypeScript 0.6.0 (the exact peer pin; upgrade it with this package) and crate 0.8.0: a Rust caller that passes its own CLL backend to `proof_source_from_cll` must move to 0.8.0 too, and Rust callers see `bundle::TrustedKey` (#890).

- Without keys, the CLL upgrade also changes results in Go, TypeScript and Rust: a same-size checkpoint with equal commitments and no consistency proof now verifies (CLL -02 check 7), where Go and TypeScript 0.4.0 refused it; in Rust, crate 0.6.0 and 0.6.1 refused it, and 0.6.2 and later already accept it.

- TypeScript: `buildVerifiedBundleContext` takes `candidateKeys`, the caller's ML-DSA-65 and ML-DSA-87 public keys, as `verifyBundle` does, so a context can report an ML-DSA record's signature as `authored` instead of at best `unchecked` ([#901](https://github.com/action-state-group/agent-action-capsule/issues/901)).

- TypeScript: `buildVerifiedBundleContext` takes `checkpointKeys`, the keys the caller trusts to sign checkpoints, as `verifyBundle` does, so a context can verify a checkpoint signed with ML-DSA-65 or ML-DSA-87. As in `verifyBundle`, once the option is given, even empty, every checkpoint verifies only under a key trusted for its log. The browser build takes Ed25519 keys and the empty list ([#902](https://github.com/action-state-group/agent-action-capsule/issues/902)).

- Pages: `bundleVerified` (TypeScript) and `Verified` (Go) stay false for such a
  checkpoint. The new `bundleDrawable` and `Drawable` say whether a page may show
  the records: also when nothing failed and the only shortfall is a checkpoint
  that was not checked, unsigned or uncovered. The TypeScript banner shows such a
  Bundle as incomplete, including an unsigned producer selection, which it
  refused before, and its record rows have the new status
  `checkpoint_not_checked` instead of `checkpointed`. Decide whether to rely on a
  Bundle with `bundleVerified`, `Verified` or the strict verdict, never with
  these.

- TypeScript: the browser build accepts `checkpointKeys` (Ed25519 keys and the
  empty list) when its `@action-state-group/cll` can say why a checkpoint did not
  verify.

- **The settlement check verifies ML-DSA legs** (#911), an extension beyond
  AAC -06, which has Ed25519 only; the next revision of the AAC draft defines
  it. Go
  `settlement.VerifyWithKeys(in, candidates)`, Python
  `verify_settlements(..., keys=...)`, TypeScript
  `verifySettlements(capsules, { keys })` and Rust
  `verify_settlements_with_keys` take candidate keys for ML-DSA-65 and
  ML-DSA-87 legs; Ed25519 legs need none and read as before. The report's
  `keys` and the key policy name an ML-DSA key by its SHA-256 COSE Key
  Thumbprint (for ML-DSA-87 the policy may use the SHA-384 one). An ML-DSA leg
  no candidate covers is now `envelope_key_unresolved` instead of
  `envelope_invalid`; where Python or TypeScript cannot check ML-DSA at all it
  is `envelope_unchecked`. Neither counts toward a payment.

- UCP evidence_link design note and extension schema description: `config.record_kids` may name
  an ML-DSA key, published in the profile's `keys[]` as an RFC 9964 public JWK (`kty` `AKP`,
  `alg` `ML-DSA-65` or `ML-DSA-87`), as well as an Ed25519 key. This changes the note and the
  schema description only. A verifier that implements Ed25519 alone, the example checker
  included, does not attribute an ML-DSA record and may reject a profile that names an ML-DSA
  key, so a merchant lists one only once its readers support it
  ([#922](https://github.com/action-state-group/agent-action-capsule/issues/922)).

- TypeScript: the new `bundleProducerKeys` returns the declared producer key and
  every Ed25519 key whose signature verifies on a record of the Bundle; classify
  countersignatures with it, so such a key never reads as independent, with or
  without `producer-key/v1`. Nothing changes for a caller until it uses this
  function (capsule-viewer:
  [capsule-viewer#1418](https://github.com/action-state-group/capsule-viewer/issues/1418))
  ([#791](https://github.com/action-state-group/agent-action-capsule/issues/791)).

- TypeScript result root: a calibration claim whose cited records break
  Evidence Result v0 section 4.1 fails (`failedOn: "calibration"`)
  ([#747](https://github.com/action-state-group/agent-action-capsule/issues/747)).

- Per-record membership findings are the same on every run and in every
  language when two records claim one `seq`: records order, then membership ids
  that name no record
  ([#399](https://github.com/action-state-group/agent-action-capsule/issues/399)).

- Go `evidenceresult.RootOf` and the TypeScript Result-root gate read an absent
  `disclosures` member as empty
  ([#788](https://github.com/action-state-group/agent-action-capsule/issues/788)).

- TypeScript `buildDisclosureEnvelope` returns copies of the Capsule and the
  preimages it checked, so a caller changing them during the check cannot change
  the envelope
  ([#795](https://github.com/action-state-group/agent-action-capsule/issues/795)).
  The policy builder now refuses a selected member backed by a getter instead of
  calling it.

- TypeScript outcome report: a plain cited Capsule's own disclosed conversation
  is shown
  ([#780](https://github.com/action-state-group/agent-action-capsule/issues/780)),
  and a conversation is dated by the first of its claims that states a day
  ([#775](https://github.com/action-state-group/agent-action-capsule/issues/775)).

- `schemas/judge/evaluation-report-v1.json`: the descriptions now match the schema. A report carries one `judge_pin` for all cases and each case carries `method`; there is no per-case `basis`. No constraint changed.

- TypeScript: a per-record `disclosures` entry that is not an object is no longer read as withheld, so it can fail a calibration claim.

## go 0.28.0 — 2026-12-11

Tag `go/v0.28.0`. Everything after `go/v0.27.0`. The Rust crates keep their own changelogs.

### Breaking and verdict changes

- **Breaking**, checkpoints: this release builds on checkpointed-local-log Go v0.6.0, which refuses more checkpoint statements than earlier releases, so a Bundle that verified before can now fail. Among them: a protected header not in its shortest encoding, which was accepted when no key list was given; an `issued_at` with a comma fraction, a one-digit hour or an offset such as `+24:00`; and a `log_size` of 2^50 or more. The full list is in the checkpointed-local-log changelog. It also accepts some statements it refused: with no key list an Ed25519 checkpoint under `alg` -19, an unknown claim such as `iat`, an otherwise permitted protected header label that `crit` does not name, a supported `crit` list, and a `cadence` of 0 or an invalid one. A checkpoint whose claims are not in deterministic CBOR order, as the checkpointed-local-log crate 0.2.0 and earlier signed them, is refused as `checkpoint_signature_malformed`: **its signature holds; this is the encoding, not a sign of tampering.** A finding of its own follows checkpointed-local-log#299.

- **Breaking**, check 6 (Python, Go, TypeScript): an object in the store counts
  as a chain parent only when its content matches the `capsule_id` it carries.
  One that does not (altered after sealing, or an id with nothing behind it) is
  the new error `chain_parent_invalid`, so a child that verified before can now
  fail, and a `duplicates` child of such a parent is no longer collapsed. A parent
  that matches its id but fails another check still counts. A
  bare id string in the store is accepted as asserted by the caller
  ([#338](https://github.com/action-state-group/agent-action-capsule/issues/338)).

- **Breaking**, Go `inferencehistory`: `artifact_form`, `units`, `labels`,
  `period_alignment` and `period_floor` now cover `verdict_counts`, so Go can
  now fail files it used to pass
  ([#723](https://github.com/action-state-group/agent-action-capsule/issues/723)).

- **Verdict change**, Evidence Bundle strict verification (Python, Go,
  TypeScript; a caller gating on `INVALID` no longer stops these): a well-formed
  empty-history Bundle is `INCOMPLETE`, not `INVALID`; its record, signature,
  coverage and membership claims read `withheld` `no_records`, and the
  TypeScript page says there is no history, with the signed checkpoint time when
  the checkpoint verifies
  ([#925](https://github.com/action-state-group/agent-action-capsule/issues/925)).
  An empty history whose `checkpoint.cose` is `null` stays `INVALID`, and plain verification now reports it as `checkpoint_authentication_invalid` with no history.

- **Verdict change**, Evidence Bundle page (Go, TypeScript): a refused Bundle no longer lists
  per-record membership as failed when its proofs hold. A TypeScript runtime
  with no Ed25519 reads a record bound to no log position as incomplete, not
  failed, where it read failed before
  ([#917](https://github.com/action-state-group/agent-action-capsule/issues/917)).

- **Breaking:** `REGISTRY.md` no longer registers `standard_history/1` to `/5` or the `adjudicated` predicate, whose definitions moved; `key-continuous-since` no longer lists a Standard History card as a source (edited in place, no new version: the table is not yet a specification).

- Evidence Bundle verification (Python, Go, TypeScript, Rust): a checkpoint no
  key covers (an ML-DSA checkpoint with no key list, or any checkpoint under a
  key list with no key for it, an empty list included) was not checked, so it is
  no longer reported as failed. Strict mode gives `INCOMPLETE` with the
  `checkpoint` claim withheld as `checkpoint_unverified`; plain coverage and
  membership are `withheld` with `checkpoint_unverified`, so a caller that reads
  only the status still does not take them as passed; and a
  `parent-log-witness/v1` block with such a checkpoint is withheld
  ([#907](https://github.com/action-state-group/agent-action-capsule/issues/907)).
  An unsigned checkpoint is reported as before.
  A covering key with a bad signature is still `checkpoint_signature_invalid`,
  and a statement that does not decode is `checkpoint_signature_malformed`.

- A checkpoint swapped in under a key the verifier does not know can therefore
  turn `VALID` into `INCOMPLETE` rather than `INVALID`. A viewer or other
  consumer must not treat anything short of `VALID` as checked.

- Evidence Bundle page gate (TypeScript `bundleVerified` and `bundleDrawable`,
  Go `bundle.Verified` and `bundle.Drawable`): false for every Bundle whose
  strict verdict is `INVALID` (one exception, in the next entry), including a failure only the strict checks make
  (a producer signature, the signed checkpoint, a witness receipt, the
  parent-log witness, a category coverage property). Such a page now refuses the
  records instead of drawing them under a failed banner, and says which checks
  failed (`strict.refusals`, Go `StrictFailures`)
  ([#913](https://github.com/action-state-group/agent-action-capsule/issues/913)).

- One exception: when nothing failed but records that claim no log position (not
  yet checkpointed), the Bundle is still accepted and drawn, and its banner now
  reads incomplete instead of failed, with per-record membership listed as not
  checked.

- Evidence Bundle verification (Python, Go, TypeScript, Rust): under a
  checkpoint no key covers, a Bundle with a completeness certificate whose
  `log_id` and `checkpoint.log_id` are not the same string is `INVALID` with
  `checkpoint_field_mismatch:log_id`, not `INCOMPLETE`
  ([#915](https://github.com/action-state-group/agent-action-capsule/issues/915)).

- Go, Python, TypeScript and spec: an ML-DSA (-49, -50) record whose envelope `kid` no candidate COSE_Key matches (`envelope_key_unresolved`) now grades `unchecked`, a check that could not run, instead of `invalid`, as AAC -07 Key discovery requires ("a failure distinct from an invalid signature") ([#859](https://github.com/action-state-group/agent-action-capsule/issues/859)).
  - It holds only when `key_id` could name that key. A `key_id` of a length its algorithm does not allow, or a value other than `kid` under `kid`'s own hash, stays `invalid`.
  - The message is `producer envelope key not resolved (envelope_key_unresolved): ...` in every language.
  - `envelope_key_mismatch` (a candidate that matches `kid` but has another `kty` or `alg`) stays `invalid`, now worded `producer envelope key error (envelope_key_mismatch): ...`. A signature that fails under the matching key also stays `invalid`.
  - Strict Bundle verification reports `producer_signature_unchecked:<capsule_id>`. The `signatures` claim is withheld, so the verdict is `INCOMPLETE`, or fails (`INVALID`) with `require_signature`. An honest ML-DSA Bundle opened without its producer's keys no longer reads as a forgery.
  - Go gains `envelope.Unchecked`, a new value of the record grade: a caller that handles every grade sees one more. `cross_language signature` exits 4 for it.
  - `BuildUnprovenBundle`, `build_unproven_bundle` and `buildUnprovenBundle` now carry such a record (unchecked, never a pass) instead of refusing it. The log-backed producers still refuse an envelope that does not verify under the given keys.
  - The verification page names the key such a record names (`producer_signature_unchecked`) instead of calling the record unsigned ([#860](https://github.com/action-state-group/agent-action-capsule/issues/860)).
  - Bundle -04 gains one sentence separating "no candidate matched" from "does not verify".
  - Vectors: `vectors/pq-mldsa/record/` +7 cases. `vectors/bundle/strict/` +3 cases and +1 record signature, with an optional `options.candidate_keys` and `expect_without_mldsa`.

### Other changes

- CI: the ERC-8183 adapter, Nostr mailbox and evidence commitment carrier drift checks now run in
  `vectors.yml`, and their three workflows are removed (agent-action-capsule#848). CI only; no change
  to the package.

- `spec/adapters/erc-8183-v0.md` takes the `contract_ref` and report rules from `evidence-result-v0.md` §1 and `schemas/judge/evaluation-report-v1.json`; the company judge spec is only its informative pointer (#853).

- Specs outside the AAIF proposal moved to the company spec home (agent-action-capsule#853): `contract-report-v1`, `deal-reconcile-contract-v0`, `evidence-plan-ir-v0`, `history-frame-v0`, `inference-service-history-profile-v0`, `judgment-extension-v1`, `personal-agent-history-outcome-v0`, `standard-history-v0`, `verification-display-v0` and `spec/check-verification-display-terms.py` are no longer here, and the two `presentation-*` pointer stubs are deleted (the presentation contract is capsule-viewer's). Their vector sets moved with them: `judgment`, `deal-reconcile-v0`, `evidence-dataset`, `viewer-core-text`, `history-frame-v0`, `standard-history-v0`, `standard-history-reader`, `card-registration-v0`, `personal-history-outcome-v0` and the six `inference-service-history-*` sets, with the tests and generators that only run them. The Go, Python, Rust and TypeScript library code stays. `evidence-result-v0` now states its `tier` values and its `contract_ref` rule itself; `REGISTRY.md` entries that point at a moved spec say so. `scripts/check_moved_to_company.py` keeps the moved paths out. Following Steven's ruling on #862, `judge-record-family-v1`, `vectors/judge`, their tooling and the four judge schemas no donated check reads moved too; `evidence-result-v0` section 4.6 now defines the `close/v1`, `calibration-summary/v1` and `x-evidence-links` parts it reads. `shelf-forms-v0` stays.

- `shelf-forms-v0` stands on its own (agent-action-capsule#865): its text is normative for the shelf forms, and the evidencebook library is named only as a reference implementation whose citations are informative. Sentences that described the library's behavior now state the document's own rule or leave the question open. Where the text and the reference implementation disagreed, the text now says what the implementation does: a stamp proof covers records once the counted prefix reaches the book checkpoint's number of entries (not its MMR size), offers are dropped to meet the sender's bounds before the total ones, and the stamp proof check of the fact's form checks members and types, not §3.2's value rules. Section 5.3 states the root and inclusion check it used to take from CLL's Go module; a new open point SF-10 records that the checkpoint statement form is CLL Go v0.4.0's, which departs from the CLL drafts. Section 3.6 fixes the order of facts with the same `book_id` (by `log_id`), and section 1 defines "book fact" and the journal. The nouns "book fact" and "shelf" and every wire name stay.

- Evidence Request signing refuses a signer whose key identifier or signature is not in the Ed25519 form every evidence-interop verifier reads, so an ML-DSA key now fails at signing time instead of producing a reply that never verifies: Python `sign_refusal`, `sign_envelope` and `answer()` raise `ValueError`; Go `Refusal.Sign`, `SignUnder` and `Envelope.Sign` return `ErrInvalid` (#889).

- The Go, TypeScript and Rust Evidence Bundle verifiers and builders take the caller's checkpoint keys, as Python does, so a Bundle whose log signs checkpoints with ML-DSA-65 or ML-DSA-87 can be verified: Go `CheckpointKeys` on `Options` and `BuildOptions`, TypeScript `checkpointKeys`, Rust the `_with_checkpoint_keys` entry points. With keys a checkpoint verifies only under a listed key for its log. The TypeScript browser build takes Ed25519 keys and the empty list. These need checkpointed-local-log Go 0.6.0, TypeScript 0.6.0 (the exact peer pin; upgrade it with this package) and crate 0.8.0: a Rust caller that passes its own CLL backend to `proof_source_from_cll` must move to 0.8.0 too, and Rust callers see `bundle::TrustedKey` (#890).

- Without keys, the CLL upgrade also changes results in Go, TypeScript and Rust: a same-size checkpoint with equal commitments and no consistency proof now verifies (CLL -02 check 7), where Go and TypeScript 0.4.0 refused it; in Rust, crate 0.6.0 and 0.6.1 refused it, and 0.6.2 and later already accept it.

- Go: `bundle.VerifyBundleForPageWithOptions` verifies a page under caller `Options`, such as `CheckpointKeys` and the ML-DSA `CandidateKeys` the TypeScript context takes; `VerifyBundleForPage` keeps its signature ([#903](https://github.com/action-state-group/agent-action-capsule/issues/903)).

- Pages: `bundleVerified` (TypeScript) and `Verified` (Go) stay false for such a
  checkpoint. The new `bundleDrawable` and `Drawable` say whether a page may show
  the records: also when nothing failed and the only shortfall is a checkpoint
  that was not checked, unsigned or uncovered. The TypeScript banner shows such a
  Bundle as incomplete, including an unsigned producer selection, which it
  refused before, and its record rows have the new status
  `checkpoint_not_checked` instead of `checkpointed`. Decide whether to rely on a
  Bundle with `bundleVerified`, `Verified` or the strict verdict, never with
  these.

- **The settlement check verifies ML-DSA legs** (#911), an extension beyond
  AAC -06, which has Ed25519 only; the next revision of the AAC draft defines
  it. Go
  `settlement.VerifyWithKeys(in, candidates)`, Python
  `verify_settlements(..., keys=...)`, TypeScript
  `verifySettlements(capsules, { keys })` and Rust
  `verify_settlements_with_keys` take candidate keys for ML-DSA-65 and
  ML-DSA-87 legs; Ed25519 legs need none and read as before. The report's
  `keys` and the key policy name an ML-DSA key by its SHA-256 COSE Key
  Thumbprint (for ML-DSA-87 the policy may use the SHA-384 one). An ML-DSA leg
  no candidate covers is now `envelope_key_unresolved` instead of
  `envelope_invalid`; where Python or TypeScript cannot check ML-DSA at all it
  is `envelope_unchecked`. Neither counts toward a payment.

- UCP evidence_link design note and extension schema description: `config.record_kids` may name
  an ML-DSA key, published in the profile's `keys[]` as an RFC 9964 public JWK (`kty` `AKP`,
  `alg` `ML-DSA-65` or `ML-DSA-87`), as well as an Ed25519 key. This changes the note and the
  schema description only. A verifier that implements Ed25519 alone, the example checker
  included, does not attribute an ML-DSA record and may reject a profile that names an ML-DSA
  key, so a merchant lists one only once its readers support it
  ([#922](https://github.com/action-state-group/agent-action-capsule/issues/922)).

- Per-record membership findings are the same on every run and in every
  language when two records claim one `seq`: records order, then membership ids
  that name no record
  ([#399](https://github.com/action-state-group/agent-action-capsule/issues/399)).

- Go `evidenceresult.RootOf` and the TypeScript Result-root gate read an absent
  `disclosures` member as empty
  ([#788](https://github.com/action-state-group/agent-action-capsule/issues/788)).

- `schemas/judge/evaluation-report-v1.json`: the descriptions now match the schema. A report carries one `judge_pin` for all cases and each case carries `method`; there is no per-case `basis`. No constraint changed.

## ts 0.18.0 — 2026-12-09

Everything after `ts/v0.17.1`. The entries that touched Python or Go also shipped in `python/v0.20.0` or `go/v0.27.0`, under those headings, except the Evidence Bundle producers entry below: its Python half shipped in `python/v0.21.0`. The Rust crates keep their own changelogs.

- Spec: `spec/verification-display-v0.md` §6.2 lets a Result page draw the Result's aggregate before the verification banner with any notice that qualifies it (for example, that all its records are backfilled) (agent-action-capsule#734). Text only; no wire, vector or verifier change. Superseded in this release: the aggregate is now drawn after the banner, in the strip (the entry on the verification banner as the one trust statement, below).

- New vector set `vectors/result-root/` (34 cases) for the Result-root gate, run by the Go tests and the TypeScript gate alike (#755).

- ts: a record that carries its own record header in `evidence_record_header` (the evidencebook library's member, not an AAC member) discloses its own `agent_input`, so an `agent_input` shaped like an `evidence_result` header there is no longer read as a book-form Result (`isResultRoot`, `carriesResultDocument`, `buildResultRoot`); a payload-form Result in it still is (#755).

- ts: `buildVerifiedBundleContext` indexes, for a `capsule_id` the bundle lists more than once, the instance whose own identity verifies, as the verifier does; it used to index the first instance even when that one failed and a later one passed, so every reader of `context.records` and `context.recordIndex` read the failed copy (#764).

- Spec: `spec/verification-display-v0.md` §6.2 says a link to a module's row for one requirement counts as a link to the Result's `not_met` claims on that requirement when it gives the row's label and the number of those claims, never one verdict for the row, and following it opens the row with every one of them shown in it and focus on the first (agent-action-capsule#765). Text only; no wire, vector or verifier change.

- Plain disclosure policy file (non-normative tooling, no `spec/` change): one JSON file says which recipient gets which Disclosure Envelope members (`schemas/disclosure-policy-v1.json`, `docs/disclosure-policy.md`). New entry points build the one envelope the policy allows a named recipient, default deny, refusing with no envelope for an unknown, empty or ambiguous recipient, a malformed policy, or a member the record lacks, while DE-1 through DE-3 still run: Python `build_disclosure_envelope_from_policy`, Go `disclosure.BuildFromPolicy`, TypeScript `buildDisclosureEnvelopeFromPolicy`. 24 vectors in `vectors/disclosure-policy/`. The Rust crate's builder and entry point are listed in its own changelog, under 0.16.0 (agent-action-capsule#779).

- Spec: `human-rating/v1` (`spec/judge-record-family-v1.md` §5) gains an optional `rater` member: the rater's `role` and `qualification`, as stated and never verified, and `stated_by` (`rater`, or `designator` for the person who designated the rater, the only value when the rater is not a person). It carries no grader identifier. Additive: every rating without `rater` stays valid, and the released vector `vectors/judge/human-rating/pos-example-org-human-rating.json` is unchanged. Schema, generator, checker (the older vector's bytes pinned as valid), five new vectors, and the TypeScript reader (`readHumanRating` returns `rater` when present) follow. A producer writes `rater` only after the readers of its ratings accept it (agent-action-capsule#786).

- Python and TypeScript: `verify_bundle` / `verifyBundle` and the `composed/v1` options take caller-supplied candidate COSE_Keys (`candidate_keys` / `candidateKeys`), so records signed with ML-DSA-65 (-49) or ML-DSA-87 (-50) verify through them. A `same_key` join compares the key that verified, two members signed by one key are `redundant`, and strict mode never counts an `unchecked` signature as a pass. Ed25519 records verify as before. ([#814](https://github.com/action-state-group/agent-action-capsule/issues/814))

- Python and TypeScript record verification now accept an ML-DSA-87 (-50) `key_id` that is the
  key's thumbprint under the other hash than the envelope `kid` (SHA-256 or SHA-384), as Rust and Go do.

- TypeScript: on a runtime with no SHA-384 digest, a candidate key of the wrong size no longer makes
  an ML-DSA record `unchecked`; it is unresolved, so the record is `invalid`.

- Conformance vectors: `vectors/pq-mldsa/record/` pins the record-level ML-DSA verdict for every
  `kid` and `key_id` thumbprint hash, and Python, Go, TypeScript and Rust check it.

- Docs: the README leads with who the project is for, one released install line per language
  (PyPI, npm, crates.io, Go module) and a quickstart that verifies the conformance vectors with
  the released Python package; it states -06 as the posted revision, links CPB -06 and
  agentactioncapsule.org, and lists every top-level directory. IMPLEMENTATIONS.md gains a table
  of known implementations, this repository's among them, as equal entries; INTEROP.md marks
  examples PR #4 as open; `examples/build_and_verify.py` installs from PyPI; MAINTAINERS.md is added.

- Docs: AGENTS.md is the guide for coding agents and new contributors: each tree's prerequisites
  and test commands, the conformance vectors, the spec build, and the neutrality, leak-lint, DCO
  and changelog checks. CLAUDE.md now points to it. GOVERNANCE.md describes the capsule-anchor
  instance and the website that Action State Group runs as one operator's deployments, outside
  the project's code and specification, and no longer lists them among what transfers to a
  foundation.

- CI: the neutrality workflow's new `dependencies` job fails a manifest (`go.mod`, `Cargo.toml`,
  `pyproject.toml`, `package.json`, or a Python script's inline metadata) that depends on an
  action-state-group repository outside `.github/neutrality-dependencies.json`. A pull request is
  checked against the allowlist on its base branch as well as its own, so adding such a
  dependency takes a separate allowlist pull request first.

- Disclosure Envelope builders (Go, Python, TypeScript, Rust) refuse an envelope whose own JSON text would nest past the shared 128-level limit: a preimage deeper than 126 levels or a Capsule deeper than 127 is refused as `disclosure_mismatch`, and the builders check members in sorted order. A policy file with a very long integer now gets the same refusal in every language (Python used to fail earlier, with its own integer-size error). Rust `disclosure::build` and `build_from_policy` no longer overflow the stack when they refuse a too-deep input (agent-action-capsule#797, agent-action-capsule#799). Vectors in `vectors/disclosure-policy/`; limits stated in `docs/disclosure-policy.md`.

### Added

- `spec/host-log-witness-v0.md` (informational): a host that runs many holders' shelves has one checkpoint of its own witnessed per tick, and each holder gets a host chain from its shelf checkpoint to the witnessed host checkpoint. Each member has a fixed slot per tick, the tick's salt and tree depth are committed in the host log's entry, and a receiver reports a host-chain stamp as one through a host log, never as fork detection. `spec/witnessed-checkpoint-v0.md`'s follow-up carries the chain as `host_chain`, in place of `receipts`, and the answer to a follow-up with a chain gains a `host_chain` outcome; the answer to a follow-up with `receipts` is unchanged (evidencebook#1085).

- Docs: IMPLEMENTATIONS.md discloses that an Action State Group engineer wrote the capsules-plugin and that an editor of this draft is listed as a Mesh-LLM maintainer, and states which DPS interop cases its CI replays. Text only.

- Docs: MAINTAINERS.md adds Ethan Zhang (Action State Group) as a repository maintainer. Draft authorship is unchanged.

- Python and TypeScript: the Producer Envelope verifiers (agent-action-capsule#807) verify ML-DSA-65 (-49) and ML-DSA-87 (-50) as well as EdDSA (-8) where the runtime has an ML-DSA backend (otherwise they report not checked, below), with the same results as Go's `envelope.VerifyWithKeys` on `vectors/pq-mldsa/envelope/` (11 cases) and the same finding codes in the same order, including `envelope_key_unresolved` and `envelope_key_mismatch`. One algorithm table fixes each algorithm's signature length and `kid` rule; an ML-DSA `kid` is the COSE Key Thumbprint (RFC 9679) of the AKP key, SHA-256 or, for -50 under the CNSA 2.0 profile, SHA-384, and the key is selected from caller-supplied candidates whose `kty` and `alg` must match. The envelope size bound rises from 4096 to 8192 bytes because ML-DSA signatures are larger, so an envelope of 4097 to 8192 bytes now gets its first failing check, not `envelope_too_large`, and the candidate-key and envelope decoders accept at most 16 elements in any one array or map, as Go does. `verify_producer_envelope` and `verifyProducerEnvelope` take the candidate keys as an optional last argument; without them a -8 envelope verifies as before and a -49 or -50 envelope is `envelope_key_unresolved`, as Go's `Verify`. Their results gain `alg` and `kid`.

- Python and TypeScript: the record-level entry points `verify_record_signature` and `verifyRecordSignature` take the candidate keys and, for -49 and -50, bind the record's `key_id` to a COSE Key Thumbprint of the key that verified (under the hash `key_id`'s own length selects, whichever the envelope `kid` uses; SHA-384 for -50 only), where -8 still binds it to the raw key. A well-formed ML-DSA envelope whose signature the runtime cannot check, with a matching `key_id`, grades the new verdict `unchecked`, never `invalid`; `unchecked` is not `authored`, and it is a library verdict, not a specification verdict (Go never returns it).

- TypeScript: ML-DSA is verified with WebCrypto where the runtime has it (Node from 24.7) and there is no new runtime dependency. Where it does not, `verifyProducerEnvelope` returns `ok: false`, no finding and `signatureNotChecked`, which is not a failed signature: check it before treating `ok` false as invalid; `probeMlDsa` and `mldsaAvailable` (beside `probeEd25519` and `ed25519Available`) say whether the runtime can check ML-DSA. New `parseCoseKey`, `coseKeyThumbprint` and `ALGORITHMS` exports.

- Spec: Evidence Result v0 gains an optional document member, `applicability_as_of`
  (`spec/evidence-result-v0.md` §4.3, AAC#369, the 2026-10-25 ruling): the calendar date "in
  force" is judged against, for an evaluation of past activity. Absent means the UTC date of
  `generated_at`, as before, so every Result that validated before validates and reads unchanged.
  It MUST be a calendar date no later than the UTC date of `generated_at`, and a reader shows both
  dates. The schema, the Python reference checker, Go `evidenceresult.Check` and the TypeScript
  reader (`asOfDate`, `ResultRoot.applicabilityAsOf`) enforce and expose it. Eight vectors in
  `vectors/evidence-result/`.

- Spec: §1 gains a non-normative note on how the 2026-09-22 ruled text and the binding rule on
  `not_evaluable` read together (AAC#358). The ruled text and the rule are unchanged:
  `not_evaluable` records that no judgment was made, and the claim's `sufficiency` carries the
  reason.

- TypeScript: the outcome card's dating rule is public API (#757): `caseRecord`, `conversationDate`, `buildDating` (which now takes any `{dated, judgedDay}` list) and `hostCaseDay`, with the `CaseDays` type of `OutcomeReportOptions.caseDays`. No behavior change.

- TypeScript: a `standard_history` card check (#758), `checkStandardHistoryCard` and `isStandardHistoryCard`, for `standard_history/1` to `/5` giving the results of Python's `check_card` and Go's `CheckAs` on every shared vector (SH §6), and the two per-deal rules a holder's page applies, `standardHistoryDealCounted` and `standardHistoryDealReadable`. It runs every case of `vectors/standard-history-v0/`. Both are exported from the Node and the browser entry.

- New vector set `vectors/standard-history-reader/` (26 cases), run by Python, Go and TypeScript: how the reference card checks handle input SH does not describe (unknown request tokens, values that are not cards, the 128-level nesting limit, malformed policy windows, as-of times and deal entries, an `assetScale` written `2.0`). It records implementation behavior, not an SH requirement.

- Interop: `docs/interop/ucp-extension.md` is a non-normative design note for a UCP extension, `org.agentactioncapsule.shopping.evidence_link`. The extension links a UCP checkout and its order to the evidence records each side keeps: a deal id, the sealed terms, the deal record (which commits to the AP2 mandate) and one record per order event, returns included (agent-action-capsule#801). The extension schema is at `schemas/ucp-extension-v0.json`. An end-to-end example is at `schemas/examples/ucp-extension/`, with its capsules in `vectors/ucp-extension/`, checked by `schemas/check_ucp_extension_examples.py` with `ucp-schema` 1.4.1 against UCP `v2026-08-25` at commit `87dd4b1f`, vendored in `schemas/vendor/ucp/` (Apache-2.0). No specification, wire or verifier change. The extension is not published or proposed to UCP.

- Spec and TypeScript: `spec/verification-display-v0.md` section 6.2 makes the verification banner the page's one trust
  statement. A `valid` verdict is drawn as verified only when an outside witness has vouched
  for the whole log; with no witness receipt, a receipt this page cannot check, or a parent-log
  witness that covers only some entries, the banner is `incomplete` (with `data-verdict`
  `valid`) and names the missing witness in words. On a Result page the order is now the
  header chrome, the answer, the banner, then the strip. The TypeScript verification page
  (`verificationBanner`, `witnessStanding`) and the `vectors/viewer-core-text/` vectors (25 entries,
  three new banner states) are updated to match.
  Readers of `data-verdict`: `valid` no longer implies `data-verify="verified"`; an unwitnessed
  page is `data-verify="incomplete"` with `data-verdict="valid"`.

- Python and TypeScript: the Evidence Bundle producers (`build_evidence_bundle`, `build_unproven_bundle`, `buildEvidenceBundle`, `buildUnprovenBundle`) take caller-supplied ML-DSA candidate COSE_Keys (`candidate_keys` / `candidateKeys`), as the Go and Rust producers do. When a producer takes a record from a store, it sets an ML-DSA record's `key_id` from the envelope's `kid`. Ed25519 records are unchanged. ([#841](https://github.com/action-state-group/agent-action-capsule/issues/841))

- CI: the ERC-8183 adapter, Nostr mailbox and evidence commitment carrier drift checks now run in
  `vectors.yml`, and their three workflows are removed (agent-action-capsule#848). CI only; no change
  to the package.

## python 0.20.0 — 2026-12-08

- Spec: `spec/verification-display-v0.md` §6.2 lets a Result page draw the Result's aggregate before the verification banner with any notice that qualifies it (for example, that all its records are backfilled) (agent-action-capsule#734). Text only; no wire, vector or verifier change.

- Spec: `spec/verification-display-v0.md` §6.2 says a link to a module's row for one requirement counts as a link to the Result's `not_met` claims on that requirement when it gives the row's label and the number of those claims, never one verdict for the row, and following it opens the row with every one of them shown in it and focus on the first (agent-action-capsule#765). Text only; no wire, vector or verifier change.

- Plain disclosure policy file (non-normative tooling, no `spec/` change): one JSON file says which recipient gets which Disclosure Envelope members (`schemas/disclosure-policy-v1.json`, `docs/disclosure-policy.md`). New entry points build the one envelope the policy allows a named recipient, default deny, refusing with no envelope for an unknown, empty or ambiguous recipient, a malformed policy, or a member the record lacks, while DE-1 through DE-3 still run: Python `build_disclosure_envelope_from_policy`, Go `disclosure.BuildFromPolicy`, TypeScript `buildDisclosureEnvelopeFromPolicy`. 24 vectors in `vectors/disclosure-policy/`. The Rust crate's builder and entry point are listed in its own changelog, under 0.16.0 (agent-action-capsule#779).

- Python and TypeScript: `verify_bundle` / `verifyBundle` and the `composed/v1` options take caller-supplied candidate COSE_Keys (`candidate_keys` / `candidateKeys`), so records signed with ML-DSA-65 (-49) or ML-DSA-87 (-50) verify through them. A `same_key` join compares the key that verified, two members signed by one key are `redundant`, and strict mode never counts an `unchecked` signature as a pass. Ed25519 records verify as before. ([#814](https://github.com/action-state-group/agent-action-capsule/issues/814))

- Python and TypeScript record verification now accept an ML-DSA-87 (-50) `key_id` that is the
  key's thumbprint under the other hash than the envelope `kid` (SHA-256 or SHA-384), as Rust and Go do.

- Conformance vectors: `vectors/pq-mldsa/record/` pins the record-level ML-DSA verdict for every
  `kid` and `key_id` thumbprint hash, and Python, Go, TypeScript and Rust check it.

- Docs: the README leads with who the project is for, one released install line per language
  (PyPI, npm, crates.io, Go module) and a quickstart that verifies the conformance vectors with
  the released Python package; it states -06 as the posted revision, links CPB -06 and
  agentactioncapsule.org, and lists every top-level directory. IMPLEMENTATIONS.md gains a table
  of known implementations, this repository's among them, as equal entries; INTEROP.md marks
  examples PR #4 as open; `examples/build_and_verify.py` installs from PyPI; MAINTAINERS.md is added.

- Docs: AGENTS.md is the guide for coding agents and new contributors: each tree's prerequisites
  and test commands, the conformance vectors, the spec build, and the neutrality, leak-lint, DCO
  and changelog checks. CLAUDE.md now points to it. GOVERNANCE.md describes the capsule-anchor
  instance and the website that Action State Group runs as one operator's deployments, outside
  the project's code and specification, and no longer lists them among what transfers to a
  foundation.

- CI: the neutrality workflow's new `dependencies` job fails a manifest (`go.mod`, `Cargo.toml`,
  `pyproject.toml`, `package.json`, or a Python script's inline metadata) that depends on an
  action-state-group repository outside `.github/neutrality-dependencies.json`. A pull request is
  checked against the allowlist on its base branch as well as its own, so adding such a
  dependency takes a separate allowlist pull request first.

- Disclosure Envelope builders (Go, Python, TypeScript, Rust) refuse an envelope whose own JSON text would nest past the shared 128-level limit: a preimage deeper than 126 levels or a Capsule deeper than 127 is refused as `disclosure_mismatch`, and the builders check members in sorted order. A policy file with a very long integer now gets the same refusal in every language (Python used to fail earlier, with its own integer-size error). Rust `disclosure::build` and `build_from_policy` no longer overflow the stack when they refuse a too-deep input (agent-action-capsule#797, agent-action-capsule#799). Vectors in `vectors/disclosure-policy/`; limits stated in `docs/disclosure-policy.md`.

### Added

- `spec/host-log-witness-v0.md` (informational): a host that runs many holders' shelves has one checkpoint of its own witnessed per tick, and each holder gets a host chain from its shelf checkpoint to the witnessed host checkpoint. Each member has a fixed slot per tick, the tick's salt and tree depth are committed in the host log's entry, and a receiver reports a host-chain stamp as one through a host log, never as fork detection. `spec/witnessed-checkpoint-v0.md`'s follow-up carries the chain as `host_chain`, in place of `receipts`, and the answer to a follow-up with a chain gains a `host_chain` outcome; the answer to a follow-up with `receipts` is unchanged (evidencebook#1085).

- Docs: IMPLEMENTATIONS.md discloses that an Action State Group engineer wrote the capsules-plugin and that an editor of this draft is listed as a Mesh-LLM maintainer, and states which DPS interop cases its CI replays. Text only.

- Inference-Service History `inference-service-history/2` (#672, SH-8): `/1` with one more complementary rule (§6.2 item 6). Take a table where one cell is withheld `below_floor` beside its `complementary` partner. When the bounds the two cells must keep (1 to `floor` − 1, at least `floor`, at most the smallest published cell) leave one value for the withheld cell, the total is withheld `complementary` too. A checker refuses a published total in that shape that leaves one value or none, and no longer sums a total with no dimension cell beside it, which `/1` requires to be 0. It accepts a withheld `complementary` total beside one cell under the floor only with its partner. A node serving `/2` Standard Histories serves no `/0` or `/1` ones under the same key, nor `/2` ones under a key that has served either (§6.1 item 10). `/2` is served under `evidence-interop/1` only. §12 states the floor's promise per table, with its two exceptions (a floor of 2, and a table with no cell left published), and corrects how `/1`'s text explained the models 3, 5, 5 example. `/0` and `/1` are frozen. New History frame documents for `/2`, the vector set `vectors/inference-service-history-v2/` (28 cases), and `vectors/inference-service-history-v2-base/` (the 28 `evidence-interop/1` base cases under `/2`). Go's `inferencehistory` adds `Profile2` and checks the rule under it.

- Docs: MAINTAINERS.md adds Ethan Zhang (Action State Group) as a repository maintainer. Draft authorship is unchanged.

- Test vectors: `vectors/personal-history-basic-v0` is regenerated from evidencebook `14049a70ddb19d7010624e740d97b5e62ddad17b`, whose book sealer now writes the signed Capsule member `evidence_time_marker` (`{"rule":1}`) on every record it seals (evidencebook#1336), so every record id, checkpoint and signature in `responder-run.json` changed. The previous `run_sha256` (`8cbf6272ab8f42c534e45e0b1f90358cbb88b5e3cf0263bf79bd92d53d606684`) is gone; the new one is `c65753e375e77eeaa477590500c03f2f21ac38fa60a55dbdde6be3b81fc975e7`. `vectors/personal-history-outcome-v0` and `vectors/coverage-declaration-v0`, which pin that run's digest, are regenerated with it. The cases, their expected statuses and every `spec/` file are unchanged.

- Python and TypeScript: the Producer Envelope verifiers (agent-action-capsule#807) verify ML-DSA-65 (-49) and ML-DSA-87 (-50) as well as EdDSA (-8) where the runtime has an ML-DSA backend (otherwise they report not checked, below), with the same results as Go's `envelope.VerifyWithKeys` on `vectors/pq-mldsa/envelope/` (11 cases) and the same finding codes in the same order, including `envelope_key_unresolved` and `envelope_key_mismatch`. One algorithm table fixes each algorithm's signature length and `kid` rule; an ML-DSA `kid` is the COSE Key Thumbprint (RFC 9679) of the AKP key, SHA-256 or, for -50 under the CNSA 2.0 profile, SHA-384, and the key is selected from caller-supplied candidates whose `kty` and `alg` must match. The envelope size bound rises from 4096 to 8192 bytes because ML-DSA signatures are larger, so an envelope of 4097 to 8192 bytes now gets its first failing check, not `envelope_too_large`, and the candidate-key and envelope decoders accept at most 16 elements in any one array or map, as Go does. `verify_producer_envelope` and `verifyProducerEnvelope` take the candidate keys as an optional last argument; without them a -8 envelope verifies as before and a -49 or -50 envelope is `envelope_key_unresolved`, as Go's `Verify`. Their results gain `alg` and `kid`.

- Python and TypeScript: the record-level entry points `verify_record_signature` and `verifyRecordSignature` take the candidate keys and, for -49 and -50, bind the record's `key_id` to a COSE Key Thumbprint of the key that verified (under the hash `key_id`'s own length selects, whichever the envelope `kid` uses; SHA-384 for -50 only), where -8 still binds it to the raw key. A well-formed ML-DSA envelope whose signature the runtime cannot check, with a matching `key_id`, grades the new verdict `unchecked`, never `invalid`; `unchecked` is not `authored`, and it is a library verdict, not a specification verdict (Go never returns it).

- Python: ML-DSA verification uses `cryptography.hazmat.primitives.asymmetric.mldsa`, so the `envelope` and `dev` extras now require `cryptography>=48` (47.0.0 has the module but its standard wheels carry no ML-DSA backend). A runtime without a backend reports the envelope as not checked (`signature_checked` false, no finding), not as a failed signature: `ok` false with `signature_checked` false is not a failed signature, so check it before treating `ok` false as invalid. New `agent_action_capsule.cosekey` parses COSE_Keys and computes thumbprints.

- TypeScript: ML-DSA is verified with WebCrypto where the runtime has it (Node from 24.7) and there is no new runtime dependency. Where it does not, `verifyProducerEnvelope` returns `ok: false`, no finding and `signatureNotChecked`, which is not a failed signature: check it before treating `ok` false as invalid; `probeMlDsa` and `mldsaAvailable` (beside `probeEd25519` and `ed25519Available`) say whether the runtime can check ML-DSA. New `parseCoseKey`, `coseKeyThumbprint` and `ALGORITHMS` exports.

- New vector set `vectors/standard-history-reader/` (26 cases), run by Python, Go and TypeScript: how the reference card checks handle input SH does not describe (unknown request tokens, values that are not cards, the 128-level nesting limit, malformed policy windows, as-of times and deal entries, an `assetScale` written `2.0`). It records implementation behavior, not an SH requirement.

- Interop: `docs/interop/ucp-extension.md` is a non-normative design note for a UCP extension, `org.agentactioncapsule.shopping.evidence_link`. The extension links a UCP checkout and its order to the evidence records each side keeps: a deal id, the sealed terms, the deal record (which commits to the AP2 mandate) and one record per order event, returns included (agent-action-capsule#801). The extension schema is at `schemas/ucp-extension-v0.json`. An end-to-end example is at `schemas/examples/ucp-extension/`, with its capsules in `vectors/ucp-extension/`, checked by `schemas/check_ucp_extension_examples.py` with `ucp-schema` 1.4.1 against UCP `v2026-08-25` at commit `87dd4b1f`, vendored in `schemas/vendor/ucp/` (Apache-2.0). No specification, wire or verifier change. The extension is not published or proposed to UCP.

- Python CLI: `verify --store` reads a directory holding `ledger.db` through a ledger loader, a
  callable registered under the entry point group `agent_action_capsule.ledger_loaders` by the
  package that writes the ledger (contract in `docs/ledger-grade.md`). Such a directory is never
  read from an older `manifest.json`. Signatures are not checked, as for the other ledger forms. Records a loader gives as
  `unsigned_capsule` or `entry` are counted apart, never as verified evidence; their results say `checks_ok`, not `ok`.

- Spec: Person Signature v0 (`spec/person-signature-v0.md`, informational). A person's signature,
  made with the person's own key, over the digest of a record that another party signed, carried
  beside the record in `person_signatures`, never inside it. The first key type is `webauthn`: an
  assertion whose challenge is `person-signature/0:<record_digest>`, checked offline against the
  person keys, relying party id and origins the using profile supplies. A record without one reads
  `NOT_PRESENT`, "not signed by the person". Conformance vectors: `vectors/person-signature-v0/`
  (55 cases) with a Python generator and an independent evaluator test (#627).

- Evidence Bundle -03 `composed/v1`: a History answer can be a member (#537). It is an `artifact` member whose body is `history`: the evidence-interop envelope as received and the anchor checkpoint its `anchor.digest` names, with the envelope's digest as the member digest. A verifier checks the envelope signature, the artifact, request and card-anchor digests and the anchor checkpoint, never the card's counts, and a History that passes has a join view: its responder key and anchor time. A new join basis, `same_key`, ties a party's History to its own half of an exchange: a member Bundle's key is read only from its root record's verified producer signature, never through a pointer, and an agreement is always redundant. `controller_binding` also derives with a History member, two Histories included. For a join between a History and a root record the verifier reports both times and whether the History's is before, equal to or after the record's, as facts with no join state. Python, Go, TypeScript and Rust implement it, and `vectors/bundle/composed-history/` (30 cases) pins it, with an independent Python re-derivation and the cross-language interlock. A verifier from before this change reads a `same_key` join as malformed and a `history` member as carrying no body, so a producer adds either only once -03 is posted.

- Spec, clarifications of verifier output in -06 (AAC#89, AAC#105): a `references` target is
  identified by its whole typed digest `{type, digest_alg, digest}`, and only an
  `agent-action-capsule`/`SHA-256` entry can duplicate the chain parent (§xref). Class 1 now says
  that a fail-closed declaration still reports the other checks and the derived modes, except the
  format-4-only `references` checks; that a verifier with no store reports the store-level chain
  checks as not run (info); that a later concurrent supersedes is info; and that only overclaims
  are reported. §everyverdict states that the every-verdict requirement binds the producer and
  cannot be checked from the Capsules a verifier holds. The Python, Go, TypeScript and Rust
  verifiers already behave this way, and no vector expectation changes. The capsule vectors
  README now lists every member removed for the Capsule ID.

- Python anchor client and transparent verifier (#683). `submit_anchor` checks the service's `entry_hash` under the `entry_hash_scheme` it declares: `sig_structure` (SHA-256 of the statement's RFC 9052 `Sig_structure`, what the `ts.agentactioncapsule.org` witness sends) or `legacy` (SHA-256 of the statement bytes, also assumed when the field is absent); it refuses any other scheme, and it now verifies the returned Receipt for that entry under the log key. Before, it required the legacy digest and raised on every registration at the witness. `verify_transparent` requires a verified Receipt to carry the CWT `iss` and `sub` claims and a `kid` (or `x5t`/`x5chain`) header, as RFC 9943 Section 6 makes them MUST; a Receipt without them is not verified and the statement is not `anchored`. A Receipt whose log-signed `iat` is before 2026-11-26T21:30:21Z (`LEGACY_RECEIPT_IAT_CUTOFF`, when the fixed witness was deployed) and lacks them is reported in the new `TransparentReport.receipt_findings` instead, so receipts the witness issued before it signed the headers keep verifying. The `anchor` and `transparent` extras require `scitt-cose>=0.5.0`.

- Spec: `spec/bilateral-attestation-mapping-v0.md` (informational, pre-Internet-Draft) maps the
  records two producers seal for a two-party exchange onto
  `draft-mih-agent-bilateral-attestation-03`: a compute-exchange plugin's settlement legs, its
  session agreement and its payment lifecycle records, and every record type of both versions of
  a marketplace plugin's deal record profile (v0 and v1), with the countersign and cadence of the core it builds on.
  Each row is a `draft-mih-agent-settlement-records-01` leg, an interop-profile acceptance record,
  plugin-local or not emitted, and names its nearest BA object and what it lacks to be one. Findings: no record
  either producer seals today is a BA object; countersign and cadence do not fit BA without loss; the cadence chain matches the Evidence
  Bundle `-03` `parent-log-witness/v1` kind link for link, and the mapping lists every member
  cadence lacks or adds against it, and bundles already sealed under the cadence name are
  read by a plugin-side verifier, not re-carried; BA
  has no slot for intent, and an optional digest reference carries it with no new member; the
  negotiation trail is plugin-local in both versions, though v1 signs each party's own moves; the
  agreed terms verify without the trail only as an SR terms leg cited by the other side, which v1
  carries on an offer with one payment row; the v1 agreement pair is not a BA exchange; and v1 seals
  no delivered leg, so the core is complete at neither version of the deal profile. It changes no draft and
  registers nothing.

- Spec: Evidence Bundle -03 states what a clean-room verifier had to infer (AAC#460). A new "Wire
  Forms" section gives the members of `checkpoint` mapped to the signed COSE claims and the fold of
  `root`, `range_root` and `prev_root`; a record's log entry (its `capsule_id`) and MMR leaf; the
  JSON forms of `inclusion_proof` and `range_proof`, with the order of a range proof's `witness`;
  and a record's local `signature` and `key_id`. "Citation Closure" now says a supplied record the
  closure does not reach neither passes nor fails graph closure.

- Evidence Bundle -03 `composed/v1` member keys (#663): under `controller_binding` and `same_key`, a member Bundle's key comes from its root record's verified producer signature or, for a root record with neither `signature` nor `key_id`, from the Bundle's checkpoint signer when the record's identity and its own membership under that checkpoint hold, at the checkpoint's time. A present signature that fails never falls back, and a key is never read from a value the record states, so `controller_binding`'s `pointer` is optional and, when present, must select that key. Every such join reports each member's key source (`record_signature`, `log_checkpoint`, `history` or `none`). A block that -02 rules linked through a key its root record merely names becomes `not_derivable`. Python, Go, TypeScript and Rust implement it; `vectors/bundle/composed-key-source/` (18 cases) pins it, and the `controller_binding` and History vectors gain the reported key sources.

- Spec: draft-06 no longer cites a CPB Artifact Type registry, which CPB does not define (#412). It
  declares one artifact type, `agent-action-capsule` (`digest_alg` `"SHA-256"`, `digest` the cited
  Capsule ID), and accepts every other `references[].type` only through a declaration a citing
  profile names by stable normative reference, of which a deployment may accept a subset. The
  verifiers accept only `agent-action-capsule`: check 8 reports a well-formed `references` entry of
  any other type as the new informational finding `reference_type_unresolved` (CPB Unresolved, cause
  `context`). It never rejects, and `ok` does not change. Python, Go and TypeScript report it; the
  vectors `reference-unknown-type-algorithm`, `reference-same-hex-other-type`,
  `reference-unregistered-capsule-token` and the two `pos-provenance-mode-witnessed-corroborated`
  vectors now expect it, the new vector `reference-undeclared-type` pins it, and
  `reference-undeclared-type-malformed` pins that a malformed reference is reported by check 1 only.

- Removed: the vendored CPB registry snapshots (`cpb_registry.json` and `cpb_provisional.json` in
  Python, `cpb_provisional.json` in Go and TypeScript), the `vendor_cpb_registry.py` refresh script,
  the Python `load_cpb_provisional_values` and `find_cpb_provisional` functions, the
  `AAC_CPB_PROVISIONAL_PATH` override, the Go `registries.ProvisionalValues` function, the Go check-8
  `registry_snapshot_unavailable` warning and the check-8 `known_provisional_registry_value` finding
  (#418). CPB does not authorize artifact-type discovery from a registry snapshot. The bundled
  snapshot listed no capsule field values since #602, so it produced that finding for no input; in
  Python, a caller-supplied snapshot through `AAC_CPB_PROVISIONAL_PATH` still could, and no longer
  does.

- Spec, -06 in-tree (AAC#321): the deferral binding rule. A Capsule chained `supersedes` to an
  open item (`deferred`, `needs_decision`, `hitl_dispatched`, `escalated`, `blocked`) or to an
  `expired` one carries the parent's `action_id`. An `executed` closure, and any Capsule in that
  chain that carries an Effect Record, also carries the `effect.type` and, when present, the
  `request_digest` of the first Effect Record up the chain of open and `expired` parents, so an
  escalation or expiry in between cannot change the effect a decider was asked to approve. Each Capsule on that chain is
  resolved by recomputing its `capsule_id`, never by a carried value alone. A violation fails Class 1 check 6;
  the spec also leaves a violating Capsule out of the open-items predicate and out of the
  earliest-authoritative choice among concurrent supersedes. When the parent, or an earlier
  Capsule on that chain, is in the store only as an identifier or does not recompute, the rule is
  reported as not evaluated (info). `action_id`
  is now shared by every Capsule that records the same action, and a `planned` effect MAY carry
  `request_digest` (the request the decider is asked to dispose). Breaking for a store in which a
  deferral was closed by a Capsule for another action or another effect, which verified before;
  `spec_version` is unchanged.

- Vectors: `pos-supersedes-chain` and `pos-concurrent-supersedes` now close their parent with its
  own `action_id` (new `capsule_id`s); twenty-three new store cases in `vectors/capsule/` (five
  `pos-supersedes-*`, eighteen `neg-supersedes-*`).

- Python, Go, TypeScript: verifying a store (`verify_store`, `VerifyStore`, `verifyStore`, or a
  single Capsule with a store) enforces the rule: codes `supersedes_action_mismatch`,
  `supersedes_effect_type_mismatch` and `supersedes_request_digest_mismatch` (check 6, error), and
  `deferral_binding_not_evaluated` (check 6, info). A violating supersedes is never chosen as the
  authoritative one, so a later bound closure carries no `concurrent_supersedes` finding. None of
  the implementations computes the open-items set. TypeScript's `verifyStore` passes the Capsules
  themselves, not an id `Set`, to `verifyClass1`. Python's `verify` reads a one-shot store iterable
  once, and `EffectRecord(status="planned")` accepts `request_digest`.

- Spec: `spec/standard-history-v0.md` §10 adds open point SH-19 (agent-action-capsule#505): the
  outcomes of each role's deals. `/1` to `/4` keep `roles` and `outcomes` as separate tallies; the
  split is not adopted until a reader of a card needs it, and would be a new token. Not normative; no
  card member, counting table, pack, vector or wire form changes.

- Evidence Bundle -03 `composed/v1` carried signature profiles (#676): three opt-in profiles in which a verifier checks the signature of a refusal or an artifact response that a member carries. They are `three-member-refusal/v1` (`sig` over `{issued_at, reason, request_digest}`, the evidence-interop/0 and /1 refusal signing input), `whole-refusal/v1` (`signature` over the refusal without `signature`) and `digest-bound-artifact-response/v1` (`sig` over the five response members plus `type` `evidence-artifact-response/v1`). The members a refusal or response carries decide its profile. Each signature is `verified`, `invalid` or `signature_unverified` (nothing to check), with strict Ed25519. They are registered in `REGISTRY.md` §14 and pinned by `vectors/bundle/composed-signature-profiles/` (50 cases). Python, Go, TypeScript and Rust export one verifier per profile and two dispatching verifiers, any of which a caller may pass as the composed refusal or response signature hook. A per-profile verifier reports an object read in another profile, or in none, as `signature_unverified`. Without a hook, behavior is unchanged. TypeScript `ComposedOptions` and `VerifyBundleOptions` gain the `refusalSignature` and `responseSignature` hooks.

- Inference-Service History `inference-service-history/1` (#616, SH-8): `/0` with one more complementary rule. A table's total is withheld `complementary`, even when it is under the floor, where two or more of its cells are withheld `below_floor` and the total less its published cells is their number or that number times (`floor` − 1), the sums that fix each of them; a cell is listed only for a value the period counted, and a node serving `/1` Standard Histories serves no `/0` ones under the same key, nor `/1` ones under a key that has served `/0` ones; `/1` is served under `evidence-interop/1` only. `/0` is frozen: its rules, counting table, wording pack and vectors keep their bytes. New History frame documents for `/1`, and the vector set `vectors/inference-service-history-v1/` (13 cases). Go's `inferencehistory` adds `Profile1` and checks the rule under it.

- Registry: `spec/REGISTRY.md` §16 gains a "Deprecated derivations" table (action-state-group/agent-action-capsule#706). `history_card/1` is deprecated as an asked form: a new request asks `history_card/2`, while `history_card/1` stays the card an Inference-Service History answer embeds and the standalone artifact a requester compares it with (ISH §5.2). `standard_history/2` is deprecated; its replacement revision will be named once registered. Both stay registered and every card under them still verifies; no definition, vector or code changes.

- Standard History `/3` and `/4`: a deal's `agreed_at` MUST NOT be later than its first witnessed time by more than 300 seconds, the first witnessed time being the earliest registration time from a witness its agreement names for any of the holder's own records of the deal, the other side's not read (`spec/standard-history-v0.md` §11.2 "Agreed no later than witnessed", #696). A host refuses a card it cannot fill that way; a verifier that forms the deal entries from the handed-over shelf reports `counts_recompute` `FAIL` for such an entry. A deal with no first witnessed time is not checked. No member, counting rule, document or vector changes, so both tokens stay; a verifier from before this change passes such a card, so a reader that needs the check uses a verifier that applies it.

- Standard History `/3` and `/4`: a deal's `disputes` are read as of `T`, the anchor's time, like its row results (`spec/standard-history-v0.md` §11.1 "One card, one time", evidencebook#1081). A dispute, a withdrawal or a resolution whose record has a time after `T` does not yet exist, by the same test EBL's row rule applies to every record, so a card's dispute tally and its row results read the same records. A verifier that forms the deal entries from the handed-over shelf forms the disputes the same way. No member, counting rule, schema or vector data changes, so both tokens stay; a verifier from before this change passes a card whose dispute tally reads a record from after its anchor.

- Evidence Bundle -04 (new working revision; -03 is posted): the `category_coverage` signature is verified with strict Ed25519, so `category_coverage_signature` is `FAIL` for a signature that fails only a strict condition (#680). The four implementations already verified it this way, so verifier output does not change. `vectors/bundle/category-coverage/` gains `neg-signature-small-order-key` (R = [r]B, failing only the small-order key condition) and `neg-signature-identity-r` (36 cases). A lenient verifier accepts each of them.

- Strict Ed25519 for `evidence-commitment/1` and `countersign/v1` (#677). Evidence Bundle -03 defines strict Ed25519 once, in its Conventions section, in the capsule draft's working-revision words: the key and R canonical and not of small order, S below the group order, and the cofactorless equation. The carried signature profiles and `countersign/v1` verification step 2 cite it. The evidence-commitment carrier binding verifies a commitment's `sig` with that rule, so a failing one is `commitment_signature`. New vectors cover a small-order key (R = [r]B, failing only the key condition) and an identity R, in `vectors/adapters/evidence-commitment-carriers/` (36 cases) and `vectors/bundle/producer-key/` (10 cases). A lenient verifier accepts each of them. The Python checks of both sets now verify strictly; TypeScript's `countersign/v1` check already did.

- Spec: a new derivation token `standard_history/5` (`spec/standard-history-v0.md` §14, #682),
  beside `standard_history/1` to `/4`, which are unchanged in every member, rule, document and
  vector. A `/5` card is a `/4` card that counts every deal in the window, whatever its
  `counterparty_class`: a shop purchase paid up front (`shop_preauth`) is counted like any other
  deal, in the outcomes, bands, roles, how it happened and its disputes, raised and received. The
  card's new `shop_preauth` tally says how many counted deals were such purchases, and
  `in_window.not_counted` is 0. Like `/3` and `/4`, a `/5` deal's row results and disputes are
  read as of the anchor's time (§11.1 "One card, one time"), a shop purchase's included. SH-20
  records an open point: a shop that never states on its rows leaves its purchases `undecided`.
  Its counting table and wording pack are in `spec/history-frame/` (History frame §6.1), its row
  in `spec/REGISTRY.md` §16, and its 11 vectors in `vectors/standard-history-v0/vectors-5.json`,
  among them a shop purchase with a dispute the holder raised.

- Python and Go: `agent_action_capsule.standard_history` and `go/standardhistory` derive and check
  `standard_history/5` cards (`DERIVATION_5`; `Derivation5`).

- Registry: the "Deprecated derivations" table in `spec/REGISTRY.md` §16 gains rows for `standard_history/3` and `standard_history/4` (action-state-group/agent-action-capsule#708), and the `standard_history/2` row's "Ask instead", which said no replacement was registered yet, now names `standard_history/5`. All three rows name `standard_history/5` as the derivation to ask instead. Each token stays registered and every card under them still verifies; no definition, vector or code changes.

- Spec: `spec/verification-display-v0.md` §6.2 lets a page whose root is an Evidence Result and whose banner state is verified or incomplete draw the Result's aggregate, the page's check counts with links to the Result's claims whose `verdict` is `not_met`, and one line from the module that states the Result before the verification banner, and nothing else before it. Every other page keeps the banner first: while the checks run (checking), when the state is failed (including a refusal under section 8) or unable to verify, and on any page whose root is not an Evidence Result (capsule-viewer#605). Text only; no wire, vector or verifier change.

- Spec: Evidence Request -04 (`spec/draft-mih-agent-evidence-request-04`) opens from posted -03 and clarifies Caller Invariance (§5): invariance constrains the bytes a responder serves, not how long it serves them, and besides Pending and no answer a signed refusal is the only alternative to identical bytes (`retention_expired` where a retention commitment covered the subject and has lapsed, otherwise the reason that applies, typically `no_such_subject` or `policy_declined`). Retention Commitments (§9) state that retention is declared up front and that a later shortening applies only to subjects not covered by an unexpired commitment. No BCP 14 keyword, wire format, registry or vector changes; `spec/Makefile` now builds -04. Acknowledgments carries a placeholder pending a naming decision. ([#737](https://github.com/action-state-group/agent-action-capsule/issues/737))

- Spec: Evidence Request -04 MCP binding (§10.3) adds an optional wake under the MCP Events extension (SEP-3415, Final, `io.modelcontextprotocol/events`): an event type `evidence_request.arrived` whose `data` is a pointer only (`kind`, `request_digest`, optional `carriage_id`), so a party whose octets arrive over a carriage it does not listen on, such as the Nostr mailbox carriage (`spec/bindings/nostr-mailbox-v0.md`), need not poll. Receiving the event proves nothing; the octets travel and verify as before. A Related Work subsection compares OpenID for Verifiable Presentations 1.0 and DCQL. No wire format change for requests or replies, no registry or vector change.

- Registry: `spec/REGISTRY.md` §11 registers the `citation_purpose` value `checkpoint_equivocation`, a citing record of two checkpoints whose signatures verify under one signing key, for one log and size, with different roots (evidencebook#116; its Mesh implementation is Mesh-LLM/capsules-plugin). Added to the three packaged copies and to the TypeScript registry set (with the Python and TypeScript tests that mirror it). No definition or vector changes.

## go 0.27.0 — 2026-12-08

- Go `evidenceresult.CheckRecords` (#742): checks a Result whose close and calibration claims cite records by another digest than their JSON digest, as `spec/evidence-result-v0.md` §4.1 resolves them: a Capsule cited by its Capsule ID with its disclosed `agent_input`, or an evidence-book record of a published Capsule cited by the carried Capsule's ID with the carried Capsule's disclosed `agent_input`. Each `Record` carries the digest it is cited by and what it discloses, or is marked `Withheld`: a withheld record is checked only for its presence (a withheld rating leaves a calibration claim valid, the one summary must be disclosed, a withheld Close is refused, a withheld record makes no link, as a record not supplied makes none; #749 asks the spec whether it should hold the state back), and two entries for one digest that disagree are refused. `Check` is unchanged. The TypeScript reader does not check calibration claims yet (#747).

- Registry: `spec/REGISTRY.md` §11 registers the `citation_purpose` value `checkpoint_equivocation`, a citing record of two checkpoints whose signatures verify under one signing key, for one log and size, with different roots (evidencebook#116; its Mesh implementation is Mesh-LLM/capsules-plugin). Added to the three packaged copies and to the TypeScript registry set (with the Python and TypeScript tests that mirror it). No definition or vector changes.

- Spec: `spec/verification-display-v0.md` §6.2 lets a page whose root is an Evidence Result and whose banner state is verified or incomplete draw the Result's aggregate, the page's check counts with links to the Result's claims whose `verdict` is `not_met`, and one line from the module that states the Result before the verification banner, and nothing else before it. Every other page keeps the banner first: while the checks run (checking), when the state is failed (including a refusal under section 8) or unable to verify, and on any page whose root is not an Evidence Result (capsule-viewer#605). Text only; no wire, vector or verifier change.

- Spec: Evidence Request -04 (`spec/draft-mih-agent-evidence-request-04`) opens from posted -03 and clarifies Caller Invariance (§5): invariance constrains the bytes a responder serves, not how long it serves them, and besides Pending and no answer a signed refusal is the only alternative to identical bytes (`retention_expired` where a retention commitment covered the subject and has lapsed, otherwise the reason that applies, typically `no_such_subject` or `policy_declined`). Retention Commitments (§9) state that retention is declared up front and that a later shortening applies only to subjects not covered by an unexpired commitment. No BCP 14 keyword, wire format, registry or vector changes; `spec/Makefile` now builds -04. Acknowledgments carries a placeholder pending a naming decision. ([#737](https://github.com/action-state-group/agent-action-capsule/issues/737))

- Spec: Evidence Request -04 MCP binding (§10.3) adds an optional wake under the MCP Events extension (SEP-3415, Final, `io.modelcontextprotocol/events`): an event type `evidence_request.arrived` whose `data` is a pointer only (`kind`, `request_digest`, optional `carriage_id`), so a party whose octets arrive over a carriage it does not listen on, such as the Nostr mailbox carriage (`spec/bindings/nostr-mailbox-v0.md`), need not poll. Receiving the event proves nothing; the octets travel and verify as before. A Related Work subsection compares OpenID for Verifiable Presentations 1.0 and DCQL. No wire format change for requests or replies, no registry or vector change.

- Spec: `spec/verification-display-v0.md` §6.2 lets a Result page draw the Result's aggregate before the verification banner with any notice that qualifies it (for example, that all its records are backfilled) (agent-action-capsule#734). Text only; no wire, vector or verifier change.

- Go `evidenceresult.RootOf` and `evidenceresult.CarriesResult` (#755): the Result-root gate in Go, so hosts stop keeping their own copies. `CarriesResult` is the dispatch test (the verified root discloses a Result in payload or book form, whatever the document's shape); `RootOf` returns the root's capsule id, member, form and document, or a `*RootError` whose `Kind` and data (`NotResult`, `Carriers`) let a caller word its own refusal. Both read only records whose identity verified and members whose disclosure matched. The new `vectors/result-root/` (34 cases) is run by the Go tests and the TypeScript gate alike.

- Spec: `spec/verification-display-v0.md` §6.2 says a link to a module's row for one requirement counts as a link to the Result's `not_met` claims on that requirement when it gives the row's label and the number of those claims, never one verdict for the row, and following it opens the row with every one of them shown in it and focus on the first (agent-action-capsule#765). Text only; no wire, vector or verifier change.

- Plain disclosure policy file (non-normative tooling, no `spec/` change): one JSON file says which recipient gets which Disclosure Envelope members (`schemas/disclosure-policy-v1.json`, `docs/disclosure-policy.md`). New entry points build the one envelope the policy allows a named recipient, default deny, refusing with no envelope for an unknown, empty or ambiguous recipient, a malformed policy, or a member the record lacks, while DE-1 through DE-3 still run: Python `build_disclosure_envelope_from_policy`, Go `disclosure.BuildFromPolicy`, TypeScript `buildDisclosureEnvelopeFromPolicy`. 24 vectors in `vectors/disclosure-policy/`. The Rust crate's builder and entry point are listed in its own changelog, under 0.16.0 (agent-action-capsule#779).

- Go: `envelope.VerifyRecordSignatureWithKeys` grades a record signed with ML-DSA-65 (-49) or ML-DSA-87 (-50) under caller-supplied candidate keys, binding the record's `key_id` to the RFC 9679 COSE Key Thumbprint of the verified key (SHA-256, or SHA-384 for -50), as Rust's `verify_record_signature_with_keys` does. `VerifyRecordSignature` grades -8 records as before; an ML-DSA record given to it is `invalid`, now naming `envelope_key_unresolved` when the envelope is otherwise well formed. ([#811](https://github.com/action-state-group/agent-action-capsule/issues/811))

- Go: `bundle.Options`, `BuildOptions` and `UnprovenOptions` gain `CandidateKeys`, so strict and composed Bundle verification and both Bundle producers handle records signed with ML-DSA-65 (-49) or ML-DSA-87 (-50) under caller-supplied keys. For such a record read from a store, `BuildEvidenceBundle` writes `key_id` as the thumbprint its envelope's `kid` carries. A `same_key` join compares the key that verified, so the SHA-256 and SHA-384 thumbprints of one ML-DSA-87 key join, as bundle -04 states (#832). `envelope.RecordSigner` and `envelope.ProtectedKID` are new. `VerifyBundleForPage` stays Ed25519-only, and Ed25519 records are unchanged. ([#829](https://github.com/action-state-group/agent-action-capsule/issues/829))

- Evidence Bundle draft -04, `composed/v1` `same_key`: two members have the same key when their keys are one public key. An ML-DSA `record_signature` key, which a root record names by its SHA-256 or SHA-384 COSE Key Thumbprint (RFC 9679), is compared as the SHA-256 thumbprint of the key that verified, so both thumbprints of one ML-DSA-87 key join; a reported key stays the record's `key_id`. -04 now cites the Agent Action Capsule profile at -07. Two members whose producer signatures verify under one public key are `redundant`, whatever `key_id` each states. A record's `key_id` names the key its envelope verifies under, in the hash its own length selects, which need not be the `kid`'s. New vectors `vectors/pq-mldsa/same-key/` (6 cases, written by `go/cmd/pq_vectors`), run by all four implementations. ([#832](https://github.com/action-state-group/agent-action-capsule/issues/832))

- Conformance vectors: `vectors/pq-mldsa/record/` pins the record-level ML-DSA verdict for every
  `kid` and `key_id` thumbprint hash, and Python, Go, TypeScript and Rust check it.

- Go and Rust `composed/v1`: an agreement between two members whose producer signatures verify under one public key is now `redundant` (reason `same_key`) even when their `key_id` strings differ, as with both thumbprints of one ML-DSA-87 key or one Ed25519 key in two hex cases (bundle draft -04). `vectors/pq-mldsa/same-key/` gains two cases. ([#836](https://github.com/action-state-group/agent-action-capsule/issues/836))

- Docs: the README leads with who the project is for, one released install line per language
  (PyPI, npm, crates.io, Go module) and a quickstart that verifies the conformance vectors with
  the released Python package; it states -06 as the posted revision, links CPB -06 and
  agentactioncapsule.org, and lists every top-level directory. IMPLEMENTATIONS.md gains a table
  of known implementations, this repository's among them, as equal entries; INTEROP.md marks
  examples PR #4 as open; `examples/build_and_verify.py` installs from PyPI; MAINTAINERS.md is added.

- Docs: AGENTS.md is the guide for coding agents and new contributors: each tree's prerequisites
  and test commands, the conformance vectors, the spec build, and the neutrality, leak-lint, DCO
  and changelog checks. CLAUDE.md now points to it. GOVERNANCE.md describes the capsule-anchor
  instance and the website that Action State Group runs as one operator's deployments, outside
  the project's code and specification, and no longer lists them among what transfers to a
  foundation.

- CI: the neutrality workflow's new `dependencies` job fails a manifest (`go.mod`, `Cargo.toml`,
  `pyproject.toml`, `package.json`, or a Python script's inline metadata) that depends on an
  action-state-group repository outside `.github/neutrality-dependencies.json`. A pull request is
  checked against the allowlist on its base branch as well as its own, so adding such a
  dependency takes a separate allowlist pull request first.

- Disclosure Envelope builders (Go, Python, TypeScript, Rust) refuse an envelope whose own JSON text would nest past the shared 128-level limit: a preimage deeper than 126 levels or a Capsule deeper than 127 is refused as `disclosure_mismatch`, and the builders check members in sorted order. A policy file with a very long integer now gets the same refusal in every language (Python used to fail earlier, with its own integer-size error). Rust `disclosure::build` and `build_from_policy` no longer overflow the stack when they refuse a too-deep input (agent-action-capsule#797, agent-action-capsule#799). Vectors in `vectors/disclosure-policy/`; limits stated in `docs/disclosure-policy.md`.

### Added

- `spec/host-log-witness-v0.md` (informational): a host that runs many holders' shelves has one checkpoint of its own witnessed per tick, and each holder gets a host chain from its shelf checkpoint to the witnessed host checkpoint. Each member has a fixed slot per tick, the tick's salt and tree depth are committed in the host log's entry, and a receiver reports a host-chain stamp as one through a host log, never as fork detection. `spec/witnessed-checkpoint-v0.md`'s follow-up carries the chain as `host_chain`, in place of `receipts`, and the answer to a follow-up with a chain gains a `host_chain` outcome; the answer to a follow-up with `receipts` is unchanged (evidencebook#1085).

- Docs: IMPLEMENTATIONS.md discloses that an Action State Group engineer wrote the capsules-plugin and that an editor of this draft is listed as a Mesh-LLM maintainer, and states which DPS interop cases its CI replays. Text only.

- Inference-Service History `inference-service-history/2` (#672, SH-8): `/1` with one more complementary rule (§6.2 item 6). Take a table where one cell is withheld `below_floor` beside its `complementary` partner. When the bounds the two cells must keep (1 to `floor` − 1, at least `floor`, at most the smallest published cell) leave one value for the withheld cell, the total is withheld `complementary` too. A checker refuses a published total in that shape that leaves one value or none, and no longer sums a total with no dimension cell beside it, which `/1` requires to be 0. It accepts a withheld `complementary` total beside one cell under the floor only with its partner. A node serving `/2` Standard Histories serves no `/0` or `/1` ones under the same key, nor `/2` ones under a key that has served either (§6.1 item 10). `/2` is served under `evidence-interop/1` only. §12 states the floor's promise per table, with its two exceptions (a floor of 2, and a table with no cell left published), and corrects how `/1`'s text explained the models 3, 5, 5 example. `/0` and `/1` are frozen. New History frame documents for `/2`, the vector set `vectors/inference-service-history-v2/` (28 cases), and `vectors/inference-service-history-v2-base/` (the 28 `evidence-interop/1` base cases under `/2`). Go's `inferencehistory` adds `Profile2` and checks the rule under it.

- Docs: MAINTAINERS.md adds Ethan Zhang (Action State Group) as a repository maintainer. Draft authorship is unchanged.

- Spec: `draft-mih-scitt-agent-action-capsule-07` opens in tree. A Producer Envelope's `alg` is EdDSA (-8), ML-DSA-65 (-49) or ML-DSA-87 (-50) (RFC 9964), all three of which a verifier implements; signers default to -49. An ML-DSA `kid` is the COSE Key Thumbprint (RFC 9679) of the AKP key, selected from caller-supplied candidates, and the CNSA 2.0 profile is -50 with a SHA-384 thumbprint. Re-anchoring names the post-quantum boundary (re-anchor before the end of 2030, NIST IR 8547), and a Re-anchor Statement's receipt carries a protected thumbprint `kid`. An envelope valid under -06 is valid under -07.

- Go: `envelope.VerifyWithKeys` verifies -49 and -50 envelopes, with the new findings `envelope_key_unresolved` and `envelope_key_mismatch`. `envelope.Verify` verifies -8 as before; given a -49 or -50 envelope, which it used to refuse as `envelope_algorithm_mismatch`, it now reports the first failing check, `envelope_key_unresolved` when the envelope is otherwise well formed. The envelope size bound rises from 4096 to 8192 bytes for ML-DSA-87, so an envelope of 4097 to 8192 bytes gets its first failing check, not `envelope_too_large`. The settlement verifier calls `Verify` and passes no candidate keys, so an ML-DSA envelope stays unresolved there; the Bundle verifiers take candidate keys (#829). The new `cosekey` package parses OKP and AKP COSE_Keys and computes their thumbprints, `witness.VerifyCOSEReceiptUnder` verifies EdDSA and ML-DSA receipts (`VerifyCOSEReceipt` is unchanged), and the new `reanchor` package verifies a re-anchor chain's receipts and digest links.

- Vectors: `vectors/pq-mldsa/` (11 envelope, 12 re-anchor chain cases), written by `go/cmd/pq_vectors` with Go 1.27 `crypto/mldsa` and checked byte for byte by its test.

- Spec: Evidence Result v0 gains an optional document member, `applicability_as_of`
  (`spec/evidence-result-v0.md` §4.3, AAC#369, the 2026-10-25 ruling): the calendar date "in
  force" is judged against, for an evaluation of past activity. Absent means the UTC date of
  `generated_at`, as before, so every Result that validated before validates and reads unchanged.
  It MUST be a calendar date no later than the UTC date of `generated_at`, and a reader shows both
  dates. The schema, the Python reference checker, Go `evidenceresult.Check` and the TypeScript
  reader (`asOfDate`, `ResultRoot.applicabilityAsOf`) enforce and expose it. Eight vectors in
  `vectors/evidence-result/`.

- Spec: §1 gains a non-normative note on how the 2026-09-22 ruled text and the binding rule on
  `not_evaluable` read together (AAC#358). The ruled text and the rule are unchanged:
  `not_evaluable` records that no judgment was made, and the claim's `sufficiency` carries the
  reason.

- New vector set `vectors/standard-history-reader/` (26 cases), run by Python, Go and TypeScript: how the reference card checks handle input SH does not describe (unknown request tokens, values that are not cards, the 128-level nesting limit, malformed policy windows, as-of times and deal entries, an `assetScale` written `2.0`). It records implementation behavior, not an SH requirement.

- Interop: `docs/interop/ucp-extension.md` is a non-normative design note for a UCP extension, `org.agentactioncapsule.shopping.evidence_link`. The extension links a UCP checkout and its order to the evidence records each side keeps: a deal id, the sealed terms, the deal record (which commits to the AP2 mandate) and one record per order event, returns included (agent-action-capsule#801). The extension schema is at `schemas/ucp-extension-v0.json`. An end-to-end example is at `schemas/examples/ucp-extension/`, with its capsules in `vectors/ucp-extension/`, checked by `schemas/check_ucp_extension_examples.py` with `ucp-schema` 1.4.1 against UCP `v2026-08-25` at commit `87dd4b1f`, vendored in `schemas/vendor/ucp/` (Apache-2.0). No specification, wire or verifier change. The extension is not published or proposed to UCP.

## ts 0.17.1 — 2026-12-02

Tag `ts/v0.17.1`. The pull requests that changed `ts/` since `ts/v0.17.0`:

- feat(ts): caseDays option dates case-set conversations by source day (#752) (#753)
- spec(registry): register citation_purpose checkpoint_equivocation (evidencebook#116) (#732)

- ts: `OutcomeReportOptions.caseDays` (additive) lets a host date each conversation of a case-set Result by the UTC source day of its case, keyed by the case record its claims cite; `buildOutcomeReportModel` then sets the conversation's `day` and `dated` (`basis: "source"`), `days` and `dating.counts`, never `judgedDay`. A conversation with no valid entry, and every call without the option, are unchanged (#752).

- Spec: `spec/verification-display-v0.md` §6.2 lets a page whose root is an Evidence Result and whose banner state is verified or incomplete draw the Result's aggregate, the page's check counts with links to the Result's claims whose `verdict` is `not_met`, and one line from the module that states the Result before the verification banner, and nothing else before it. Every other page keeps the banner first: while the checks run (checking), when the state is failed (including a refusal under section 8) or unable to verify, and on any page whose root is not an Evidence Result (capsule-viewer#605). Text only; no wire, vector or verifier change.

- Spec: Evidence Request -04 (`spec/draft-mih-agent-evidence-request-04`) opens from posted -03 and clarifies Caller Invariance (§5): invariance constrains the bytes a responder serves, not how long it serves them, and besides Pending and no answer a signed refusal is the only alternative to identical bytes (`retention_expired` where a retention commitment covered the subject and has lapsed, otherwise the reason that applies, typically `no_such_subject` or `policy_declined`). Retention Commitments (§9) state that retention is declared up front and that a later shortening applies only to subjects not covered by an unexpired commitment. No BCP 14 keyword, wire format, registry or vector changes; `spec/Makefile` now builds -04. Acknowledgments carries a placeholder pending a naming decision. ([#737](https://github.com/action-state-group/agent-action-capsule/issues/737))

- Spec: Evidence Request -04 MCP binding (§10.3) adds an optional wake under the MCP Events extension (SEP-3415, Final, `io.modelcontextprotocol/events`): an event type `evidence_request.arrived` whose `data` is a pointer only (`kind`, `request_digest`, optional `carriage_id`), so a party whose octets arrive over a carriage it does not listen on, such as the Nostr mailbox carriage (`spec/bindings/nostr-mailbox-v0.md`), need not poll. Receiving the event proves nothing; the octets travel and verify as before. A Related Work subsection compares OpenID for Verifiable Presentations 1.0 and DCQL. No wire format change for requests or replies, no registry or vector change.

## go 0.26.0 — 2026-11-28

Tag `go/v0.26.0`. The pull requests that changed `go/` since `go/v0.25.0`:

- feat(spec): standard_history/5 counts every purchase, shop_preauth included (#682) (#691)

- feat(registry): deprecate standard_history/3 and /4 in favour of /5 (#708) (#727)

The changes, from the changelog fragments folded in this release:

- Spec: a new derivation token `standard_history/5` (`spec/standard-history-v0.md` §14, #682),
  beside `standard_history/1` to `/4`, which are unchanged in every member, rule, document and
  vector. A `/5` card is a `/4` card that counts every deal in the window, whatever its
  `counterparty_class`: a shop purchase paid up front (`shop_preauth`) is counted like any other
  deal, in the outcomes, bands, roles, how it happened and its disputes, raised and received. The
  card's new `shop_preauth` tally says how many counted deals were such purchases, and
  `in_window.not_counted` is 0. Like `/3` and `/4`, a `/5` deal's row results and disputes are
  read as of the anchor's time (§11.1 "One card, one time"), a shop purchase's included. SH-20
  records an open point: a shop that never states on its rows leaves its purchases `undecided`.
  Its counting table and wording pack are in `spec/history-frame/` (History frame §6.1), its row
  in `spec/REGISTRY.md` §16, and its 11 vectors in `vectors/standard-history-v0/vectors-5.json`,
  among them a shop purchase with a dispute the holder raised.
- Python and Go: `agent_action_capsule.standard_history` and `go/standardhistory` derive and check
  `standard_history/5` cards (`DERIVATION_5`; `Derivation5`).

- Registry: the "Deprecated derivations" table in `spec/REGISTRY.md` §16 gains rows for `standard_history/3` and `standard_history/4` (action-state-group/agent-action-capsule#708), and the `standard_history/2` row's "Ask instead", which said no replacement was registered yet, now names `standard_history/5`. All three rows name `standard_history/5` as the derivation to ask instead. Each token stays registered and every card under them still verifies; no definition, vector or code changes.

## ts 0.17.0 — 2026-11-27

Tag `ts/v0.17.0`. The pull requests that changed `ts/` since `ts/v0.16.0`:

- feat(evidence-result): optional display-only claim member subject_bundle (#673) (#674)
- spec: strict Ed25519 for evidence-commitment/1 and countersign/v1 (#677) (#679)
- feat(bundle-03): composed/v1 carried signature profiles (#676) (#678)
- fix(spec): bind a supersedes closure to the action its deferral was about (#321) (#660)
- fix(spec): declare artifact types per CPB; drop the vendored CPB registry (#650)
- fix(bundle-03): member keys from verified signatures or the log checkpoint (#663) (#666)
- feat(bundle-03): composed/v1 History members and the same_key join (#537) (#664)

The changes, from the changelog fragments folded in this release, and the entries that changed no TypeScript package directory:

- Evidence Bundle -03 `composed/v1`: a History answer can be a member (#537). It is an `artifact` member whose body is `history`: the evidence-interop envelope as received and the anchor checkpoint its `anchor.digest` names, with the envelope's digest as the member digest. A verifier checks the envelope signature, the artifact, request and card-anchor digests and the anchor checkpoint, never the card's counts, and a History that passes has a join view: its responder key and anchor time. A new join basis, `same_key`, ties a party's History to its own half of an exchange: a member Bundle's key is read only from its root record's verified producer signature, never through a pointer, and an agreement is always redundant. `controller_binding` also derives with a History member, two Histories included. For a join between a History and a root record the verifier reports both times and whether the History's is before, equal to or after the record's, as facts with no join state. Python, Go, TypeScript and Rust implement it, and `vectors/bundle/composed-history/` (30 cases) pins it, with an independent Python re-derivation and the cross-language interlock. A verifier from before this change reads a `same_key` join as malformed and a `history` member as carrying no body, so a producer adds either only once -03 is posted.

- Spec, clarifications of verifier output in -06 (AAC#89, AAC#105): a `references` target is
  identified by its whole typed digest `{type, digest_alg, digest}`, and only an
  `agent-action-capsule`/`SHA-256` entry can duplicate the chain parent (§xref). Class 1 now says
  that a fail-closed declaration still reports the other checks and the derived modes, except the
  format-4-only `references` checks; that a verifier with no store reports the store-level chain
  checks as not run (info); that a later concurrent supersedes is info; and that only overclaims
  are reported. §everyverdict states that the every-verdict requirement binds the producer and
  cannot be checked from the Capsules a verifier holds. The Python, Go, TypeScript and Rust
  verifiers already behave this way, and no vector expectation changes. The capsule vectors
  README now lists every member removed for the Capsule ID.

- Spec: `spec/bilateral-attestation-mapping-v0.md` (informational, pre-Internet-Draft) maps the
  records two producers seal for a two-party exchange onto
  `draft-mih-agent-bilateral-attestation-03`: a compute-exchange plugin's settlement legs, its
  session agreement and its payment lifecycle records, and every record type of both versions of
  a marketplace plugin's deal record profile (v0 and v1), with the countersign and cadence of the core it builds on.
  Each row is a `draft-mih-agent-settlement-records-01` leg, an interop-profile acceptance record,
  plugin-local or not emitted, and names its nearest BA object and what it lacks to be one. Findings: no record
  either producer seals today is a BA object; countersign and cadence do not fit BA without loss; the cadence chain matches the Evidence
  Bundle `-03` `parent-log-witness/v1` kind link for link, and the mapping lists every member
  cadence lacks or adds against it, and bundles already sealed under the cadence name are
  read by a plugin-side verifier, not re-carried; BA
  has no slot for intent, and an optional digest reference carries it with no new member; the
  negotiation trail is plugin-local in both versions, though v1 signs each party's own moves; the
  agreed terms verify without the trail only as an SR terms leg cited by the other side, which v1
  carries on an offer with one payment row; the v1 agreement pair is not a BA exchange; and v1 seals
  no delivered leg, so the core is complete at neither version of the deal profile. It changes no draft and
  registers nothing.

- Spec: Evidence Bundle -03 states what a clean-room verifier had to infer (AAC#460). A new "Wire
  Forms" section gives the members of `checkpoint` mapped to the signed COSE claims and the fold of
  `root`, `range_root` and `prev_root`; a record's log entry (its `capsule_id`) and MMR leaf; the
  JSON forms of `inclusion_proof` and `range_proof`, with the order of a range proof's `witness`;
  and a record's local `signature` and `key_id`. "Citation Closure" now says a supplied record the
  closure does not reach neither passes nor fails graph closure.

- Evidence Bundle -03 `composed/v1` member keys (#663): under `controller_binding` and `same_key`, a member Bundle's key comes from its root record's verified producer signature or, for a root record with neither `signature` nor `key_id`, from the Bundle's checkpoint signer when the record's identity and its own membership under that checkpoint hold, at the checkpoint's time. A present signature that fails never falls back, and a key is never read from a value the record states, so `controller_binding`'s `pointer` is optional and, when present, must select that key. Every such join reports each member's key source (`record_signature`, `log_checkpoint`, `history` or `none`). A block that -02 rules linked through a key its root record merely names becomes `not_derivable`. Python, Go, TypeScript and Rust implement it; `vectors/bundle/composed-key-source/` (18 cases) pins it, and the `controller_binding` and History vectors gain the reported key sources.

- Spec: draft-06 no longer cites a CPB Artifact Type registry, which CPB does not define (#412). It
  declares one artifact type, `agent-action-capsule` (`digest_alg` `"SHA-256"`, `digest` the cited
  Capsule ID), and accepts every other `references[].type` only through a declaration a citing
  profile names by stable normative reference, of which a deployment may accept a subset. The
  verifiers accept only `agent-action-capsule`: check 8 reports a well-formed `references` entry of
  any other type as the new informational finding `reference_type_unresolved` (CPB Unresolved, cause
  `context`). It never rejects, and `ok` does not change. Python, Go and TypeScript report it; the
  vectors `reference-unknown-type-algorithm`, `reference-same-hex-other-type`,
  `reference-unregistered-capsule-token` and the two `pos-provenance-mode-witnessed-corroborated`
  vectors now expect it, the new vector `reference-undeclared-type` pins it, and
  `reference-undeclared-type-malformed` pins that a malformed reference is reported by check 1 only.

- Removed: the vendored CPB registry snapshots (`cpb_registry.json` and `cpb_provisional.json` in
  Python, `cpb_provisional.json` in Go and TypeScript), the `vendor_cpb_registry.py` refresh script,
  the Python `load_cpb_provisional_values` and `find_cpb_provisional` functions, the
  `AAC_CPB_PROVISIONAL_PATH` override, the Go `registries.ProvisionalValues` function, the Go check-8
  `registry_snapshot_unavailable` warning and the check-8 `known_provisional_registry_value` finding
  (#418). CPB does not authorize artifact-type discovery from a registry snapshot. The bundled
  snapshot listed no capsule field values since #602, so it produced that finding for no input; in
  Python, a caller-supplied snapshot through `AAC_CPB_PROVISIONAL_PATH` still could, and no longer
  does.

- Spec, -06 in-tree (AAC#321): the deferral binding rule. A Capsule chained `supersedes` to an
  open item (`deferred`, `needs_decision`, `hitl_dispatched`, `escalated`, `blocked`) or to an
  `expired` one carries the parent's `action_id`. An `executed` closure, and any Capsule in that
  chain that carries an Effect Record, also carries the `effect.type` and, when present, the
  `request_digest` of the first Effect Record up the chain of open and `expired` parents, so an
  escalation or expiry in between cannot change the effect a decider was asked to approve. Each Capsule on that chain is
  resolved by recomputing its `capsule_id`, never by a carried value alone. A violation fails Class 1 check 6;
  the spec also leaves a violating Capsule out of the open-items predicate and out of the
  earliest-authoritative choice among concurrent supersedes. When the parent, or an earlier
  Capsule on that chain, is in the store only as an identifier or does not recompute, the rule is
  reported as not evaluated (info). `action_id`
  is now shared by every Capsule that records the same action, and a `planned` effect MAY carry
  `request_digest` (the request the decider is asked to dispose). Breaking for a store in which a
  deferral was closed by a Capsule for another action or another effect, which verified before;
  `spec_version` is unchanged.

- Vectors: `pos-supersedes-chain` and `pos-concurrent-supersedes` now close their parent with its
  own `action_id` (new `capsule_id`s); twenty-three new store cases in `vectors/capsule/` (five
  `pos-supersedes-*`, eighteen `neg-supersedes-*`).

- Python, Go, TypeScript: verifying a store (`verify_store`, `VerifyStore`, `verifyStore`, or a
  single Capsule with a store) enforces the rule: codes `supersedes_action_mismatch`,
  `supersedes_effect_type_mismatch` and `supersedes_request_digest_mismatch` (check 6, error), and
  `deferral_binding_not_evaluated` (check 6, info). A violating supersedes is never chosen as the
  authoritative one, so a later bound closure carries no `concurrent_supersedes` finding. None of
  the implementations computes the open-items set. TypeScript's `verifyStore` passes the Capsules
  themselves, not an id `Set`, to `verifyClass1`. Python's `verify` reads a one-shot store iterable
  once, and `EffectRecord(status="planned")` accepts `request_digest`.

- Spec: `spec/standard-history-v0.md` §10 adds open point SH-19 (agent-action-capsule#505): the
  outcomes of each role's deals. `/1` to `/4` keep `roles` and `outcomes` as separate tallies; the
  split is not adopted until a reader of a card needs it, and would be a new token. Not normative; no
  card member, counting table, pack, vector or wire form changes.

- Evidence Bundle -03 `composed/v1` carried signature profiles (#676): three opt-in profiles in which a verifier checks the signature of a refusal or an artifact response that a member carries. They are `three-member-refusal/v1` (`sig` over `{issued_at, reason, request_digest}`, the evidence-interop/0 and /1 refusal signing input), `whole-refusal/v1` (`signature` over the refusal without `signature`) and `digest-bound-artifact-response/v1` (`sig` over the five response members plus `type` `evidence-artifact-response/v1`). The members a refusal or response carries decide its profile. Each signature is `verified`, `invalid` or `signature_unverified` (nothing to check), with strict Ed25519. They are registered in `REGISTRY.md` §14 and pinned by `vectors/bundle/composed-signature-profiles/` (50 cases). Python, Go, TypeScript and Rust export one verifier per profile and two dispatching verifiers, any of which a caller may pass as the composed refusal or response signature hook. A per-profile verifier reports an object read in another profile, or in none, as `signature_unverified`. Without a hook, behavior is unchanged. TypeScript `ComposedOptions` and `VerifyBundleOptions` gain the `refusalSignature` and `responseSignature` hooks.

- Standard History `/3` and `/4`: a deal's `agreed_at` MUST NOT be later than its first witnessed time by more than 300 seconds, the first witnessed time being the earliest registration time from a witness its agreement names for any of the holder's own records of the deal, the other side's not read (`spec/standard-history-v0.md` §11.2 "Agreed no later than witnessed", #696). A host refuses a card it cannot fill that way; a verifier that forms the deal entries from the handed-over shelf reports `counts_recompute` `FAIL` for such an entry. A deal with no first witnessed time is not checked. No member, counting rule, document or vector changes, so both tokens stay; a verifier from before this change passes such a card, so a reader that needs the check uses a verifier that applies it.

- Standard History `/3` and `/4`: a deal's `disputes` are read as of `T`, the anchor's time, like its row results (`spec/standard-history-v0.md` §11.1 "One card, one time", evidencebook#1081). A dispute, a withdrawal or a resolution whose record has a time after `T` does not yet exist, by the same test EBL's row rule applies to every record, so a card's dispute tally and its row results read the same records. A verifier that forms the deal entries from the handed-over shelf forms the disputes the same way. No member, counting rule, schema or vector data changes, so both tokens stay; a verifier from before this change passes a card whose dispute tally reads a record from after its anchor.

- Strict Ed25519 for `evidence-commitment/1` and `countersign/v1` (#677). Evidence Bundle -03 defines strict Ed25519 once, in its Conventions section, in the capsule draft's working-revision words: the key and R canonical and not of small order, S below the group order, and the cofactorless equation. The carried signature profiles and `countersign/v1` verification step 2 cite it. The evidence-commitment carrier binding verifies a commitment's `sig` with that rule, so a failing one is `commitment_signature`. New vectors cover a small-order key (R = [r]B, failing only the key condition) and an identity R, in `vectors/adapters/evidence-commitment-carriers/` (36 cases) and `vectors/bundle/producer-key/` (10 cases). A lenient verifier accepts each of them. The Python checks of both sets now verify strictly; TypeScript's `countersign/v1` check already did.

- Evidence Result v0: an optional, display-only claim member `subject_bundle` (`spec/evidence-result-v0.md` §4.5, #673), a digest-ref naming, by its bundle digest (the Evidence Bundle draft's), the one exact Evidence Bundle that shows the claim's subject, such as an exchange's receipt beside the claims that judge the exchange. A reader that shows a carried Bundle as the claim's compares bundle digests: a match is still verified on its own, a different Bundle is never shown as the claim's, a named Bundle that is not carried is said to be not carried, and an absent member binds nothing. A verifier never reads it to decide anything. The schema, its Go copy, Go `evidenceresult.Claim.SubjectBundle`, TypeScript `ResultClaim.subjectBundle` and `subjectBundleBinding` carry it; one positive and five negative vectors plus `vectors/evidence-result/binding/subject-bundle.json` pin it. A validator from before this change rejects a claim carrying `subject_bundle`, so a producer writes it only once its readers update.

## go 0.25.0 — 2026-11-27

Tag `go/v0.25.0`. The pull requests that changed `go/` since `go/v0.24.0`:

- feat(evidence-result): optional display-only claim member subject_bundle (#673) (#674)

- feat(ish): inference-service-history/1 withholds a total that pins withheld models (SH-8) (#671)

- spec(bundle-04): strict Ed25519 for the category_coverage signature (#680) (#703)

- spec(registry): deprecate history_card/1 as an asked form and standard_history/2 (#706) (#710)

- feat(bundle-03): composed/v1 carried signature profiles (#676) (#678)

- fix(spec): bind a supersedes closure to the action its deferral was about (#321) (#660)

- spec: cut Settlement Records -01 and Evidence Layer -01 (I-D cut 2026-11-21) (#661)

- fix(spec): declare artifact types per CPB; drop the vendored CPB registry (#650)

- fix(bundle-03): member keys from verified signatures or the log checkpoint (#663) (#666)

- feat(bundle-03): composed/v1 History members and the same_key join (#537) (#664)

- feat(evidence-result): optional display-only claim member reason (#657) (#658)

- feat(spec): person signature v0, the person's own key beside an approval record (#627) (#656)

The changes, from the changelog fragments folded in this release, and the entries that changed no Go package directory:

- Evidence Result v0: an optional, display-only claim member `reason` (`spec/evidence-result-v0.md` §4.4, #657), one lowercase token naming why a requirement claim is unavailable or why its grade stopped short of `countersigned`. Four registered tokens (`capsule_signature_did_not_verify`, `capsule_signer_not_trusted`, `counterparty_leg_signature_did_not_verify`, `counterparty_leg_signer_not_trusted`), each bound to the claims it may appear on. A producer writes only registered tokens; a reader accepts an unregistered one (from a later revision) and shows it raw. A verifier never reads it to decide anything, and a renderer labels it as the producer's statement. The schema, its Go copy, Go `evidenceresult.Claim.Reason` and TypeScript `ResultClaim.reason` / `reasonKind` (with `REASON_KINDS`) carry it; two positive and eight negative vectors in `vectors/evidence-result/` pin it. A validator from before this change rejects a claim carrying `reason`, so a producer keeps its `x-` reason member until its readers update.

- Spec: Person Signature v0 (`spec/person-signature-v0.md`, informational). A person's signature,
  made with the person's own key, over the digest of a record that another party signed, carried
  beside the record in `person_signatures`, never inside it. The first key type is `webauthn`: an
  assertion whose challenge is `person-signature/0:<record_digest>`, checked offline against the
  person keys, relying party id and origins the using profile supplies. A record without one reads
  `NOT_PRESENT`, "not signed by the person". Conformance vectors: `vectors/person-signature-v0/`
  (55 cases) with a Python generator and an independent evaluator test (#627).

- Evidence Bundle -03 `composed/v1`: a History answer can be a member (#537). It is an `artifact` member whose body is `history`: the evidence-interop envelope as received and the anchor checkpoint its `anchor.digest` names, with the envelope's digest as the member digest. A verifier checks the envelope signature, the artifact, request and card-anchor digests and the anchor checkpoint, never the card's counts, and a History that passes has a join view: its responder key and anchor time. A new join basis, `same_key`, ties a party's History to its own half of an exchange: a member Bundle's key is read only from its root record's verified producer signature, never through a pointer, and an agreement is always redundant. `controller_binding` also derives with a History member, two Histories included. For a join between a History and a root record the verifier reports both times and whether the History's is before, equal to or after the record's, as facts with no join state. Python, Go, TypeScript and Rust implement it, and `vectors/bundle/composed-history/` (30 cases) pins it, with an independent Python re-derivation and the cross-language interlock. A verifier from before this change reads a `same_key` join as malformed and a `history` member as carrying no body, so a producer adds either only once -03 is posted.

- Spec, clarifications of verifier output in -06 (AAC#89, AAC#105): a `references` target is
  identified by its whole typed digest `{type, digest_alg, digest}`, and only an
  `agent-action-capsule`/`SHA-256` entry can duplicate the chain parent (§xref). Class 1 now says
  that a fail-closed declaration still reports the other checks and the derived modes, except the
  format-4-only `references` checks; that a verifier with no store reports the store-level chain
  checks as not run (info); that a later concurrent supersedes is info; and that only overclaims
  are reported. §everyverdict states that the every-verdict requirement binds the producer and
  cannot be checked from the Capsules a verifier holds. The Python, Go, TypeScript and Rust
  verifiers already behave this way, and no vector expectation changes. The capsule vectors
  README now lists every member removed for the Capsule ID.

- Spec: `spec/bilateral-attestation-mapping-v0.md` (informational, pre-Internet-Draft) maps the
  records two producers seal for a two-party exchange onto
  `draft-mih-agent-bilateral-attestation-03`: a compute-exchange plugin's settlement legs, its
  session agreement and its payment lifecycle records, and every record type of both versions of
  a marketplace plugin's deal record profile (v0 and v1), with the countersign and cadence of the core it builds on.
  Each row is a `draft-mih-agent-settlement-records-01` leg, an interop-profile acceptance record,
  plugin-local or not emitted, and names its nearest BA object and what it lacks to be one. Findings: no record
  either producer seals today is a BA object; countersign and cadence do not fit BA without loss; the cadence chain matches the Evidence
  Bundle `-03` `parent-log-witness/v1` kind link for link, and the mapping lists every member
  cadence lacks or adds against it, and bundles already sealed under the cadence name are
  read by a plugin-side verifier, not re-carried; BA
  has no slot for intent, and an optional digest reference carries it with no new member; the
  negotiation trail is plugin-local in both versions, though v1 signs each party's own moves; the
  agreed terms verify without the trail only as an SR terms leg cited by the other side, which v1
  carries on an offer with one payment row; the v1 agreement pair is not a BA exchange; and v1 seals
  no delivered leg, so the core is complete at neither version of the deal profile. It changes no draft and
  registers nothing.

- Spec: Evidence Bundle -03 states what a clean-room verifier had to infer (AAC#460). A new "Wire
  Forms" section gives the members of `checkpoint` mapped to the signed COSE claims and the fold of
  `root`, `range_root` and `prev_root`; a record's log entry (its `capsule_id`) and MMR leaf; the
  JSON forms of `inclusion_proof` and `range_proof`, with the order of a range proof's `witness`;
  and a record's local `signature` and `key_id`. "Citation Closure" now says a supplied record the
  closure does not reach neither passes nor fails graph closure.

- Evidence Bundle -03 `composed/v1` member keys (#663): under `controller_binding` and `same_key`, a member Bundle's key comes from its root record's verified producer signature or, for a root record with neither `signature` nor `key_id`, from the Bundle's checkpoint signer when the record's identity and its own membership under that checkpoint hold, at the checkpoint's time. A present signature that fails never falls back, and a key is never read from a value the record states, so `controller_binding`'s `pointer` is optional and, when present, must select that key. Every such join reports each member's key source (`record_signature`, `log_checkpoint`, `history` or `none`). A block that -02 rules linked through a key its root record merely names becomes `not_derivable`. Python, Go, TypeScript and Rust implement it; `vectors/bundle/composed-key-source/` (18 cases) pins it, and the `controller_binding` and History vectors gain the reported key sources.

- Spec: draft-06 no longer cites a CPB Artifact Type registry, which CPB does not define (#412). It
  declares one artifact type, `agent-action-capsule` (`digest_alg` `"SHA-256"`, `digest` the cited
  Capsule ID), and accepts every other `references[].type` only through a declaration a citing
  profile names by stable normative reference, of which a deployment may accept a subset. The
  verifiers accept only `agent-action-capsule`: check 8 reports a well-formed `references` entry of
  any other type as the new informational finding `reference_type_unresolved` (CPB Unresolved, cause
  `context`). It never rejects, and `ok` does not change. Python, Go and TypeScript report it; the
  vectors `reference-unknown-type-algorithm`, `reference-same-hex-other-type`,
  `reference-unregistered-capsule-token` and the two `pos-provenance-mode-witnessed-corroborated`
  vectors now expect it, the new vector `reference-undeclared-type` pins it, and
  `reference-undeclared-type-malformed` pins that a malformed reference is reported by check 1 only.

- Removed: the vendored CPB registry snapshots (`cpb_registry.json` and `cpb_provisional.json` in
  Python, `cpb_provisional.json` in Go and TypeScript), the `vendor_cpb_registry.py` refresh script,
  the Python `load_cpb_provisional_values` and `find_cpb_provisional` functions, the
  `AAC_CPB_PROVISIONAL_PATH` override, the Go `registries.ProvisionalValues` function, the Go check-8
  `registry_snapshot_unavailable` warning and the check-8 `known_provisional_registry_value` finding
  (#418). CPB does not authorize artifact-type discovery from a registry snapshot. The bundled
  snapshot listed no capsule field values since #602, so it produced that finding for no input; in
  Python, a caller-supplied snapshot through `AAC_CPB_PROVISIONAL_PATH` still could, and no longer
  does.

- Spec, -06 in-tree (AAC#321): the deferral binding rule. A Capsule chained `supersedes` to an
  open item (`deferred`, `needs_decision`, `hitl_dispatched`, `escalated`, `blocked`) or to an
  `expired` one carries the parent's `action_id`. An `executed` closure, and any Capsule in that
  chain that carries an Effect Record, also carries the `effect.type` and, when present, the
  `request_digest` of the first Effect Record up the chain of open and `expired` parents, so an
  escalation or expiry in between cannot change the effect a decider was asked to approve. Each Capsule on that chain is
  resolved by recomputing its `capsule_id`, never by a carried value alone. A violation fails Class 1 check 6;
  the spec also leaves a violating Capsule out of the open-items predicate and out of the
  earliest-authoritative choice among concurrent supersedes. When the parent, or an earlier
  Capsule on that chain, is in the store only as an identifier or does not recompute, the rule is
  reported as not evaluated (info). `action_id`
  is now shared by every Capsule that records the same action, and a `planned` effect MAY carry
  `request_digest` (the request the decider is asked to dispose). Breaking for a store in which a
  deferral was closed by a Capsule for another action or another effect, which verified before;
  `spec_version` is unchanged.

- Vectors: `pos-supersedes-chain` and `pos-concurrent-supersedes` now close their parent with its
  own `action_id` (new `capsule_id`s); twenty-three new store cases in `vectors/capsule/` (five
  `pos-supersedes-*`, eighteen `neg-supersedes-*`).

- Python, Go, TypeScript: verifying a store (`verify_store`, `VerifyStore`, `verifyStore`, or a
  single Capsule with a store) enforces the rule: codes `supersedes_action_mismatch`,
  `supersedes_effect_type_mismatch` and `supersedes_request_digest_mismatch` (check 6, error), and
  `deferral_binding_not_evaluated` (check 6, info). A violating supersedes is never chosen as the
  authoritative one, so a later bound closure carries no `concurrent_supersedes` finding. None of
  the implementations computes the open-items set. TypeScript's `verifyStore` passes the Capsules
  themselves, not an id `Set`, to `verifyClass1`. Python's `verify` reads a one-shot store iterable
  once, and `EffectRecord(status="planned")` accepts `request_digest`.

- Spec: `spec/standard-history-v0.md` §10 adds open point SH-19 (agent-action-capsule#505): the
  outcomes of each role's deals. `/1` to `/4` keep `roles` and `outcomes` as separate tallies; the
  split is not adopted until a reader of a card needs it, and would be a new token. Not normative; no
  card member, counting table, pack, vector or wire form changes.

- Evidence Bundle -03 `composed/v1` carried signature profiles (#676): three opt-in profiles in which a verifier checks the signature of a refusal or an artifact response that a member carries. They are `three-member-refusal/v1` (`sig` over `{issued_at, reason, request_digest}`, the evidence-interop/0 and /1 refusal signing input), `whole-refusal/v1` (`signature` over the refusal without `signature`) and `digest-bound-artifact-response/v1` (`sig` over the five response members plus `type` `evidence-artifact-response/v1`). The members a refusal or response carries decide its profile. Each signature is `verified`, `invalid` or `signature_unverified` (nothing to check), with strict Ed25519. They are registered in `REGISTRY.md` §14 and pinned by `vectors/bundle/composed-signature-profiles/` (50 cases). Python, Go, TypeScript and Rust export one verifier per profile and two dispatching verifiers, any of which a caller may pass as the composed refusal or response signature hook. A per-profile verifier reports an object read in another profile, or in none, as `signature_unverified`. Without a hook, behavior is unchanged. TypeScript `ComposedOptions` and `VerifyBundleOptions` gain the `refusalSignature` and `responseSignature` hooks.

- Go: the public package `ed25519strict` exposes the module's strict Ed25519 rule (`ed25519strict.Verify`), so a verifier outside the module applies the same rule rather than a copy.

- Inference-Service History `inference-service-history/1` (#616, SH-8): `/0` with one more complementary rule. A table's total is withheld `complementary`, even when it is under the floor, where two or more of its cells are withheld `below_floor` and the total less its published cells is their number or that number times (`floor` − 1), the sums that fix each of them; a cell is listed only for a value the period counted, and a node serving `/1` Standard Histories serves no `/0` ones under the same key, nor `/1` ones under a key that has served `/0` ones; `/1` is served under `evidence-interop/1` only. `/0` is frozen: its rules, counting table, wording pack and vectors keep their bytes. New History frame documents for `/1`, and the vector set `vectors/inference-service-history-v1/` (13 cases). Go's `inferencehistory` adds `Profile1` and checks the rule under it.

- Registry: `spec/REGISTRY.md` §16 gains a "Deprecated derivations" table (action-state-group/agent-action-capsule#706). `history_card/1` is deprecated as an asked form: a new request asks `history_card/2`, while `history_card/1` stays the card an Inference-Service History answer embeds and the standalone artifact a requester compares it with (ISH §5.2). `standard_history/2` is deprecated; its replacement revision will be named once registered. Both stay registered and every card under them still verifies; no definition, vector or code changes.

- Standard History `/3` and `/4`: a deal's `agreed_at` MUST NOT be later than its first witnessed time by more than 300 seconds, the first witnessed time being the earliest registration time from a witness its agreement names for any of the holder's own records of the deal, the other side's not read (`spec/standard-history-v0.md` §11.2 "Agreed no later than witnessed", #696). A host refuses a card it cannot fill that way; a verifier that forms the deal entries from the handed-over shelf reports `counts_recompute` `FAIL` for such an entry. A deal with no first witnessed time is not checked. No member, counting rule, document or vector changes, so both tokens stay; a verifier from before this change passes such a card, so a reader that needs the check uses a verifier that applies it.

- Standard History `/3` and `/4`: a deal's `disputes` are read as of `T`, the anchor's time, like its row results (`spec/standard-history-v0.md` §11.1 "One card, one time", evidencebook#1081). A dispute, a withdrawal or a resolution whose record has a time after `T` does not yet exist, by the same test EBL's row rule applies to every record, so a card's dispute tally and its row results read the same records. A verifier that forms the deal entries from the handed-over shelf forms the disputes the same way. No member, counting rule, schema or vector data changes, so both tokens stay; a verifier from before this change passes a card whose dispute tally reads a record from after its anchor.

- Evidence Bundle -04 (new working revision; -03 is posted): the `category_coverage` signature is verified with strict Ed25519, so `category_coverage_signature` is `FAIL` for a signature that fails only a strict condition (#680). The four implementations already verified it this way, so verifier output does not change. `vectors/bundle/category-coverage/` gains `neg-signature-small-order-key` (R = [r]B, failing only the small-order key condition) and `neg-signature-identity-r` (36 cases). A lenient verifier accepts each of them.

- Go: `go/ed25519strict` tests run the public `Verify` over the `strict-*` cases of `vectors/bundle/producer-key/` (countersign/v1) and `vectors/adapters/evidence-commitment-carriers/` (evidence-commitment/1). Each is refused, while `crypto/ed25519.Verify` alone accepts it (#677).

- Evidence Result v0: an optional, display-only claim member `subject_bundle` (`spec/evidence-result-v0.md` §4.5, #673), a digest-ref naming, by its bundle digest (the Evidence Bundle draft's), the one exact Evidence Bundle that shows the claim's subject, such as an exchange's receipt beside the claims that judge the exchange. A reader that shows a carried Bundle as the claim's compares bundle digests: a match is still verified on its own, a different Bundle is never shown as the claim's, a named Bundle that is not carried is said to be not carried, and an absent member binds nothing. A verifier never reads it to decide anything. The schema, its Go copy, Go `evidenceresult.Claim.SubjectBundle`, TypeScript `ResultClaim.subjectBundle` and `subjectBundleBinding` carry it; one positive and five negative vectors plus `vectors/evidence-result/binding/subject-bundle.json` pin it. A validator from before this change rejects a claim carrying `subject_bundle`, so a producer writes it only once its readers update.

## ts 0.16.0 — 2026-11-22

Tag `ts/v0.16.0`. The pull requests that changed `ts/` since `ts/v0.15.0`:

- feat(evidence-result): optional display-only claim member reason (#657) (#658)

The changes, from the entries listed under Unreleased since `ts/v0.15.0`: the ones that changed the TypeScript package, and those that changed no package directory (spec, vectors, examples). The Person Signature v0 entry changed the Go and Python packages and stays under Unreleased:

- Evidence Result v0: an optional, display-only claim member `reason` (`spec/evidence-result-v0.md` §4.4, #657), one lowercase token naming why a requirement claim is unavailable or why its grade stopped short of `countersigned`. Four registered tokens (`capsule_signature_did_not_verify`, `capsule_signer_not_trusted`, `counterparty_leg_signature_did_not_verify`, `counterparty_leg_signer_not_trusted`), each bound to the claims it may appear on. A producer writes only registered tokens; a reader accepts an unregistered one (from a later revision) and shows it raw. A verifier never reads it to decide anything, and a renderer labels it as the producer's statement. The schema, its Go copy, Go `evidenceresult.Claim.Reason` and TypeScript `ResultClaim.reason` / `reasonKind` (with `REASON_KINDS`) carry it; two positive and eight negative vectors in `vectors/evidence-result/` pin it. A validator from before this change rejects a claim carrying `reason`, so a producer keeps its `x-` reason member until its readers update.

## python 0.19.0 — 2026-11-21

Tag `python/v0.19.0`. The pull requests that changed `python/` since `python/v0.18.0`:

- feat(spec): register a Standard History card on a SCITT transparency service (#639) (#641)
- feat(vectors): record push carriage vectors over MCP and A2A (RP-1) (#632)
- feat(spec): give the ranged checkpoints form its own token, checkpoint_range (#644) (#645)
- chore: re-vendor the CPB registry snapshots from scitt-payload-binding b4af581 (#642) (#643)

The changes, from the changelog fragments folded in this release, and the entries that changed no Python package directory (the witnessed checkpoint follow-up draft):

- Spec: a holder MAY register a Standard History card on a SCITT transparency service
  (`spec/standard-history-v0.md` §13, #639). A card statement is a Transparent Statement under the
  holder key over the SHA-256 of the card octets, with RFC 9942 Receipts in its `receipts` header,
  carried beside the card; the new check `card_registered` reports `PASS` when a Receipt by a service
  the relying party lists covers it, with the registration time when the Receipt carries one. It shows
  that the card existed by that time (a passing Receipt with no time shows only that the service
  logged the statement) and nothing else: `anchor_inclusion` stays `NOT_CHECKED` (IP P-13 stays open for
  cards), it does not show that the holder registered no other card (SH-18), and it does not
  check the counts. Opt-in; no card, token, counting table or wording pack changes. 49 vectors in
  `vectors/card-registration-v0/`.
- Python, Go and TypeScript: `check_card_registered` and `check_card_statement` (Go `CheckCardRegistered`, TypeScript `checkCardRegistered`) in the
  witness modules run those vectors.

- **Breaking** for readers of the unposted Evidence Request -03: the ranged checkpoints subject is now its own subject form, `checkpoint_range` with content `[a, b]` (`spec/draft-mih-agent-evidence-request-03`, §3.1 and §8.1.3), and `checkpoints` is again only the content-free form, exactly as posted in -02. A list of the forms a responder answers names each by its own token, so a responder whose full checkpoint list outgrows one answer stops listing `checkpoints` and still lists `checkpoint_range` and the history cards; the Privacy Considerations note what that tells a reader. `{"checkpoints": [a, b]}` is now `request_malformed`. The released Python 0.17.0 and 0.18.0 and Go 0.22.0 and 0.23.0 readers accept `{"checkpoints": [a, b]}` and reject `{"checkpoint_range": [a, b]}`; upgrade them together. Python adds `SUBJECT_CHECKPOINT_RANGE` and Go adds `SubjectCheckpointRange` (and drops `Subject.Ranged`); `SUBJECT_FORMS` and `SubjectForms` stay the six forms of -02's §3.1 table, so a manifest built from them for `evidence-interop/1`, which pins -02, names no token beyond that profile, and a list of the -03 forms adds the new constant. `vectors/evidence-request/checkpoints-range.json` is rewritten with the new token and two more MUST-reject request cases (`neg-checkpoints-content-range`, `neg-checkpoint-range-null`). ([#644](https://github.com/action-state-group/agent-action-capsule/issues/644))

- Add `vectors/record-push-v0/`, carriage vectors for the record push binding over MCP and A2A (RP-1): the `record_push` tool call and the A2A `Message`, strict base64url members, an error against an answer, how a sender classifies a reply, and the fixed tool definition and extension entry. They pin the carriage only, and no implementation runs them yet.

- The vendored CPB registry snapshots (`cpb_registry.json` in Python, `cpb_provisional.json` in Python, Go, TypeScript and Rust) are re-vendored from `scitt-payload-binding@b4af581`. The `mesh-inference-exchange` `reference` now reads "`action-state-group/capsule-emit-mesh` @ `9be03df`" with no dangling " —", and the `trace-trust-record` `reference` now carries its whole wrapped Reference field instead of its first line. Verifier output does not change. ([#642](https://github.com/action-state-group/agent-action-capsule/issues/642))

- Spec: `spec/witnessed-checkpoint-v0.md` (Informational, pre-Internet-Draft) defines the witnessed checkpoint follow-up between the two sides of a book: a stamp proof of `spec/shelf-forms-v0.md` with the witness receipts the holder holds for its shelf checkpoint (CLL `WitnessRecord`) and a CLL consistency proof from a shelf checkpoint the receiver kept, the receiver's checks and answer, an unauthenticated ask whose answer is always empty, and their carriage over MCP (the tool `witnessed_checkpoint`) and A2A, reusing `spec/bindings/record-push-v0.md`. No vectors yet (open point WC-1).

## ts 0.15.0 — 2026-11-21

Tag `ts/v0.15.0`. The pull requests that changed `ts/` since `ts/v0.14.0`:

- feat(spec): register a Standard History card on a SCITT transparency service (#639) (#641)
- chore: re-vendor the CPB registry snapshots from scitt-payload-binding b4af581 (#642) (#643)
- feat(spec): Evidence Request -03, history_card/2 and a checkpoints range (#630)
- refactor(ts): outcome-report matches the case record from its sealed fields (#343) (#612)
- feat: adopt checkpointed-local-log 0.9.0 (CLL -02 checkpoint sub) across four languages (#611)
- chore: drop the stale mesh-inference-exchange capsule_field_values from the CPB snapshots (#602) (#605)
- chore: re-vendor the CPB registry snapshots; drop the withdrawn jcs-n context (#600) (#601)
- fix!: verify producer signatures under jcs only; the withdrawn jcs-n is invalid (capsule-emit#447) (#599)
- feat(ts): verifyRetainedHead for ladder rung 6 (#513) (#592)

The changes, from the entries listed under Unreleased since `ts/v0.14.0`: the ones that changed the TypeScript package, and those that changed no package directory (spec, vectors, examples). Entries that changed only the Go or Python package are under `go` and `python`:

- Spec: Evidence Result v0's `ClaimType` gains `calibration` (`spec/evidence-result-v0.md` §4.1,
  AAC#548), the claim the outcome-report reader's calibration reading (#488) reads. It keeps every
  base field and carries no body; its `evidence[]` cites exactly one `calibration-summary/v1`
  record and otherwise only `human-rating/v1` records, a rule the Python reference checker and Go
  `evidenceresult.Check` enforce over the cited records. Additive: every Result that validated
  before still validates. Six vectors in `vectors/evidence-result/`.
- Spec, experimental: `spec/bindings/nostr-mailbox-v0.md`, a carriage of the `evidence-interop/0`
  exchange through a Nostr relay for a responder with no inbound reachability, with its adapter
  declaration `spec/adapters/nostr-mailbox-v0.md`, vectors in `vectors/adapters/nostr-mailbox/` and
  the drift workflow `nostr-mailbox.yml`. Not part of the profile; it defines no binding token.
  A reply that arrives after the requester has recorded an absence never rewrites that record: it
  is kept beside it as its own later fact, citing the request by the digest it signs (§5.3, vector
  `mailbox-late-reply-after-absence`). Event kinds 4700/4701 stay placeholders until a second,
  independent implementation exists.
- Spec, experimental: the Nostr mailbox binding and its adapter declaration re-pin to
  `evidence-interop/1` and ER `draft-mih-agent-evidence-request-02`, and cite ER -02's own A2A, MCP
  and carriage rules (ER §10.1 to §10.3). A requester SHOULD limit how many events not attributed to
  the mailbox it verifies by content for one request; an event beyond the limit is not a reply
  (§4.2, vector `mailbox-reply-by-content-limit`). The text also says that a failed request event
  is never refused `request_unauthenticated` (§4.1), and how ER -02's unavailable-window statements
  meet the mailbox's absence window (§5.3). `vectors/adapters/nostr-mailbox/` is regenerated
  against the `evidence-interop/1` corpus (15 cases).
- Spec, normative (AAC#529): `spec/interop-profile-v1.md` §5.2 and P-12 say a CBOR request is read
  only in core deterministic encoding with every item, ignored members included, in the JSON data
  model; anything else is `request_malformed`. This is what Rust and Python already enforce. Go:
  `ParseRequest` now refuses a CBOR request outside deterministic encoding or the data model at any
  depth, which it used to accept. New vectors `vectors/cbor-request-model/` (18 cases).
- Spec, experimental: `spec/bindings/evidence-commitment-carriers-v0.md`, one signed evidence
  commitment over three carriers: an attestation entry in a directory record's trust manifest (ARD,
  NANDA Index), an A2A Agent Card extension entry, and an addressable Nostr announce
  event (placeholder kind 34700). The verifier trusts only the commitment's own signature, staples
  and `issued_at`, binds it to a responder only through that responder's signed answers, and hands
  the stapled history cards to the asker's admission pack, which judges them; the binding adds no
  witness label or first-use pin of its own. Names the commitment's Nostr route
  `ask.nostr` (`mailbox_key`, `relays`), which settles the mailbox carriage's open points N-4 and
  N-5. Vectors in `vectors/adapters/evidence-commitment-carriers/` and the drift workflow
  `evidence-commitment-carriers.yml`. Not part of the profile; it defines no binding token.

- Settlement `wrapped_resigned` reads a signature under the leg key with the cofactored equation
  (AAC#494): the key canonical and not of small order, R a canonical encoding of any point, S below
  L, and `[8][S]B = [8]R + [8][k]A`, as `spec/draft-mih-agent-settlement-records-01.md` §8 rule 3
  now states. Before, Go, Python, TypeScript and Rust used strict Ed25519 here (#491), so a sealer
  that re-signed a wrapped object with its own leg key and an R of small or mixed order escaped the
  check; only the key's holder can make such a signature. Strict Ed25519 elsewhere is unchanged.
  New settlement vectors `neg-wrapped-object-resigned-identity-r` and
  `neg-wrapped-object-resigned-mixed-order-r` (26 cases); existing cases are byte-identical.
  Security Considerations adds that the absence of `wrapped_resigned` does not clear the sealer.
  Go adds `filippo.io/edwards25519` v1.2.0.

- `spec/adapters/README.md`: add the `nostr-mailbox-v0` declaration to the worked-examples table with its `{id, digest}` pair, and to the list of declarations in the directory.



- Spec, experimental: `spec/bindings/evidence-commitment-carriers-v0.md` adds a fourth carrier, §5.4 ERC-8004 (AAC#581): one `services[]` entry `{name: "evidence-commitment", endpoint, version, digest}` in an agent's registration file, read only when the file's `registrations[]` matches the agent it was reached from (`erc8004_registration`), with an `erc8004_entry` form check; no `supportedTrust` value is defined and the list is not read, and nothing uses the Reputation or Validation Registry. ERC-8004 is pinned at `ethereum/ERCs` `503591a6` in §2. `vectors/adapters/evidence-commitment-carriers/` gains fourteen cases, among them `four-carriers-one-commitment`. `examples/erc8004-base-sepolia/` registers an agent with the entry on the Base Sepolia Identity Registry and resolves an `agentId` to a verified commitment, handing its cards to `capsulectl verify --history`.

- Spec: `spec/adapters/erc-8183-v0.md` is a new adapter profile for ERC-8183 Agentic Commerce jobs (AAC#583). The job's `description` starts with the line `<contract_ref> sha256:<contract_digest>`. `deliverable` is the provider capsule's Capsule ID, and the evaluator's `reason` is the Capsule ID of a sealed `evaluation-report/v1` with one case citing that deliverable. `met` maps to `complete` and `not_met` to `reject`. For `not_evaluable` and `out_of_scope` the evaluator makes no call, and the job is refunded after expiry. A verifier reports seven checks as `native_check` results: `is_evaluation`, `reason_binding`, `capsule_verifies`, `contract_binding`, `contract_digest`, `deliverable_cited` and `verdict_call`. ERC-8183 is pinned at `ethereum/ERCs` `a078cab5`. The new `vectors/adapters/erc-8183/` has five passing jobs and twenty MUST-reject ones.


- Spec: Evidence Request `-02` ("The History Card") states that a `history_card/1` answers either the `checkpoints` subject or the `full_history` subject (action-state-group/agent-action-capsule#430). It records what the section already implied ("for the named evidence stream") and what the built-in derivation table and the vectors' `supported_derivations` already declare; `capsulectl verify --history` accepts both (action-state-group/capsule-cli#536).

- Spec: `evidence-interop/2` fixes the HTTP location of the evidence manifest at
  `/.well-known/evidence-manifest` (§11.4.2, P-70), an additive rule that changes no signing input:
  a `GET` returns the JCS serialization of the same manifest that the A2A `params` and the
  `evidence_manifest` result carry. `evidence-interop/1` stays frozen. The v2 vector
  `carriage-invariance` gains the HTTP copy, and `carriage-manifest-http-differs` and
  `carriage-manifest-http-not-jcs`, `carriage-manifest-http-wrong-media-type` and
  `carriage-manifest-http-duplicate-member` are new. The IANA well-known registration stays open. Closes #554.

- Spec: `evidence-interop/2` (`spec/interop-profile-v2.md`, AAC#438), written as the difference from
  `evidence-interop/1`, which is frozen at commit `5c2d42bc`. A refusal MAY carry `policy_digest`,
  the SHA-256 of the policy its responder declares, and under `evidence-interop/2` the refusal's
  signature covers it when present (§6.3, P-69). Without one the signing input is the ERV A7
  bytes. A refusal is checked under the identifier its request asks for, so `evidence-interop/0`
  and `/1` refusals, and every `/1` verifier, are unchanged: a `policy_digest` beside an A7 refusal
  binds nothing. 75 vectors in `vectors/interop-profile-v2/` (thirteen new: signed, absent, tampered,
  stripped, unsigned and malformed `policy_digest`, a `/1` refusal that still verifies, with and
  without an unsigned `policy_digest`, the v2 signing input answering a `/1` request, and a signed
  `policy_digest` checked by a `/1`-only verifier, and, under an identifier the verifier does not
  implement, an unbound, a signed and a malformed signed `policy_digest`) and 2 in
  `vectors/interop-profile-v2-requirement-facts/`.

- Spec: the Outcome level of the Personal-Agent History Profile
  (`spec/personal-agent-history-outcome-v0.md`) carries tick paths. Its one-file History (§11) gains
  the `tick_paths` member, as PH §8.2 defines it, so a History whose anchor tick commits to a stream
  through an earlier tick has a carriage at this level; a file with any other member, or a
  `tick_paths` value not of PH §8.3's form, is not a History at this level. As at the Basic level,
  the tick path check is not a History property and never changes acceptance or a claim (§8.2), and
  a verifier shows each path's status (§9) (action-state-group/agent-action-capsule#580). Four new
  cases in `vectors/personal-history-outcome-v0/` (29 in all): `multi-stream-earlier-tick`,
  `mutant-tick-path-consistency-changed`, and two files that are not a History at this level,
  `not-a-history-other-member` and `not-a-history-tick-path-other-member`, whose `expected` holds
  only `"not_a_history": true` and an empty `fails`.

- Spec: Evidence Bundle `-03` working revision (`spec/draft-mih-zhang-agent-disclosure-bundle-03.md`) defines and
  registers the `parent-log-witness/v1` extension kind (action-state-group/agent-action-capsule#347): a chain from the
  Bundle's checkpoint, or an earlier checkpoint of the same log with a consistency proof, through a salted leaf of a
  Merkle tree whose root is an entry of a parent log signed by the same key, to witness receipts over the parent
  log's checkpoint. The verifier checks every link, names one finding per broken link, and computes the extent
  (entries witnessed of entries in the log) itself. A receipt over the parent checkpoint is never one over the
  Bundle's checkpoint. Additive: a Bundle without the block verifies as before. 36 vectors in
  `vectors/bundle/parent-log-witness/`.
- Python, Go, TypeScript and Rust: strict Bundle verification checks a `parent-log-witness/v1` block under the
  caller's witness directory and reports it beside the claims (`parent_witness`, `ParentWitness`, `parentWitness`);
  only a failure changes the verdict, and the kind's extension result carries its status in strict mode.
- TypeScript: the verification page model lists a checkpoint witnessed through a parent log with its extent, and no
  longer calls a checkpoint self-witnessed when a strict witness check passed.
  `buildVerifiedBundleContext` takes a `witnessDirectory` option, passed to its strict check, so a page can show
  a witnessed checkpoint at all; without one every receipt stays `withheld`, as before.
- Bundles already issued with capsulectl's private `x-cadence-witness/v0` block are not read as
  `parent-log-witness/v1`: the core still shows their checkpoint as self-witnessed until capsulectl writes the
  registered kind (action-state-group/capsule-cli#356).

- Spec: the Personal-Agent History Profile v0 (`spec/personal-agent-history-profile-v0.md`) settles
  five readings of its Basic level (action-state-group/agent-action-capsule#328). An anchor tick may
  commit to a stream through an earlier tick of the same tick log when the History carries that
  stream's tick path, a new optional `tick_paths` member of the §8.2 file with its own check (§2,
  §8.3, PA-16); the check is not a History property and never changes acceptance. The host states
  its correlation rule, which may hold only a deal's steps and need not use `subject_ref`, and a
  History never borrows a completeness proof built for another set (§3.1, PA-17). PA-6 is the
  choosing party's obligation, and a holder never selects a deal reference of unknown source (§4.5).
  Read members are the values sealed in the record's header, never mapped at answer time (§3,
  PA-18). `artifact_form` now requires an Artifact that is exactly JCS and each entry value in its
  §4.3 form: IP §5.2 times for `committed_at` and `event_time_claim`, and EL §4.1's vocabulary for
  `epistemic_type`. The Outcome level applies the same entry forms through its references to PH.
  Nine new cases in `vectors/personal-history-basic-v0/` (23 in all). `personal_history_basic/1`
  keeps its name and its counting table and wording pack bytes.

- Spec: `spec/standard-history-v0.md` closes SH-3 (action-state-group/evidencebook#211): how a recipient is handed what `counts_recompute` needs. The carriage is one `evidence-bundle/v2` per log the anchor commits, with no new member, derivation or token; `counts_recompute` is evaluated only when coverage is shown (every leaf of every committed log, none withheld), recomputes over the card's own `window` and no longer needs the policy, and is `NOT_CHECKED` otherwise. A salted or sparse anchor tree cannot show coverage yet (new open point SH-10). Normative; the Python and Go `check` take the window from the card, and `vectors/standard-history-v0/` gains `person-3-months-without-policy` and `window-not-in-policy-counts-match` and changes `window-not-in-policy`.

- Spec: `standard_history/2` counts agreed deals whose amount the holder's records do not give (action-state-group/agent-action-capsule#516). Its card is `standard_history/1`'s with one more tally, `unpriced` (`of`, `held`, `did_not_hold`, `undecided`): such a deal counts in every total and in no value band, so leaving out an amount never hides a deal. `/1` is unchanged and still cannot count one; a host refuses `/1` instead of leaving the deal out. New counting table and wording pack `spec/history-frame/standard-history-2-*.json`, registry row in `spec/REGISTRY.md` §16, and ISH §6.1 item 8 now forbids a `/2` card beside an ISH Standard History as it does `/1`. Vectors: `vectors/standard-history-v0/vectors-2.json` (12 cases); `vectors.json` is unchanged. Python `standard_history.check_card` and `derive_card` take `derivation=`; Go `standardhistory` gains `CheckAs`, `DeriveAs`, `Derivation2` and `Deal.Unpriced`. Additive: existing `/1` callers are unaffected.

- **`examples/erc8004-base-sepolia`.** `resolve` takes `--counterparty-key` and `--checkpoint-key` and passes them to `capsulectl`, and exits with `capsulectl`'s status, or 3 when the cards were not checked. The README explains why a commitment's staple is `NOT_ACCEPTED` (#581).

- Examples: `examples/erc8183-base-sepolia/` runs ERC-8183 jobs under `spec/adapters/erc-8183-v0.md` on Base Sepolia, with the recorded run of one `complete` job and one `not_evaluable` refund job, and a resolver that prints each hop and the seven checks (AAC#583).

- TypeScript: the package and browser entries export `verifyRetainedHead` and the types `LogHead` and `RetainedHeadResult` (AAC#513): checkpoint consistency, meaning whether a log's current head extends a head the reader kept from an earlier look, given a consistency proof. The retained head is a verifier input, not a Bundle member; with none supplied the result is `not_present`, never `pass`. Additive; no spec or Bundle change. Vectors in `vectors/checkpoint-consistency/`.

- **Breaking** for pins: AAC adopts checkpointed-local-log 0.9.0 (CLL -02: the checkpoint CWT `sub` is the bare log id, constant per log; readers still accept the old `<log_id>#<mmr_size>` form). The Go dependency moves to CLL `go/v0.4.0`, the TypeScript dev and peer pin to `@action-state-group/cll` 0.4.0, the Rust crates to `checkpointed-local-log` 0.6.0, and the Python `bundle` extra to `checkpointed-local-log>=0.9.0`; upgrade CLL alongside AAC. The 24 bundle vector files are regenerated with the new subject, and Python, Go, TypeScript and Rust agree on them in the cross-language interlock. The `<0.9` CI cap (#609) is removed.

- The vendored CPB provisional snapshot (`cpb_provisional.json` in Python, Go, TypeScript and Rust) no longer lists the `mesh-inference-exchange` capsule field values `effect.type=inference_completion`, `effect_attestation=host_served_observed` and `chain.relation=follows`. They are registered as of the -05 revision, so check 8 already resolved them as seeded and never consulted the entries; verifier output does not change. `vendor_cpb_registry.py` drops the curated entry. ([#602](https://github.com/action-state-group/agent-action-capsule/issues/602))

- The `examples/erc8004-base-sepolia` README and `resolve` docstring now say a clean commitment staple exits 3 (verdict still `NOT_ACCEPTED`), a failed check or missing evidence exits 1 and the top-level `findings` repeats a staple's findings, as capsule-cli v0.1.0-rc36 or later (capsule-cli#549) reports. The example's minimum capsulectl is now v0.1.0-rc36. ([#591](https://github.com/action-state-group/agent-action-capsule/issues/591))

- `evaluation-report/v1` `Case` gains an optional `clause_ref`: the clause id, in the pinned contract, that the case answers. It is a grouping key only; judge or adjudicator words stay out of the `Case` (they belong in a separate cited record under the share gate). A validator on the earlier v1 schema refuses a report that carries it (`Case` is closed); this lands in place in `evaluation-report/v1`, as `out_of_scope` did (Steven confirmed, 2026-11-16), so producers emit `clause_ref` only to verifiers on the new schema. Adds a positive and a negative vector. ([#512](https://github.com/action-state-group/agent-action-capsule/issues/512))

- Spec: Evidence Request -03 (`spec/draft-mih-agent-evidence-request-03`, #629) registers
  `history_card/2`, the default first question, beside `history_card/1`, which is unchanged. A
  `/2` card lists the stream's first checkpoint, checkpoints 1, 2, 4, 8 and so on positions back
  from the anchor, and the latest W checkpoints (W from 1 to 64, stated in the card), each with its
  position, receipts and the consistency proof from the entry before it, so its size grows with
  the logarithm of the number of checkpoints. The `checkpoints` subject takes an optional range of
  checkpoint positions, so a requester can fetch the checkpoints between two listed entries. The
  derivation's row is in `spec/REGISTRY.md` §16.
- Vectors: `vectors/evidence-request/history-card-2.json` (37 cases and 42 position rows: a valid
  card over 1,100 checkpoints, a broken proof, a missing sample position, and a case for each
  check) and `vectors/evidence-request/checkpoints-range.json` (9 request and 9 resolution
  cases), both written from -03.
- Python, Go and TypeScript check a `history_card/2` card in Checkpointed Local Log form and give
  its positions: `agent_action_capsule.history_card` (`positions`, `check_history_card_2`);
  `evidencerequest.HistoryPositions` and `CheckHistoryCard2`; and `historyPositions` and
  `checkHistoryCard2`. The Python and Go request readers accept a ranged `checkpoints` subject,
  and a reply envelope signs and reads back the range: Go's `Subject` gains `Ranged`. Go's
  `Decide` has `history_card/2` built in beside `history_card/1` (`DerivationHistoryCard2`).
  TypeScript adds `decodeWellFormedItem`, the CBOR reader for a checkpoint's own octets. A history card over a ranged subject is refused
  `no_such_subject`, and a range that ends past the anchor's checkpoint position is refused
  `coverage_unsatisfiable`.

- New conformance set `vectors/inference-service-history-verdicts-v0/` (15 cases) for the optional `verdict_counts` member of the inference-service history profile (§4.3, §5.3; SH-14): one positive and fourteen negatives, built on the base set's Standard History, stated by hand and evaluated by an independent Python evaluator and by the Rust `inference_history` module. `check_artifact` now names the History property (`artifact_form`) in the errors it returned unnamed. Go, the Python library and capsule-engine do not read the member yet.

- The inference-service history profile's referee-verdict rules (§5.3) count a verdict about the node's exchange whoever asked the referee, the node or the other party, labelled with whose ask it was. The node counts every qualifying verdict its own log holds, not a list it keeps apart; a verdict held can be named by its digest so an omission can be found; and a verdict count is the count of one kind of check, signed by the checker. Adds open point SH-15.

- `spec/cpb-provisional-registry.md` now opens with a banner marking it historical and non-normative: CPB defines no artifact-type registry, so nothing in the file is registered or usable for verification. The rest of the file is unchanged ([#424](https://github.com/action-state-group/agent-action-capsule/pull/424)).

- **ts:** the outcome-report model no longer parses a benchmark pipeline's conversation-id layout (`benchmark:domain:<model>:task-N:trial-T`). With the reports withheld, a case record matches a conversation when it declares `urn:<conversation id>`, or when its own disclosed input states the case fields (`case.benchmark`, `domain`, `task_id`, `trial`, `agent_model`) that produce the conversation id and the action id it declares. A model-named id whose case input is not disclosed no longer resolves from the id alone (action-state-group/agent-action-capsule#343).

- Test vectors: `vectors/personal-history-basic-v0` is regenerated for the CLL 0.9 checkpoint format, where the checkpoint `sub` is the bare log id (`holder-stream-1`, `holder-tick-log`) instead of `<log id>#<MMR size>`. `producer/main.go` now writes the bare `sub`, moves to evidencebook's `Originals` API, pins `RefusalPolicySpecific` (the new library default is uniform) and gains a `-correlated` mode for evidencebook#453 that is not the corpus run, and the corpus pins evidencebook at `b2605f7f`, the CLL 0.9 adoption head (#622). Every `expected_pin`, anchor, reply signature and tick checkpoint in the corpus changes, as do the two derived corpora that read its `responder-run.json`, `personal-history-outcome-v0` and `coverage-declaration-v0`. Changed released files: `vectors/personal-history-basic-v0/` (all files), `vectors/personal-history-outcome-v0/{manifest.json,vectors.json}`, `vectors/coverage-declaration-v0/{manifest.json,vectors.json}`. Case ids and expected statuses are unchanged.

- Spec: `spec/bindings/record-push-v0.md` (Informational, pre-Internet-Draft) binds the record push of `spec/shelf-forms-v0.md` §6 to MCP (the tool `record_push`) and to A2A (an Agent Card extension and a `data` part): one push object carrying the record and the stamp proof as opaque base64url octets, and one answer object with the members of the evidencebook library's receive vectors. It fills open point SF-1 and leaves SF-2 to SF-9 open.

- Go, Python, TypeScript: producer-signature verification (`envelope.VerifyRecordSignature`, `verify_record_signature`, `verifyRecordSignature`, and strict Bundle verification through them) recomputes a record's Capsule ID under `jcs` only. A record with no `canonicalization_id`, a `null` one, or the withdrawn `jcs-n` is `invalid`; before, all three read it as `jcs-n` (chain dropped, null and empty members removed) and could grade it `authored`. Records signed over a `jcs-n` Capsule ID no longer verify. The spec already withdraws `jcs-n` (`draft-mih-scitt-agent-action-capsule-06`); the pinned vectors `authored-jcs-n` and `authored-jcs-n-declared` in `vectors/bundle/strict/` become `invalid-no-canonicalization` and `invalid-jcs-n-declared`, expecting `invalid`. `normalize` stays as a public helper. Maintainer decision: Ethan, 2026-11-13, "放弃" (give up). ([capsule-emit#447](https://github.com/action-state-group/capsule-emit/issues/447))

- The vendored CPB registry snapshots (`cpb_registry.json`, and `cpb_provisional.json` in Python, Go, TypeScript and Rust) are re-vendored from `scitt-payload-binding@fa57e7c`. The `agent-action-capsule` artifact type now lists only its `jcs` identifier context; the withdrawn `jcs-n` context (withdrawn 2026-08-18) is gone from the snapshot, and the type's status is `provisional` as the owner repository records it. `jcs-n` itself stays in the algorithm table as `withdrawn`. ([#600](https://github.com/action-state-group/agent-action-capsule/issues/600))

- Spec: `spec/shelf-forms-v0.md` (Informational, pre-Internet-Draft) writes down the shelf log forms the evidencebook library uses: the entry documents of a shelf log after its format switch (book fact, journal fact, stamp entry, format-switch marker), the salted commitments and openings a fact carries and which audience may have which opening, the stamp proof with its JSON encoding and the verifier's checks in order, and the record push with its answers. No binding to a protocol yet; open points SF-1 to SF-8.

- Spec: a new derivation token `standard_history/3` (`spec/standard-history-v0.md` §11, #620),
  beside `standard_history/1` and `/2`, which are unchanged in every member, rule, document and
  vector. A `/3` card counts the deals of a shelf log of book facts (`spec/shelf-forms-v0.md`) from
  each deal's term rows as of the anchor's time, in the three outcomes: only rows the holder owed
  make a deal `did_not_hold`, a ruling the holder did not honour comes first, a final unmet row
  comes before a dispute, and a row not reached or not yet final makes the deal `undecided` only
  after `did_not_hold`. It counts,
  among the deals that did not hold, those the holder remedied (`remedied`, a remedy made without a
  ruling included) and those where it did not honour a ruling (`not_honoured`), leaves out a deal
  whose agreement names witnesses with no time from them, tallies the deals not counted by reason,
  and carries the shelf log's `coverage_start`. Its counting table and wording pack are in `spec/history-frame/`
  (History frame §6.1), its row in `spec/REGISTRY.md` §16, and its 27 vectors in
  `vectors/standard-history-v0/vectors-3.json`.


- Spec: a new derivation token `standard_history/4` (`spec/standard-history-v0.md` §12, #634),
  beside `standard_history/1` to `/3`, which are unchanged in every member, rule, document and
  vector. A `/4` card is a `/3` card that leaves no deal out for want of a witness time: a started
  deal whose records hold no time from a witness its agreement names, or whose agreement names
  none, is counted and disclosed in `local_times`, whatever its rows say. Its deal entry has
  `no_witness_time` in place of `left_out`, and its card no `not_counted` tally, since only shop
  purchases paid up front are not counted. SH-12 and
  SH-13 say how `/3` and `/4` differ. Its counting table and wording pack are in
  `spec/history-frame/` (History frame §6.1), its row in `spec/REGISTRY.md` §16, and its 8 vectors
  in `vectors/standard-history-v0/vectors-4.json`.

- Spec: a holder MAY register a Standard History card on a SCITT transparency service
  (`spec/standard-history-v0.md` §13, #639). A card statement is a Transparent Statement under the
  holder key over the SHA-256 of the card octets, with RFC 9942 Receipts in its `receipts` header,
  carried beside the card; the new check `card_registered` reports `PASS` when a Receipt by a service
  the relying party lists covers it, with the registration time when the Receipt carries one. It shows
  that the card existed by that time (a passing Receipt with no time shows only that the service
  logged the statement) and nothing else: `anchor_inclusion` stays `NOT_CHECKED` (IP P-13 stays open for
  cards), it does not show that the holder registered no other card (SH-18), and it does not
  check the counts. Opt-in; no card, token, counting table or wording pack changes. 49 vectors in
  `vectors/card-registration-v0/`.
- Python, Go and TypeScript: `check_card_registered` and `check_card_statement` (Go `CheckCardRegistered`, TypeScript `checkCardRegistered`) in the
  witness modules run those vectors.

- **Breaking** for readers of the unposted Evidence Request -03: the ranged checkpoints subject is now its own subject form, `checkpoint_range` with content `[a, b]` (`spec/draft-mih-agent-evidence-request-03`, §3.1 and §8.1.3), and `checkpoints` is again only the content-free form, exactly as posted in -02. A list of the forms a responder answers names each by its own token, so a responder whose full checkpoint list outgrows one answer stops listing `checkpoints` and still lists `checkpoint_range` and the history cards; the Privacy Considerations note what that tells a reader. `{"checkpoints": [a, b]}` is now `request_malformed`. The released Python 0.17.0 and 0.18.0 and Go 0.22.0 and 0.23.0 readers accept `{"checkpoints": [a, b]}` and reject `{"checkpoint_range": [a, b]}`; upgrade them together. Python adds `SUBJECT_CHECKPOINT_RANGE` and Go adds `SubjectCheckpointRange` (and drops `Subject.Ranged`); `SUBJECT_FORMS` and `SubjectForms` stay the six forms of -02's §3.1 table, so a manifest built from them for `evidence-interop/1`, which pins -02, names no token beyond that profile, and a list of the -03 forms adds the new constant. `vectors/evidence-request/checkpoints-range.json` is rewritten with the new token and two more MUST-reject request cases (`neg-checkpoints-content-range`, `neg-checkpoint-range-null`). ([#644](https://github.com/action-state-group/agent-action-capsule/issues/644))

- Add `vectors/record-push-v0/`, carriage vectors for the record push binding over MCP and A2A (RP-1): the `record_push` tool call and the A2A `Message`, strict base64url members, an error against an answer, how a sender classifies a reply, and the fixed tool definition and extension entry. They pin the carriage only, and no implementation runs them yet.

- The vendored CPB registry snapshots (`cpb_registry.json` in Python, `cpb_provisional.json` in Python, Go, TypeScript and Rust) are re-vendored from `scitt-payload-binding@b4af581`. The `mesh-inference-exchange` `reference` now reads "`action-state-group/capsule-emit-mesh` @ `9be03df`" with no dangling " —", and the `trace-trust-record` `reference` now carries its whole wrapped Reference field instead of its first line. Verifier output does not change. ([#642](https://github.com/action-state-group/agent-action-capsule/issues/642))

- Spec: `spec/witnessed-checkpoint-v0.md` (Informational, pre-Internet-Draft) defines the witnessed checkpoint follow-up between the two sides of a book: a stamp proof of `spec/shelf-forms-v0.md` with the witness receipts the holder holds for its shelf checkpoint (CLL `WitnessRecord`) and a CLL consistency proof from a shelf checkpoint the receiver kept, the receiver's checks and answer, an unauthenticated ask whose answer is always empty, and their carriage over MCP (the tool `witnessed_checkpoint`) and A2A, reusing `spec/bindings/record-push-v0.md`. No vectors yet (open point WC-1).

## go 0.24.0 — 2026-11-21

Tag `go/v0.24.0`. The pull requests that changed `go/` since `go/v0.23.0`:

- feat(spec): give the ranged checkpoints form its own token, checkpoint_range (#644) (#645)
- feat(spec): register a Standard History card on a SCITT transparency service (#639) (#641)
- chore: re-vendor the CPB registry snapshots from scitt-payload-binding b4af581 (#642) (#643)

The changes, from the changelog fragments folded in this release, and the entries that changed no Go package directory (the record push carriage vectors, the witnessed checkpoint follow-up draft):

- Go: `evidencerequest.SubjectCheckpointRange` and `witness.CheckCardRegistered` / `witness.CheckCardStatement` are new; `evidencerequest.Subject.Ranged` is dropped (see the card registration and `checkpoint_range` entries below).
- Spec: a holder MAY register a Standard History card on a SCITT transparency service
  (`spec/standard-history-v0.md` §13, #639). A card statement is a Transparent Statement under the
  holder key over the SHA-256 of the card octets, with RFC 9942 Receipts in its `receipts` header,
  carried beside the card; the new check `card_registered` reports `PASS` when a Receipt by a service
  the relying party lists covers it, with the registration time when the Receipt carries one. It shows
  that the card existed by that time (a passing Receipt with no time shows only that the service
  logged the statement) and nothing else: `anchor_inclusion` stays `NOT_CHECKED` (IP P-13 stays open for
  cards), it does not show that the holder registered no other card (SH-18), and it does not
  check the counts. Opt-in; no card, token, counting table or wording pack changes. 49 vectors in
  `vectors/card-registration-v0/`.
- Python, Go and TypeScript: `check_card_registered` and `check_card_statement` (Go `CheckCardRegistered`, TypeScript `checkCardRegistered`) in the
  witness modules run those vectors.

- **Breaking** for readers of the unposted Evidence Request -03: the ranged checkpoints subject is now its own subject form, `checkpoint_range` with content `[a, b]` (`spec/draft-mih-agent-evidence-request-03`, §3.1 and §8.1.3), and `checkpoints` is again only the content-free form, exactly as posted in -02. A list of the forms a responder answers names each by its own token, so a responder whose full checkpoint list outgrows one answer stops listing `checkpoints` and still lists `checkpoint_range` and the history cards; the Privacy Considerations note what that tells a reader. `{"checkpoints": [a, b]}` is now `request_malformed`. The released Python 0.17.0 and 0.18.0 and Go 0.22.0 and 0.23.0 readers accept `{"checkpoints": [a, b]}` and reject `{"checkpoint_range": [a, b]}`; upgrade them together. Python adds `SUBJECT_CHECKPOINT_RANGE` and Go adds `SubjectCheckpointRange` (and drops `Subject.Ranged`); `SUBJECT_FORMS` and `SubjectForms` stay the six forms of -02's §3.1 table, so a manifest built from them for `evidence-interop/1`, which pins -02, names no token beyond that profile, and a list of the -03 forms adds the new constant. `vectors/evidence-request/checkpoints-range.json` is rewritten with the new token and two more MUST-reject request cases (`neg-checkpoints-content-range`, `neg-checkpoint-range-null`). ([#644](https://github.com/action-state-group/agent-action-capsule/issues/644))

- Add `vectors/record-push-v0/`, carriage vectors for the record push binding over MCP and A2A (RP-1): the `record_push` tool call and the A2A `Message`, strict base64url members, an error against an answer, how a sender classifies a reply, and the fixed tool definition and extension entry. They pin the carriage only, and no implementation runs them yet.

- The vendored CPB registry snapshots (`cpb_registry.json` in Python, `cpb_provisional.json` in Python, Go, TypeScript and Rust) are re-vendored from `scitt-payload-binding@b4af581`. The `mesh-inference-exchange` `reference` now reads "`action-state-group/capsule-emit-mesh` @ `9be03df`" with no dangling " —", and the `trace-trust-record` `reference` now carries its whole wrapped Reference field instead of its first line. Verifier output does not change. ([#642](https://github.com/action-state-group/agent-action-capsule/issues/642))

- Spec: `spec/witnessed-checkpoint-v0.md` (Informational, pre-Internet-Draft) defines the witnessed checkpoint follow-up between the two sides of a book: a stamp proof of `spec/shelf-forms-v0.md` with the witness receipts the holder holds for its shelf checkpoint (CLL `WitnessRecord`) and a CLL consistency proof from a shelf checkpoint the receiver kept, the receiver's checks and answer, an unauthenticated ask whose answer is always empty, and their carriage over MCP (the tool `witnessed_checkpoint`) and A2A, reusing `spec/bindings/record-push-v0.md`. No vectors yet (open point WC-1).

## python 0.18.0 — 2026-11-20

Tag `python/v0.18.0`. The pull requests that changed `python/` since `python/v0.17.0`:

- feat(spec): standard_history/4 counts a deal with no witnessed time (#634) (#636)

The changes, from the changelog fragments folded in this release:

- Spec: a new derivation token `standard_history/4` (`spec/standard-history-v0.md` §12, #634),
  beside `standard_history/1` to `/3`, which are unchanged in every member, rule, document and
  vector. A `/4` card is a `/3` card that leaves no deal out for want of a witness time: a started
  deal whose records hold no time from a witness its agreement names, or whose agreement names
  none, is counted and disclosed in `local_times`, whatever its rows say. Its deal entry has
  `no_witness_time` in place of `left_out`, and its card no `not_counted` tally, since only shop
  purchases paid up front are not counted. SH-12 and
  SH-13 say how `/3` and `/4` differ. Its counting table and wording pack are in
  `spec/history-frame/` (History frame §6.1), its row in `spec/REGISTRY.md` §16, and its 8 vectors
  in `vectors/standard-history-v0/vectors-4.json`.
- Python and Go: `agent_action_capsule.standard_history` and `go/standardhistory` derive and check
  `standard_history/4` cards (`DERIVATION_4`; `Derivation4`).
- **Removed** (Python): the module constant `standard_history.ENTRY_MEMBERS_3`. Use
  `ENTRY_MEMBERS[DERIVATION_3]`, which holds the same members; `ENTRY_MEMBERS[DERIVATION_4]` holds
  the `/4` ones.

## go 0.23.0 — 2026-11-20

Tag `go/v0.23.0`. The pull requests that changed `go/` since `go/v0.22.0`:

- feat(spec): standard_history/4 counts a deal with no witnessed time (#634) (#636)

The changes, from the changelog fragments folded in this release:

- Spec: a new derivation token `standard_history/4` (`spec/standard-history-v0.md` §12, #634),
  beside `standard_history/1` to `/3`, which are unchanged in every member, rule, document and
  vector. A `/4` card is a `/3` card that leaves no deal out for want of a witness time: a started
  deal whose records hold no time from a witness its agreement names, or whose agreement names
  none, is counted and disclosed in `local_times`, whatever its rows say. Its deal entry has
  `no_witness_time` in place of `left_out`, and its card no `not_counted` tally, since only shop
  purchases paid up front are not counted. SH-12 and
  SH-13 say how `/3` and `/4` differ. Its counting table and wording pack are in
  `spec/history-frame/` (History frame §6.1), its row in `spec/REGISTRY.md` §16, and its 8 vectors
  in `vectors/standard-history-v0/vectors-4.json`.
- Python and Go: `agent_action_capsule.standard_history` and `go/standardhistory` derive and check
  `standard_history/4` cards (`DERIVATION_4`; `Derivation4`).

## python 0.17.0 — 2026-11-17

Tag `python/v0.17.0`. The pull requests that changed `python/` since `python/v0.16.0`:

- feat(spec): Evidence Request -03, history_card/2 and a checkpoints range (#630)
- feat(spec): standard_history/3, the card counted from a shelf's book facts (#626)
- test(vectors): regenerate personal-history-basic-v0 for the CLL 0.9 checkpoint sub (#623)
- test(vectors): conformance vectors for the verdict counts member (SH-14) (#617)
- feat: adopt checkpointed-local-log 0.9.0 (CLL -02 checkpoint sub) across four languages (#611)
- fix(python): vendor script reads a hard-wrapped CPB Reference field in full (#606)
- chore: drop the stale mesh-inference-exchange capsule_field_values from the CPB snapshots (#602) (#605)
- chore: re-vendor the CPB registry snapshots; drop the withdrawn jcs-n context (#600) (#601)
- fix!: verify producer signatures under jcs only; the withdrawn jcs-n is invalid (capsule-emit#447) (#599)

The changes, from the changelog fragments folded in this release:

- **Breaking** for pins: AAC adopts checkpointed-local-log 0.9.0 (CLL -02: the checkpoint CWT `sub` is the bare log id, constant per log; readers still accept the old `<log_id>#<mmr_size>` form). The Go dependency moves to CLL `go/v0.4.0`, the TypeScript dev and peer pin to `@action-state-group/cll` 0.4.0, the Rust crates to `checkpointed-local-log` 0.6.0, and the Python `bundle` extra to `checkpointed-local-log>=0.9.0`; upgrade CLL alongside AAC. The 24 bundle vector files are regenerated with the new subject, and Python, Go, TypeScript and Rust agree on them in the cross-language interlock. The `<0.9` CI cap (#609) is removed.
- The vendored CPB provisional snapshot (`cpb_provisional.json` in Python, Go, TypeScript and Rust) no longer lists the `mesh-inference-exchange` capsule field values `effect.type=inference_completion`, `effect_attestation=host_served_observed` and `chain.relation=follows`. They are registered as of the -05 revision, so check 8 already resolved them as seeded and never consulted the entries; verifier output does not change. `vendor_cpb_registry.py` drops the curated entry. ([#602](https://github.com/action-state-group/agent-action-capsule/issues/602))
- The `examples/erc8004-base-sepolia` README and `resolve` docstring now say a clean commitment staple exits 3 (verdict still `NOT_ACCEPTED`), a failed check or missing evidence exits 1 and the top-level `findings` repeats a staple's findings, as capsule-cli v0.1.0-rc36 or later (capsule-cli#549) reports. The example's minimum capsulectl is now v0.1.0-rc36. ([#591](https://github.com/action-state-group/agent-action-capsule/issues/591))
- `evaluation-report/v1` `Case` gains an optional `clause_ref`: the clause id, in the pinned contract, that the case answers. It is a grouping key only; judge or adjudicator words stay out of the `Case` (they belong in a separate cited record under the share gate). A validator on the earlier v1 schema refuses a report that carries it (`Case` is closed); this lands in place in `evaluation-report/v1`, as `out_of_scope` did (Steven confirmed, 2026-11-16), so producers emit `clause_ref` only to verifiers on the new schema. Adds a positive and a negative vector. ([#512](https://github.com/action-state-group/agent-action-capsule/issues/512))
- Spec: Evidence Request -03 (`spec/draft-mih-agent-evidence-request-03`, #629) registers
  `history_card/2`, the default first question, beside `history_card/1`, which is unchanged. A
  `/2` card lists the stream's first checkpoint, checkpoints 1, 2, 4, 8 and so on positions back
  from the anchor, and the latest W checkpoints (W from 1 to 64, stated in the card), each with its
  position, receipts and the consistency proof from the entry before it, so its size grows with
  the logarithm of the number of checkpoints. The `checkpoints` subject takes an optional range of
  checkpoint positions, so a requester can fetch the checkpoints between two listed entries. The
  derivation's row is in `spec/REGISTRY.md` §16.
- Vectors: `vectors/evidence-request/history-card-2.json` (37 cases and 42 position rows: a valid
  card over 1,100 checkpoints, a broken proof, a missing sample position, and a case for each
  check) and `vectors/evidence-request/checkpoints-range.json` (9 request and 9 resolution
  cases), both written from -03.
- Python, Go and TypeScript check a `history_card/2` card in Checkpointed Local Log form and give
  its positions: `agent_action_capsule.history_card` (`positions`, `check_history_card_2`);
  `evidencerequest.HistoryPositions` and `CheckHistoryCard2`; and `historyPositions` and
  `checkHistoryCard2`. The Python and Go request readers accept a ranged `checkpoints` subject,
  and a reply envelope signs and reads back the range: Go's `Subject` gains `Ranged`. Go's
  `Decide` has `history_card/2` built in beside `history_card/1` (`DerivationHistoryCard2`).
  TypeScript adds `decodeWellFormedItem`, the CBOR reader for a checkpoint's own octets. A history card over a ranged subject is refused
  `no_such_subject`, and a range that ends past the anchor's checkpoint position is refused
  `coverage_unsatisfiable`.
- New conformance set `vectors/inference-service-history-verdicts-v0/` (15 cases) for the optional `verdict_counts` member of the inference-service history profile (§4.3, §5.3; SH-14): one positive and fourteen negatives, built on the base set's Standard History, stated by hand and evaluated by an independent Python evaluator and by the Rust `inference_history` module. `check_artifact` now names the History property (`artifact_form`) in the errors it returned unnamed. Go, the Python library and capsule-engine do not read the member yet.
- The inference-service history profile's referee-verdict rules (§5.3) count a verdict about the node's exchange whoever asked the referee, the node or the other party, labelled with whose ask it was. The node counts every qualifying verdict its own log holds, not a list it keeps apart; a verdict held can be named by its digest so an omission can be found; and a verdict count is the count of one kind of check, signed by the checker. Adds open point SH-15.
- `spec/cpb-provisional-registry.md` now opens with a banner marking it historical and non-normative: CPB defines no artifact-type registry, so nothing in the file is registered or usable for verification. The rest of the file is unchanged ([#424](https://github.com/action-state-group/agent-action-capsule/pull/424)).
- Test vectors: `vectors/personal-history-basic-v0` is regenerated for the CLL 0.9 checkpoint format, where the checkpoint `sub` is the bare log id (`holder-stream-1`, `holder-tick-log`) instead of `<log id>#<MMR size>`. `producer/main.go` now writes the bare `sub`, moves to evidencebook's `Originals` API, pins `RefusalPolicySpecific` (the new library default is uniform) and gains a `-correlated` mode for evidencebook#453 that is not the corpus run, and the corpus pins evidencebook at `b2605f7f`, the CLL 0.9 adoption head (#622). Every `expected_pin`, anchor, reply signature and tick checkpoint in the corpus changes, as do the two derived corpora that read its `responder-run.json`, `personal-history-outcome-v0` and `coverage-declaration-v0`. Changed released files: `vectors/personal-history-basic-v0/` (all files), `vectors/personal-history-outcome-v0/{manifest.json,vectors.json}`, `vectors/coverage-declaration-v0/{manifest.json,vectors.json}`. Case ids and expected statuses are unchanged.
- Spec: `spec/bindings/record-push-v0.md` (Informational, pre-Internet-Draft) binds the record push of `spec/shelf-forms-v0.md` §6 to MCP (the tool `record_push`) and to A2A (an Agent Card extension and a `data` part): one push object carrying the record and the stamp proof as opaque base64url octets, and one answer object with the members of the evidencebook library's receive vectors. It fills open point SF-1 and leaves SF-2 to SF-9 open.
- Go, Python, TypeScript: producer-signature verification (`envelope.VerifyRecordSignature`, `verify_record_signature`, `verifyRecordSignature`, and strict Bundle verification through them) recomputes a record's Capsule ID under `jcs` only. A record with no `canonicalization_id`, a `null` one, or the withdrawn `jcs-n` is `invalid`; before, all three read it as `jcs-n` (chain dropped, null and empty members removed) and could grade it `authored`. Records signed over a `jcs-n` Capsule ID no longer verify. The spec already withdraws `jcs-n` (`draft-mih-scitt-agent-action-capsule-06`); the pinned vectors `authored-jcs-n` and `authored-jcs-n-declared` in `vectors/bundle/strict/` become `invalid-no-canonicalization` and `invalid-jcs-n-declared`, expecting `invalid`. `normalize` stays as a public helper. Maintainer decision: Ethan, 2026-11-13, "放弃" (give up). ([capsule-emit#447](https://github.com/action-state-group/capsule-emit/issues/447))
- The vendored CPB registry snapshots (`cpb_registry.json`, and `cpb_provisional.json` in Python, Go, TypeScript and Rust) are re-vendored from `scitt-payload-binding@fa57e7c`. The `agent-action-capsule` artifact type now lists only its `jcs` identifier context; the withdrawn `jcs-n` context (withdrawn 2026-08-18) is gone from the snapshot, and the type's status is `provisional` as the owner repository records it. `jcs-n` itself stays in the algorithm table as `withdrawn`. ([#600](https://github.com/action-state-group/agent-action-capsule/issues/600))
- Spec: `spec/shelf-forms-v0.md` (Informational, pre-Internet-Draft) writes down the shelf log forms the evidencebook library uses: the entry documents of a shelf log after its format switch (book fact, journal fact, stamp entry, format-switch marker), the salted commitments and openings a fact carries and which audience may have which opening, the stamp proof with its JSON encoding and the verifier's checks in order, and the record push with its answers. No binding to a protocol yet; open points SF-1 to SF-8.
- Spec: a new derivation token `standard_history/3` (`spec/standard-history-v0.md` §11, #620),
  beside `standard_history/1` and `/2`, which are unchanged in every member, rule, document and
  vector. A `/3` card counts the deals of a shelf log of book facts (`spec/shelf-forms-v0.md`) from
  each deal's term rows as of the anchor's time, in the three outcomes: only rows the holder owed
  make a deal `did_not_hold`, a ruling the holder did not honour comes first, a final unmet row
  comes before a dispute, and a row not reached or not yet final makes the deal `undecided` only
  after `did_not_hold`. It counts,
  among the deals that did not hold, those the holder remedied (`remedied`, a remedy made without a
  ruling included) and those where it did not honour a ruling (`not_honoured`), leaves out a deal
  whose agreement names witnesses with no time from them, tallies the deals not counted by reason,
  and carries the shelf log's `coverage_start`. Its counting table and wording pack are in `spec/history-frame/`
  (History frame §6.1), its row in `spec/REGISTRY.md` §16, and its 27 vectors in
  `vectors/standard-history-v0/vectors-3.json`.
- Python and Go: `agent_action_capsule.standard_history` and `go/standardhistory` derive and check
  `standard_history/3` cards (`DERIVATION_3` and `outcome`; `Derivation3`, `Outcome`, `Deal.Rows`,
  `Deal.LeftOut` and `AsOf.CoverageStartTime`).
- `python/scripts/vendor_cpb_registry.py` now reads a hard-wrapped `**Reference:**` field in the CPB provisional registry in full (continuation lines up to the next label, blank line or heading) instead of only its first line, so a wrapped entry no longer vendors a truncated reference. ([scitt-payload-binding#111](https://github.com/action-state-group/scitt-payload-binding/issues/111))

## go 0.22.0 — 2026-11-17

Tag `go/v0.22.0`. The pull requests that changed `go/` since `go/v0.21.0`:

- feat(spec): Evidence Request -03, history_card/2 and a checkpoints range (#630)
- feat(spec): standard_history/3, the card counted from a shelf's book facts (#626)
- feat: adopt checkpointed-local-log 0.9.0 (CLL -02 checkpoint sub) across four languages (#611)
- chore: drop the stale mesh-inference-exchange capsule_field_values from the CPB snapshots (#602) (#605)
- chore: re-vendor the CPB registry snapshots; drop the withdrawn jcs-n context (#600) (#601)
- fix!: verify producer signatures under jcs only; the withdrawn jcs-n is invalid (capsule-emit#447) (#599)

The changes, from the changelog fragments folded in this release:

- **Breaking** for pins: AAC adopts checkpointed-local-log 0.9.0 (CLL -02: the checkpoint CWT `sub` is the bare log id, constant per log; readers still accept the old `<log_id>#<mmr_size>` form). The Go dependency moves to CLL `go/v0.4.0`, the TypeScript dev and peer pin to `@action-state-group/cll` 0.4.0, the Rust crates to `checkpointed-local-log` 0.6.0, and the Python `bundle` extra to `checkpointed-local-log>=0.9.0`; upgrade CLL alongside AAC. The 24 bundle vector files are regenerated with the new subject, and Python, Go, TypeScript and Rust agree on them in the cross-language interlock. The `<0.9` CI cap (#609) is removed.
- The vendored CPB provisional snapshot (`cpb_provisional.json` in Python, Go, TypeScript and Rust) no longer lists the `mesh-inference-exchange` capsule field values `effect.type=inference_completion`, `effect_attestation=host_served_observed` and `chain.relation=follows`. They are registered as of the -05 revision, so check 8 already resolved them as seeded and never consulted the entries; verifier output does not change. `vendor_cpb_registry.py` drops the curated entry. ([#602](https://github.com/action-state-group/agent-action-capsule/issues/602))
- The `examples/erc8004-base-sepolia` README and `resolve` docstring now say a clean commitment staple exits 3 (verdict still `NOT_ACCEPTED`), a failed check or missing evidence exits 1 and the top-level `findings` repeats a staple's findings, as capsule-cli v0.1.0-rc36 or later (capsule-cli#549) reports. The example's minimum capsulectl is now v0.1.0-rc36. ([#591](https://github.com/action-state-group/agent-action-capsule/issues/591))
- `evaluation-report/v1` `Case` gains an optional `clause_ref`: the clause id, in the pinned contract, that the case answers. It is a grouping key only; judge or adjudicator words stay out of the `Case` (they belong in a separate cited record under the share gate). A validator on the earlier v1 schema refuses a report that carries it (`Case` is closed); this lands in place in `evaluation-report/v1`, as `out_of_scope` did (Steven confirmed, 2026-11-16), so producers emit `clause_ref` only to verifiers on the new schema. Adds a positive and a negative vector. ([#512](https://github.com/action-state-group/agent-action-capsule/issues/512))
- Spec: Evidence Request -03 (`spec/draft-mih-agent-evidence-request-03`, #629) registers
  `history_card/2`, the default first question, beside `history_card/1`, which is unchanged. A
  `/2` card lists the stream's first checkpoint, checkpoints 1, 2, 4, 8 and so on positions back
  from the anchor, and the latest W checkpoints (W from 1 to 64, stated in the card), each with its
  position, receipts and the consistency proof from the entry before it, so its size grows with
  the logarithm of the number of checkpoints. The `checkpoints` subject takes an optional range of
  checkpoint positions, so a requester can fetch the checkpoints between two listed entries. The
  derivation's row is in `spec/REGISTRY.md` §16.
- Vectors: `vectors/evidence-request/history-card-2.json` (37 cases and 42 position rows: a valid
  card over 1,100 checkpoints, a broken proof, a missing sample position, and a case for each
  check) and `vectors/evidence-request/checkpoints-range.json` (9 request and 9 resolution
  cases), both written from -03.
- Python, Go and TypeScript check a `history_card/2` card in Checkpointed Local Log form and give
  its positions: `agent_action_capsule.history_card` (`positions`, `check_history_card_2`);
  `evidencerequest.HistoryPositions` and `CheckHistoryCard2`; and `historyPositions` and
  `checkHistoryCard2`. The Python and Go request readers accept a ranged `checkpoints` subject,
  and a reply envelope signs and reads back the range: Go's `Subject` gains `Ranged`. Go's
  `Decide` has `history_card/2` built in beside `history_card/1` (`DerivationHistoryCard2`).
  TypeScript adds `decodeWellFormedItem`, the CBOR reader for a checkpoint's own octets. A history card over a ranged subject is refused
  `no_such_subject`, and a range that ends past the anchor's checkpoint position is refused
  `coverage_unsatisfiable`.
- New conformance set `vectors/inference-service-history-verdicts-v0/` (15 cases) for the optional `verdict_counts` member of the inference-service history profile (§4.3, §5.3; SH-14): one positive and fourteen negatives, built on the base set's Standard History, stated by hand and evaluated by an independent Python evaluator and by the Rust `inference_history` module. `check_artifact` now names the History property (`artifact_form`) in the errors it returned unnamed. Go, the Python library and capsule-engine do not read the member yet.
- The inference-service history profile's referee-verdict rules (§5.3) count a verdict about the node's exchange whoever asked the referee, the node or the other party, labelled with whose ask it was. The node counts every qualifying verdict its own log holds, not a list it keeps apart; a verdict held can be named by its digest so an omission can be found; and a verdict count is the count of one kind of check, signed by the checker. Adds open point SH-15.
- `spec/cpb-provisional-registry.md` now opens with a banner marking it historical and non-normative: CPB defines no artifact-type registry, so nothing in the file is registered or usable for verification. The rest of the file is unchanged ([#424](https://github.com/action-state-group/agent-action-capsule/pull/424)).
- Test vectors: `vectors/personal-history-basic-v0` is regenerated for the CLL 0.9 checkpoint format, where the checkpoint `sub` is the bare log id (`holder-stream-1`, `holder-tick-log`) instead of `<log id>#<MMR size>`. `producer/main.go` now writes the bare `sub`, moves to evidencebook's `Originals` API, pins `RefusalPolicySpecific` (the new library default is uniform) and gains a `-correlated` mode for evidencebook#453 that is not the corpus run, and the corpus pins evidencebook at `b2605f7f`, the CLL 0.9 adoption head (#622). Every `expected_pin`, anchor, reply signature and tick checkpoint in the corpus changes, as do the two derived corpora that read its `responder-run.json`, `personal-history-outcome-v0` and `coverage-declaration-v0`. Changed released files: `vectors/personal-history-basic-v0/` (all files), `vectors/personal-history-outcome-v0/{manifest.json,vectors.json}`, `vectors/coverage-declaration-v0/{manifest.json,vectors.json}`. Case ids and expected statuses are unchanged.
- Spec: `spec/bindings/record-push-v0.md` (Informational, pre-Internet-Draft) binds the record push of `spec/shelf-forms-v0.md` §6 to MCP (the tool `record_push`) and to A2A (an Agent Card extension and a `data` part): one push object carrying the record and the stamp proof as opaque base64url octets, and one answer object with the members of the evidencebook library's receive vectors. It fills open point SF-1 and leaves SF-2 to SF-9 open.
- Go, Python, TypeScript: producer-signature verification (`envelope.VerifyRecordSignature`, `verify_record_signature`, `verifyRecordSignature`, and strict Bundle verification through them) recomputes a record's Capsule ID under `jcs` only. A record with no `canonicalization_id`, a `null` one, or the withdrawn `jcs-n` is `invalid`; before, all three read it as `jcs-n` (chain dropped, null and empty members removed) and could grade it `authored`. Records signed over a `jcs-n` Capsule ID no longer verify. The spec already withdraws `jcs-n` (`draft-mih-scitt-agent-action-capsule-06`); the pinned vectors `authored-jcs-n` and `authored-jcs-n-declared` in `vectors/bundle/strict/` become `invalid-no-canonicalization` and `invalid-jcs-n-declared`, expecting `invalid`. `normalize` stays as a public helper. Maintainer decision: Ethan, 2026-11-13, "放弃" (give up). ([capsule-emit#447](https://github.com/action-state-group/capsule-emit/issues/447))
- The vendored CPB registry snapshots (`cpb_registry.json`, and `cpb_provisional.json` in Python, Go, TypeScript and Rust) are re-vendored from `scitt-payload-binding@fa57e7c`. The `agent-action-capsule` artifact type now lists only its `jcs` identifier context; the withdrawn `jcs-n` context (withdrawn 2026-08-18) is gone from the snapshot, and the type's status is `provisional` as the owner repository records it. `jcs-n` itself stays in the algorithm table as `withdrawn`. ([#600](https://github.com/action-state-group/agent-action-capsule/issues/600))
- Spec: `spec/shelf-forms-v0.md` (Informational, pre-Internet-Draft) writes down the shelf log forms the evidencebook library uses: the entry documents of a shelf log after its format switch (book fact, journal fact, stamp entry, format-switch marker), the salted commitments and openings a fact carries and which audience may have which opening, the stamp proof with its JSON encoding and the verifier's checks in order, and the record push with its answers. No binding to a protocol yet; open points SF-1 to SF-8.
- Spec: a new derivation token `standard_history/3` (`spec/standard-history-v0.md` §11, #620),
  beside `standard_history/1` and `/2`, which are unchanged in every member, rule, document and
  vector. A `/3` card counts the deals of a shelf log of book facts (`spec/shelf-forms-v0.md`) from
  each deal's term rows as of the anchor's time, in the three outcomes: only rows the holder owed
  make a deal `did_not_hold`, a ruling the holder did not honour comes first, a final unmet row
  comes before a dispute, and a row not reached or not yet final makes the deal `undecided` only
  after `did_not_hold`. It counts,
  among the deals that did not hold, those the holder remedied (`remedied`, a remedy made without a
  ruling included) and those where it did not honour a ruling (`not_honoured`), leaves out a deal
  whose agreement names witnesses with no time from them, tallies the deals not counted by reason,
  and carries the shelf log's `coverage_start`. Its counting table and wording pack are in `spec/history-frame/`
  (History frame §6.1), its row in `spec/REGISTRY.md` §16, and its 27 vectors in
  `vectors/standard-history-v0/vectors-3.json`.
- Python and Go: `agent_action_capsule.standard_history` and `go/standardhistory` derive and check
  `standard_history/3` cards (`DERIVATION_3` and `outcome`; `Derivation3`, `Outcome`, `Deal.Rows`,
  `Deal.LeftOut` and `AsOf.CoverageStartTime`).

## python 0.16.0 — 2026-11-08

Tag `python/v0.16.0`. The pull requests that changed `python/` since `python/v0.15.0`:

- feat(bundle-02): controller_binding joins in Python, TypeScript and Rust through one binding verifier (#530)
- fix: read received CBOR to one shared 128-level nesting limit (#504) (#528)
- spec: strict Ed25519 stated once (aac-06 Conventions), required by IP v1, with shared negative vectors (#502)
- fix(bundle-02): composed/v1 not_derivable beside a declared-missing member, and a total join order (#535)
- spec: experimental Nostr mailbox carriage for the evidence exchange (#542)
- spec(nostr-mailbox): re-pin to evidence-interop/1 and ER -02, limit replies by content (#550)
- fix: read a CBOR request only in deterministic encoding and the data model (#529) (#551)
- spec(bundle-03): parent-log-witness/v1, a checkpoint witnessed through a parent log (#347) (#572)
- spec(standard-history): close SH-3, the carriage for counts_recompute (#574)
- feat(spec): personal-agent History profile readings O1 to O5 (#328) (#571)
- spec(interop-profile): evidence-interop/2 signs a refusal's policy_digest (#438) (#570)
- feat(spec): standard_history/2 counts deals with no recorded amount (#569)
- spec: experimental evidence commitment carriers (directory, A2A, Nostr) (#546)
- fix(settlement): read wrapped_resigned under the cofactored equation (#494) (#553)
- spec(outcome): carry tick_paths in the Outcome one-file History (#580) (#582)
- spec(carriers): ERC-8004 registration file as a fourth evidence-commitment carrier (#581) (#584)
- spec(interop-profile): fix /.well-known/evidence-manifest as the HTTP manifest path in evidence-interop/2 (#556)
- spec(adapters): ERC-8183 adapter profile binding reason to a sealed evaluation-report/v1 (#583) (#585)
- feat(ts): verifyRetainedHead for ladder rung 6 (#513) (#592)

## go 0.21.0 — 2026-11-08

Tag `go/v0.21.0`. The pull requests that changed `go/` since `go/v0.20.1`:

- spec(bundle-03): parent-log-witness/v1, a checkpoint witnessed through a parent log (#347) (#572)
- spec(standard-history): close SH-3, the carriage for counts_recompute (#574)
- feat(spec): personal-agent History profile readings O1 to O5 (#328) (#571)
- spec(interop-profile): evidence-interop/2 signs a refusal's policy_digest (#438) (#570)
- feat(spec): standard_history/2 counts deals with no recorded amount (#569)
- fix(settlement): read wrapped_resigned under the cofactored equation (#494) (#553)
- spec(outcome): carry tick_paths in the Outcome one-file History (#580) (#582)

## ts 0.14.0 — 2026-11-04

Tag `ts/v0.14.0`. This release carries AAC#572 (`parentWitness`), AAC#577 (`verifyKeyBinding`) and AAC#553 (cofactored `wrapped_resigned`), plus the spec entries merged since `ts/v0.13.1`.

- TypeScript: the package and browser entries export `verifyParentLogWitness`, `PARENT_LOG_WITNESS_KIND`, `PARENT_WITNESS_MAX_PATH` and the types `ParentWitnessExtent` and `ParentWitnessResult` (AAC#572), the strict check of a `parent-log-witness/v1` block. Additive.

- TypeScript: `verifyKeyBinding(keyId, at, records, opts)` (AAC#514, PR #577) is exported from the package and the browser entry: over caller-supplied controller-binding records it reports whether a binding that names the key applies at an instant, for ladder rung 8, with revocation lists run when given and `revocationChecked` reported. `PASS` means both key holders signed the claim; it names no controller. `ts/docs/controller-binding-carriage.md` states the `references[]` carriage rule. Additive.

- Spec, experimental: `spec/bindings/evidence-commitment-carriers-v0.md`, one signed evidence
  commitment over three carriers: an attestation entry in a directory record's trust manifest (ARD,
  NANDA Index), an A2A Agent Card extension entry, and an addressable Nostr announce
  event (placeholder kind 34700). The verifier trusts only the commitment's own signature, staples
  and `issued_at`, binds it to a responder only through that responder's signed answers, and hands
  the stapled history cards to the asker's admission pack, which judges them; the binding adds no
  witness label or first-use pin of its own. Names the commitment's Nostr route
  `ask.nostr` (`mailbox_key`, `relays`), which settles the mailbox carriage's open points N-4 and
  N-5. Vectors in `vectors/adapters/evidence-commitment-carriers/` and the drift workflow
  `evidence-commitment-carriers.yml`. Not part of the profile; it defines no binding token.

- Settlement `wrapped_resigned` reads a signature under the leg key with the cofactored equation
  (AAC#494): the key canonical and not of small order, R a canonical encoding of any point, S below
  L, and `[8][S]B = [8]R + [8][k]A`, as `spec/draft-mih-agent-settlement-records-01.md` §8 rule 3
  now states. Before, Go, Python, TypeScript and Rust used strict Ed25519 here (#491), so a sealer
  that re-signed a wrapped object with its own leg key and an R of small or mixed order escaped the
  check; only the key's holder can make such a signature. Strict Ed25519 elsewhere is unchanged.
  New settlement vectors `neg-wrapped-object-resigned-identity-r` and
  `neg-wrapped-object-resigned-mixed-order-r` (26 cases); existing cases are byte-identical.
  Security Considerations adds that the absence of `wrapped_resigned` does not clear the sealer.
  Go adds `filippo.io/edwards25519` v1.2.0.

- Spec, experimental: `spec/bindings/evidence-commitment-carriers-v0.md` adds a fourth carrier, §5.4 ERC-8004 (AAC#581): one `services[]` entry `{name: "evidence-commitment", endpoint, version, digest}` in an agent's registration file, read only when the file's `registrations[]` matches the agent it was reached from (`erc8004_registration`), with an `erc8004_entry` form check; no `supportedTrust` value is defined and the list is not read, and nothing uses the Reputation or Validation Registry. ERC-8004 is pinned at `ethereum/ERCs` `503591a6` in §2. `vectors/adapters/evidence-commitment-carriers/` gains fourteen cases, among them `four-carriers-one-commitment`. `examples/erc8004-base-sepolia/` registers an agent with the entry on the Base Sepolia Identity Registry and resolves an `agentId` to a verified commitment, handing its cards to `capsulectl verify --history`.

- Spec: `spec/adapters/erc-8183-v0.md` is a new adapter profile for ERC-8183 Agentic Commerce jobs (AAC#583). The job's `description` starts with the line `<contract_ref> sha256:<contract_digest>`. `deliverable` is the provider capsule's Capsule ID, and the evaluator's `reason` is the Capsule ID of a sealed `evaluation-report/v1` with one case citing that deliverable. `met` maps to `complete` and `not_met` to `reject`. For `not_evaluable` and `out_of_scope` the evaluator makes no call, and the job is refunded after expiry. A verifier reports seven checks as `native_check` results: `is_evaluation`, `reason_binding`, `capsule_verifies`, `contract_binding`, `contract_digest`, `deliverable_cited` and `verdict_call`. ERC-8183 is pinned at `ethereum/ERCs` `a078cab5`. The new `vectors/adapters/erc-8183/` has five passing jobs and twenty MUST-reject ones.

- Spec: Evidence Request `-02` ("The History Card") states that a `history_card/1` answers either the `checkpoints` subject or the `full_history` subject (action-state-group/agent-action-capsule#430). It records what the section already implied ("for the named evidence stream") and what the built-in derivation table and the vectors' `supported_derivations` already declare; `capsulectl verify --history` accepts both (action-state-group/capsule-cli#536).

- Spec: `evidence-interop/2` fixes the HTTP location of the evidence manifest at
  `/.well-known/evidence-manifest` (§11.4.2, P-70), an additive rule that changes no signing input:
  a `GET` returns the JCS serialization of the same manifest that the A2A `params` and the
  `evidence_manifest` result carry. `evidence-interop/1` stays frozen. The v2 vector
  `carriage-invariance` gains the HTTP copy, and `carriage-manifest-http-differs` and
  `carriage-manifest-http-not-jcs`, `carriage-manifest-http-wrong-media-type` and
  `carriage-manifest-http-duplicate-member` are new. The IANA well-known registration stays open. Closes #554.

- Spec: `evidence-interop/2` (`spec/interop-profile-v2.md`, AAC#438), written as the difference from
  `evidence-interop/1`, which is frozen at commit `5c2d42bc`. A refusal MAY carry `policy_digest`,
  the SHA-256 of the policy its responder declares, and under `evidence-interop/2` the refusal's
  signature covers it when present (§6.3, P-69). Without one the signing input is the ERV A7
  bytes. A refusal is checked under the identifier its request asks for, so `evidence-interop/0`
  and `/1` refusals, and every `/1` verifier, are unchanged: a `policy_digest` beside an A7 refusal
  binds nothing. 75 vectors in `vectors/interop-profile-v2/` (thirteen new: signed, absent, tampered,
  stripped, unsigned and malformed `policy_digest`, a `/1` refusal that still verifies, with and
  without an unsigned `policy_digest`, the v2 signing input answering a `/1` request, and a signed
  `policy_digest` checked by a `/1`-only verifier, and, under an identifier the verifier does not
  implement, an unbound, a signed and a malformed signed `policy_digest`) and 2 in
  `vectors/interop-profile-v2-requirement-facts/`.

- Spec: the Outcome level of the Personal-Agent History Profile
  (`spec/personal-agent-history-outcome-v0.md`) carries tick paths. Its one-file History (§11) gains
  the `tick_paths` member, as PH §8.2 defines it, so a History whose anchor tick commits to a stream
  through an earlier tick has a carriage at this level; a file with any other member, or a
  `tick_paths` value not of PH §8.3's form, is not a History at this level. As at the Basic level,
  the tick path check is not a History property and never changes acceptance or a claim (§8.2), and
  a verifier shows each path's status (§9) (action-state-group/agent-action-capsule#580). Four new
  cases in `vectors/personal-history-outcome-v0/` (29 in all): `multi-stream-earlier-tick`,
  `mutant-tick-path-consistency-changed`, and two files that are not a History at this level,
  `not-a-history-other-member` and `not-a-history-tick-path-other-member`, whose `expected` holds
  only `"not_a_history": true` and an empty `fails`.

- Spec: Evidence Bundle `-03` working revision (`spec/draft-mih-zhang-agent-disclosure-bundle-03.md`) defines and
  registers the `parent-log-witness/v1` extension kind (action-state-group/agent-action-capsule#347): a chain from the
  Bundle's checkpoint, or an earlier checkpoint of the same log with a consistency proof, through a salted leaf of a
  Merkle tree whose root is an entry of a parent log signed by the same key, to witness receipts over the parent
  log's checkpoint. The verifier checks every link, names one finding per broken link, and computes the extent
  (entries witnessed of entries in the log) itself. A receipt over the parent checkpoint is never one over the
  Bundle's checkpoint. Additive: a Bundle without the block verifies as before. 36 vectors in
  `vectors/bundle/parent-log-witness/`.

- Python, Go, TypeScript and Rust: strict Bundle verification checks a `parent-log-witness/v1` block under the
  caller's witness directory and reports it beside the claims (`parent_witness`, `ParentWitness`, `parentWitness`);
  only a failure changes the verdict, and the kind's extension result carries its status in strict mode.

- TypeScript: the verification page model lists a checkpoint witnessed through a parent log with its extent, and no
  longer calls a checkpoint self-witnessed when a strict witness check passed.
  `buildVerifiedBundleContext` takes a `witnessDirectory` option, passed to its strict check, so a page can show
  a witnessed checkpoint at all; without one every receipt stays `withheld`, as before.

- Bundles already issued with capsulectl's private `x-cadence-witness/v0` block are not read as
  `parent-log-witness/v1`: the core still shows their checkpoint as self-witnessed until capsulectl writes the
  registered kind (action-state-group/capsule-cli#356).

- Spec: the Personal-Agent History Profile v0 (`spec/personal-agent-history-profile-v0.md`) settles
  five readings of its Basic level (action-state-group/agent-action-capsule#328). An anchor tick may
  commit to a stream through an earlier tick of the same tick log when the History carries that
  stream's tick path, a new optional `tick_paths` member of the §8.2 file with its own check (§2,
  §8.3, PA-16); the check is not a History property and never changes acceptance. The host states
  its correlation rule, which may hold only a deal's steps and need not use `subject_ref`, and a
  History never borrows a completeness proof built for another set (§3.1, PA-17). PA-6 is the
  choosing party's obligation, and a holder never selects a deal reference of unknown source (§4.5).
  Read members are the values sealed in the record's header, never mapped at answer time (§3,
  PA-18). `artifact_form` now requires an Artifact that is exactly JCS and each entry value in its
  §4.3 form: IP §5.2 times for `committed_at` and `event_time_claim`, and EL §4.1's vocabulary for
  `epistemic_type`. The Outcome level applies the same entry forms through its references to PH.
  Nine new cases in `vectors/personal-history-basic-v0/` (23 in all). `personal_history_basic/1`
  keeps its name and its counting table and wording pack bytes.

- Spec: `spec/standard-history-v0.md` closes SH-3 (action-state-group/evidencebook#211): how a recipient is handed what `counts_recompute` needs. The carriage is one `evidence-bundle/v2` per log the anchor commits, with no new member, derivation or token; `counts_recompute` is evaluated only when coverage is shown (every leaf of every committed log, none withheld), recomputes over the card's own `window` and no longer needs the policy, and is `NOT_CHECKED` otherwise. A salted or sparse anchor tree cannot show coverage yet (new open point SH-10). Normative; the Python and Go `check` take the window from the card, and `vectors/standard-history-v0/` gains `person-3-months-without-policy` and `window-not-in-policy-counts-match` and changes `window-not-in-policy`.

- Spec: `standard_history/2` counts agreed deals whose amount the holder's records do not give (action-state-group/agent-action-capsule#516). Its card is `standard_history/1`'s with one more tally, `unpriced` (`of`, `held`, `did_not_hold`, `undecided`): such a deal counts in every total and in no value band, so leaving out an amount never hides a deal. `/1` is unchanged and still cannot count one; a host refuses `/1` instead of leaving the deal out. New counting table and wording pack `spec/history-frame/standard-history-2-*.json`, registry row in `spec/REGISTRY.md` §16, and ISH §6.1 item 8 now forbids a `/2` card beside an ISH Standard History as it does `/1`. Vectors: `vectors/standard-history-v0/vectors-2.json` (12 cases); `vectors.json` is unchanged. Python `standard_history.check_card` and `derive_card` take `derivation=`; Go `standardhistory` gains `CheckAs`, `DeriveAs`, `Derivation2` and `Deal.Unpriced`. Additive: existing `/1` callers are unaffected.

## ts 0.13.1 — 2026-11-02

Tag `ts/v0.13.1`.

- Spec: Evidence Result v0's `ClaimType` gains `calibration` (`spec/evidence-result-v0.md` §4.1,
  AAC#548), the claim the outcome-report reader's calibration reading (#488) reads. It keeps every
  base field and carries no body; its `evidence[]` cites exactly one `calibration-summary/v1`
  record and otherwise only `human-rating/v1` records, a rule the Python reference checker and Go
  `evidenceresult.Check` enforce over the cited records. Additive: every Result that validated
  before still validates. Six vectors in `vectors/evidence-result/`.
- Spec, experimental: `spec/bindings/nostr-mailbox-v0.md`, a carriage of the `evidence-interop/0`
  exchange through a Nostr relay for a responder with no inbound reachability, with its adapter
  declaration `spec/adapters/nostr-mailbox-v0.md`, vectors in `vectors/adapters/nostr-mailbox/` and
  the drift workflow `nostr-mailbox.yml`. Not part of the profile; it defines no binding token.
  A reply that arrives after the requester has recorded an absence never rewrites that record: it
  is kept beside it as its own later fact, citing the request by the digest it signs (§5.3, vector
  `mailbox-late-reply-after-absence`). Event kinds 4700/4701 stay placeholders until a second,
  independent implementation exists.
- Spec, experimental: the Nostr mailbox binding and its adapter declaration re-pin to
  `evidence-interop/1` and ER `draft-mih-agent-evidence-request-02`, and cite ER -02's own A2A, MCP
  and carriage rules (ER §10.1 to §10.3). A requester SHOULD limit how many events not attributed to
  the mailbox it verifies by content for one request; an event beyond the limit is not a reply
  (§4.2, vector `mailbox-reply-by-content-limit`). The text also says that a failed request event
  is never refused `request_unauthenticated` (§4.1), and how ER -02's unavailable-window statements
  meet the mailbox's absence window (§5.3). `vectors/adapters/nostr-mailbox/` is regenerated
  against the `evidence-interop/1` corpus (15 cases).
- `spec/adapters/README.md`: add the `nostr-mailbox-v0` declaration to the worked-examples table with its `{id, digest}` pair, and to the list of declarations in the directory.
- TypeScript: `buildResultRoot` now reads a `type: calibration` claim as recognized (spec/evidence-result-v0.md section 4.1, normative from 2026-11-01); it was labelled unrecognized because only requirement, close and reconcile were recognized (action-state-group/agent-action-capsule#573). The Go reader already handled it; Python and Rust do not read Result claim types. No wire change.

## go 0.19.0 — 2026-10-31

Tag `go/v0.19.0`.

- Rollout gate: no producer may emit `non_record_leaves` until all four verifiers (Go, Python,
  TypeScript, Rust), `capsulectl`, the hosted verify page and Evidencebook have released the check.
  A verifier from this release reads them; a producer's flag for emitting them stays off until each
  of those has released it.
- One stated decoding rule for COSE Receipts (AAC#520). `vectors/bundle/strict/README.md` "COSE
  Receipts" said only that decoding "follows the scitt-cose verifiers", and the four languages
  decided 37 of 62 single-encoding test receipts differently. The strict Bundle check now decodes
  the COSE_Sign1, its protected header and each inclusion proof under the receipt encoding rule of
  `spec/interop-profile-v1.md` §6.2.2, which the anchor check already used: definite lengths,
  shortest arguments, no repeated key, integer or text keys, valid UTF-8, no float, no simple value
  but false, true and null, no tag but the outer 18, at most 16 levels. The README also states the
  10,485,760-octet and 16-proof limits, that a header label the check does not read is ignored
  whatever its value, provided the receipt meets the encoding rule (only the labels listed there
  are read for decisions), and the `crit` rule; §6.2.2 adds the UTF-8 words and that no array or map is
  limited in length below the octet limit. Changed outcomes: a receipt with a float, a tag, a bignum
  or a non-shortest inclusion proof now fails, so `pos-witness-registration-time-invalid` (a float
  `iat`) and `pos-witness-registration-time-float-claim-key` are now
  `neg-witness-registration-time-float-iat` and `neg-witness-registration-time-float-claim-key`,
  INVALID: RFC 8392 allows a float NumericDate; this profile does not. Go: `VerifyCOSEReceipt` decodes with the shared `strictReceiptItem` (the lenient proof
  decoding is gone), and Go's decoding no longer stops at 131,072 array items or map pairs, in both
  checks. TypeScript: `verifyCoseReceipt` decodes with the new `decodeReceiptItem` (the lenient path
  is gone). Python: the receipt check runs the rule and the `crit` check before scitt-cose, whose
  reading and understood labels differ by version. 25 new strict vectors (`vectors/bundle/strict/`,
  now 99 cases).

- The embedded copy of `REGISTRY.md` cites the base draft's -05 section numbers (AAC#501, closes
  #497).
- Strict Ed25519 verification is stated once and pinned by shared vectors (AAC#494). The in-tree capsule
  draft working revision (`spec/draft-mih-scitt-agent-action-capsule-06.md`) defines it in Conventions
  (A and R canonical and not of small order, S below the group order, the cofactorless equation) for
  documents that require it; the Producer Envelope check is not changed (#322).
  `spec/interop-profile-v1.md` §5.2 requires it of every signature the profile checks (P-68), and
  `vectors/interop-profile-v1/` gains four `FAIL` cases (58 to 62): `envelope-small-order-key`,
  `envelope-identity-r`, `forged-refusal-small-order-key` and `forged-refusal-identity-r`.
  `evidence-interop/0` stays frozen. The settlement identity-R case (#494) waits on a ruling on
  what the `wrapped_resigned` check should count.
- The capsule draft states the JSON nesting limit (AAC#498): the in-tree working revision
  `spec/draft-mih-scitt-agent-action-capsule-06.md` (cut from the posted -05, `spec/Makefile` now
  gates it) says in Conventions that a JSON text or value nests at most 128 levels, a verifier
  rejects deeper input as malformed before Class 1 check 1 and never rejects input 128 levels deep or
  less for its depth alone, with `vectors/json-nesting/` as its conformance set.
  `spec/interop-profile-v1.md` §5.2, `VECTORS.md` and the vector README and manifest cite it.
  Nothing is posted until the -06 cut; the wire value stays `draft-mih-scitt-agent-action-capsule-05`.
- The capsule draft states the Producer Envelope CBOR encoding rule (AAC#258): -06's Producer Envelope
  wire profile says every CBOR data item, protected-header contents included, has a definite length and
  preferred serialization (RFC 8949 §4.1), every NaN is in half precision, map keys are unique, the
  outermost tag 18 is the only tag, the unprotected header is a map and the payload and signature are
  byte strings, and a verifier rejects any violation. Python, Go, TypeScript and Rust already enforced
  it (AAC#256); `vectors/producer-envelope/` pins it, and its README now cites -06.
  A Producer Envelope is one CBOR item with no trailing octets after the outer item or the protected
  header (AAC#527); `vectors/producer-envelope/` adds `outer-trailing-octet` and
  `protected-trailing-octet`, which the implementations' vector tests run.
- The settlement draft cites the JSON nesting limit (AAC#518): the in-tree working revision
  `spec/draft-mih-agent-settlement-records-01.md` (cut from the posted -00, built by `make settlement`)
  says a leg record is subject to the capsule profile's 128-level limit, which a verifier applies to
  each leg record before any settlement check, and cites capsule draft -06. The `settlement` member's
  `version` stays `"0"`; `vectors/settlement/` and the implementations still cite -00. Nothing is
  posted until capsule -06 is.
- Go `witness.VerifyCOSEReceipt` refuses a COSE Receipt whose payload is CBOR undefined (`0xf7`)
  (AAC#519). fxamacker decodes undefined and null alike, so such a receipt was read as detached and
  accepted, while scitt-cose, Python and TypeScript refuse it; only null (`0xf6`) is detached. The
  Rust crate had the same gap and is fixed too. New strict vector `neg-witness-cll-undefined-payload`
  (`vectors/bundle/strict/`, now 74 cases).
- Evidence Bundle -02 in Go, TypeScript and Rust, as the Python reference reads it: every case of
  the three -02 vector directories passes in all four languages. Go: `CertificateModeUnsupported`,
  `CheckCategoryCoverage`, `VerificationResult.CategoryCoverage`, the `Options` inputs
  `CategorySets`, `CategoryRequest` and `RecordCategories`, and the producer's optional
  `LeafContentSource` with `BuildOptions.CarryNonRecordLeaves`. TypeScript: `CERTIFICATE_MODE_UNSUPPORTED`,
  `checkCategoryCoverage` (`category-coverage.ts`), `categoryCoverage` on every result, the
  `verifyBundle` options `categorySets`, `categoryRequest` and `recordCategories`, and the optional
  `ProofSource.leafContent` with `carryNonRecordLeaves`. Rust: see its changelog. The `category_coverage` signature
  verifies under strict Ed25519 in all four (a small-order or non-canonical key or R, or S >= L, is
  refused; vector `neg-signature-s-not-reduced`). The interlock
  (`scripts/cross-language-interlock.sh`) adds `padded-whole-log` and `padded-tampered`, built by
  every language from `vectors/cross-language/bundle-producer-padded-log.json` and read by every
  strict verifier.
- Evidence Bundle -02 `category_coverage_request`: an Evidence Request holding an unpaired surrogate
  escape such as `\ud800` is not read (`NOT_CHECKED`) in Python, Go, TypeScript and Rust (I-JSON,
  RFC 7493 Section 2.1); Python no longer keeps the surrogate and Go no longer reads it as U+FFFD.
  Vector `request-lone-surrogate`. How large an integer and how deep a nesting a request may hold
  is implementation-defined and not pinned.
- Evidence Bundle -02, `controller_binding` join basis: the draft defines the controller binding
  record (members, claim types, signing input and binding digest, `dual_signature/0` and
  `dual_signature_credential/0`, revocation statements, when a binding applies) and the join's
  derivation in its `composed/v1` section; a `controller_binding` agreement is always redundant,
  never corroborating. Go: `bundle.Options` gains `ControllerBindings` and `BindingRevocations`,
  the binding records and revocation statements delivered beside the Bundle; `VerifyComposed`
  derives the join from them (`not_derivable` when no record with the join's digest was
  delivered, or none under a method it implements) and reports a derived `agree` as `redundant`
  with reason `controller_binding`. A block carrying the basis is no longer malformed in Go;
  TypeScript and Rust still read it as malformed, as -01 does. Binding signatures verify under
  strict Ed25519. A record whose `key_types` names
  a key type other than `ed25519` is skipped like one under an unimplemented method. Vectors:
  `vectors/bundle/composed-controller-binding/` (14 cases,
  `python/scripts/generate_bundle_composed_cb_vectors.py`), rederived by
  `python/tests/test_bundle_composed_cb_vectors.py` and run by Go. Spec:
  `spec/controller-binding-v0.md` §8 and `spec/REGISTRY.md` "composed/v1 join basis values" now
  record the basis as registered by -02; a producer emits it once -02 is posted.
- Evidence Bundle -02, page reading (Go `bundle.VerifyBundleForPage`, TypeScript
  `buildVerifiedBundleContext`): since the plain checks now read a producer selection, a selection
  the strict checks call INVALID, or that a page without Ed25519 cannot check strictly, keeps its
  plain claims with per-record membership failed, so the page still refuses it.
- Evidence Bundle -02, empty-history Bundles (Go and Python): a Bundle with an empty `records`
  array and no `root` shows that a stream has no history to disclose, whether never started or
  cleared (a new stream, new `log_id`). When well formed (`records_mode` `complete`,
  `payloads_mode` `none`, no certificate, disclosures or disclosure record), graph closure passes,
  interval coverage and per-record membership are withheld with `no_records`, and the result
  carries `history` (Go `VerificationResult.History`, Python `BundleVerificationResult.history`):
  no history, since the signed checkpoint's `timestamp` when `checkpoint.cose` verifies. Otherwise
  the Bundle fails graph closure. Go `bundle.EmptyHistory` and Python
  `bundle.is_empty_history` test the shape. In `composed/v1` (Go), a join with an empty-history
  member derives `one_sided`; under `controller_binding` only when the key that signed its
  checkpoint is bound, `unjoined` when not, and `not_derivable` without a verified checkpoint.
  Strict mode is unchanged: a standalone empty-history Bundle is still INVALID there
  (`no_records`). TypeScript and Rust read an empty-history Bundle as malformed (no `root`).

## ts 0.13.0 — 2026-10-31

Tag `ts/v0.13.0`.

- Rollout gate: no producer may emit `non_record_leaves` until all four verifiers (Go, Python,
  TypeScript, Rust), `capsulectl`, the hosted verify page and Evidencebook have released the check.
  A verifier from this release reads them; a producer's flag for emitting them stays off until each
  of those has released it.
- One stated decoding rule for COSE Receipts (AAC#520). `vectors/bundle/strict/README.md` "COSE
  Receipts" said only that decoding "follows the scitt-cose verifiers", and the four languages
  decided 37 of 62 single-encoding test receipts differently. The strict Bundle check now decodes
  the COSE_Sign1, its protected header and each inclusion proof under the receipt encoding rule of
  `spec/interop-profile-v1.md` §6.2.2, which the anchor check already used: definite lengths,
  shortest arguments, no repeated key, integer or text keys, valid UTF-8, no float, no simple value
  but false, true and null, no tag but the outer 18, at most 16 levels. The README also states the
  10,485,760-octet and 16-proof limits, that a header label the check does not read is ignored
  whatever its value, provided the receipt meets the encoding rule (only the labels listed there
  are read for decisions), and the `crit` rule; §6.2.2 adds the UTF-8 words and that no array or map is
  limited in length below the octet limit. Changed outcomes: a receipt with a float, a tag, a bignum
  or a non-shortest inclusion proof now fails, so `pos-witness-registration-time-invalid` (a float
  `iat`) and `pos-witness-registration-time-float-claim-key` are now
  `neg-witness-registration-time-float-iat` and `neg-witness-registration-time-float-claim-key`,
  INVALID: RFC 8392 allows a float NumericDate; this profile does not. Go: `VerifyCOSEReceipt` decodes with the shared `strictReceiptItem` (the lenient proof
  decoding is gone), and Go's decoding no longer stops at 131,072 array items or map pairs, in both
  checks. TypeScript: `verifyCoseReceipt` decodes with the new `decodeReceiptItem` (the lenient path
  is gone). Python: the receipt check runs the rule and the `crit` check before scitt-cose, whose
  reading and understood labels differ by version. 25 new strict vectors (`vectors/bundle/strict/`,
  now 99 cases).

- The capsule draft states the JSON nesting limit (AAC#498): the in-tree working revision
  `spec/draft-mih-scitt-agent-action-capsule-06.md` (cut from the posted -05, `spec/Makefile` now
  gates it) says in Conventions that a JSON text or value nests at most 128 levels, a verifier
  rejects deeper input as malformed before Class 1 check 1 and never rejects input 128 levels deep or
  less for its depth alone, with `vectors/json-nesting/` as its conformance set.
  `spec/interop-profile-v1.md` §5.2, `VECTORS.md` and the vector README and manifest cite it.
  Nothing is posted until the -06 cut; the wire value stays `draft-mih-scitt-agent-action-capsule-05`.
- The capsule draft states the Producer Envelope CBOR encoding rule (AAC#258): -06's Producer Envelope
  wire profile says every CBOR data item, protected-header contents included, has a definite length and
  preferred serialization (RFC 8949 §4.1), every NaN is in half precision, map keys are unique, the
  outermost tag 18 is the only tag, the unprotected header is a map and the payload and signature are
  byte strings, and a verifier rejects any violation. Python, Go, TypeScript and Rust already enforced
  it (AAC#256); `vectors/producer-envelope/` pins it, and its README now cites -06.
  A Producer Envelope is one CBOR item with no trailing octets after the outer item or the protected
  header (AAC#527); `vectors/producer-envelope/` adds `outer-trailing-octet` and
  `protected-trailing-octet`, which the implementations' vector tests run.
- The settlement draft cites the JSON nesting limit (AAC#518): the in-tree working revision
  `spec/draft-mih-agent-settlement-records-01.md` (cut from the posted -00, built by `make settlement`)
  says a leg record is subject to the capsule profile's 128-level limit, which a verifier applies to
  each leg record before any settlement check, and cites capsule draft -06. The `settlement` member's
  `version` stays `"0"`; `vectors/settlement/` and the implementations still cite -00. Nothing is
  posted until capsule -06 is.
- Evidence Bundle -02 in Go, TypeScript and Rust, as the Python reference reads it: every case of
  the three -02 vector directories passes in all four languages. Go: `CertificateModeUnsupported`,
  `CheckCategoryCoverage`, `VerificationResult.CategoryCoverage`, the `Options` inputs
  `CategorySets`, `CategoryRequest` and `RecordCategories`, and the producer's optional
  `LeafContentSource` with `BuildOptions.CarryNonRecordLeaves`. TypeScript: `CERTIFICATE_MODE_UNSUPPORTED`,
  `checkCategoryCoverage` (`category-coverage.ts`), `categoryCoverage` on every result, the
  `verifyBundle` options `categorySets`, `categoryRequest` and `recordCategories`, and the optional
  `ProofSource.leafContent` with `carryNonRecordLeaves`. Rust: see its changelog. The `category_coverage` signature
  verifies under strict Ed25519 in all four (a small-order or non-canonical key or R, or S >= L, is
  refused; vector `neg-signature-s-not-reduced`). The interlock
  (`scripts/cross-language-interlock.sh`) adds `padded-whole-log` and `padded-tampered`, built by
  every language from `vectors/cross-language/bundle-producer-padded-log.json` and read by every
  strict verifier.
- Evidence Bundle -02 `category_coverage_request`: an Evidence Request holding an unpaired surrogate
  escape such as `\ud800` is not read (`NOT_CHECKED`) in Python, Go, TypeScript and Rust (I-JSON,
  RFC 7493 Section 2.1); Python no longer keeps the surrogate and Go no longer reads it as U+FFFD.
  Vector `request-lone-surrogate`. How large an integer and how deep a nesting a request may hold
  is implementation-defined and not pinned.
- Evidence Bundle -02, page reading (Go `bundle.VerifyBundleForPage`, TypeScript
  `buildVerifiedBundleContext`): since the plain checks now read a producer selection, a selection
  the strict checks call INVALID, or that a page without Ed25519 cannot check strictly, keeps its
  plain claims with per-record membership failed, so the page still refuses it.

## python 0.15.0 — 2026-10-31

Tag `python/v0.15.0`.

- Rollout gate: no producer may emit `non_record_leaves` until all four verifiers (Go, Python,
  TypeScript, Rust), `capsulectl`, the hosted verify page and Evidencebook have released the check.
  A verifier from this release reads them; a producer's flag for emitting them stays off until each
  of those has released it.
- One stated decoding rule for COSE Receipts (AAC#520). `vectors/bundle/strict/README.md` "COSE
  Receipts" said only that decoding "follows the scitt-cose verifiers", and the four languages
  decided 37 of 62 single-encoding test receipts differently. The strict Bundle check now decodes
  the COSE_Sign1, its protected header and each inclusion proof under the receipt encoding rule of
  `spec/interop-profile-v1.md` §6.2.2, which the anchor check already used: definite lengths,
  shortest arguments, no repeated key, integer or text keys, valid UTF-8, no float, no simple value
  but false, true and null, no tag but the outer 18, at most 16 levels. The README also states the
  10,485,760-octet and 16-proof limits, that a header label the check does not read is ignored
  whatever its value, provided the receipt meets the encoding rule (only the labels listed there
  are read for decisions), and the `crit` rule; §6.2.2 adds the UTF-8 words and that no array or map is
  limited in length below the octet limit. Changed outcomes: a receipt with a float, a tag, a bignum
  or a non-shortest inclusion proof now fails, so `pos-witness-registration-time-invalid` (a float
  `iat`) and `pos-witness-registration-time-float-claim-key` are now
  `neg-witness-registration-time-float-iat` and `neg-witness-registration-time-float-claim-key`,
  INVALID: RFC 8392 allows a float NumericDate; this profile does not. Go: `VerifyCOSEReceipt` decodes with the shared `strictReceiptItem` (the lenient proof
  decoding is gone), and Go's decoding no longer stops at 131,072 array items or map pairs, in both
  checks. TypeScript: `verifyCoseReceipt` decodes with the new `decodeReceiptItem` (the lenient path
  is gone). Python: the receipt check runs the rule and the `crit` check before scitt-cose, whose
  reading and understood labels differ by version. 25 new strict vectors (`vectors/bundle/strict/`,
  now 99 cases).

- The embedded copy of `REGISTRY.md` cites the base draft's -05 section numbers (AAC#501, closes
  #497).
- The capsule draft states the JSON nesting limit (AAC#498): the in-tree working revision
  `spec/draft-mih-scitt-agent-action-capsule-06.md` (cut from the posted -05, `spec/Makefile` now
  gates it) says in Conventions that a JSON text or value nests at most 128 levels, a verifier
  rejects deeper input as malformed before Class 1 check 1 and never rejects input 128 levels deep or
  less for its depth alone, with `vectors/json-nesting/` as its conformance set.
  `spec/interop-profile-v1.md` §5.2, `VECTORS.md` and the vector README and manifest cite it.
  Nothing is posted until the -06 cut; the wire value stays `draft-mih-scitt-agent-action-capsule-05`.
- The capsule draft states the Producer Envelope CBOR encoding rule (AAC#258): -06's Producer Envelope
  wire profile says every CBOR data item, protected-header contents included, has a definite length and
  preferred serialization (RFC 8949 §4.1), every NaN is in half precision, map keys are unique, the
  outermost tag 18 is the only tag, the unprotected header is a map and the payload and signature are
  byte strings, and a verifier rejects any violation. Python, Go, TypeScript and Rust already enforced
  it (AAC#256); `vectors/producer-envelope/` pins it, and its README now cites -06.
  A Producer Envelope is one CBOR item with no trailing octets after the outer item or the protected
  header (AAC#527); `vectors/producer-envelope/` adds `outer-trailing-octet` and
  `protected-trailing-octet`, which the implementations' vector tests run.
- The settlement draft cites the JSON nesting limit (AAC#518): the in-tree working revision
  `spec/draft-mih-agent-settlement-records-01.md` (cut from the posted -00, built by `make settlement`)
  says a leg record is subject to the capsule profile's 128-level limit, which a verifier applies to
  each leg record before any settlement check, and cites capsule draft -06. The `settlement` member's
  `version` stays `"0"`; `vectors/settlement/` and the implementations still cite -00. Nothing is
  posted until capsule -06 is.
- Evidence Bundle -02 (`spec/draft-mih-zhang-agent-disclosure-bundle-02.md`, Python reference).
  Certificate modes: `verify_bundle` reads
  `completeness.selection` as the certificate's mode; a producer-selected Bundle is no longer a
  failure in plain mode, and any other value withholds interval coverage and per-record
  membership with `certificate_mode_unsupported`, never a failure. Non-record leaves: a range
  covers padding leaves carried in full in `completeness_certificate.non_record_leaves`; each
  position of the interval is a record's membership, a recomputed padding leaf, or missing; a leaf
  of an undefined `record_type` makes the Bundle INCOMPLETE. `build_evidence_bundle` carries them
  only with `carry_non_record_leaves=True` and a source with the optional `leaf_content`
  capability; a source without it builds exactly as before. Category coverage: the
  `category_coverage` member is reported as five properties
  (`agent_action_capsule.category_coverage`, `BundleVerificationResult.category_coverage`), with
  `verify_bundle` inputs `category_sets`, `category_request` and `record_categories`; in strict
  mode a `FAIL` of its form, signature or consistency is INVALID. Vectors:
  `vectors/bundle/non-record-leaves/`, `vectors/bundle/certificate-mode/` and
  `vectors/bundle/category-coverage/` (`python/scripts/generate_bundle_02_vectors.py`).
- Evidence Bundle -02 in Go, TypeScript and Rust, as the Python reference reads it: every case of
  the three -02 vector directories passes in all four languages. Go: `CertificateModeUnsupported`,
  `CheckCategoryCoverage`, `VerificationResult.CategoryCoverage`, the `Options` inputs
  `CategorySets`, `CategoryRequest` and `RecordCategories`, and the producer's optional
  `LeafContentSource` with `BuildOptions.CarryNonRecordLeaves`. TypeScript: `CERTIFICATE_MODE_UNSUPPORTED`,
  `checkCategoryCoverage` (`category-coverage.ts`), `categoryCoverage` on every result, the
  `verifyBundle` options `categorySets`, `categoryRequest` and `recordCategories`, and the optional
  `ProofSource.leafContent` with `carryNonRecordLeaves`. Rust: see its changelog. The `category_coverage` signature
  verifies under strict Ed25519 in all four (a small-order or non-canonical key or R, or S >= L, is
  refused; vector `neg-signature-s-not-reduced`). The interlock
  (`scripts/cross-language-interlock.sh`) adds `padded-whole-log` and `padded-tampered`, built by
  every language from `vectors/cross-language/bundle-producer-padded-log.json` and read by every
  strict verifier.
- Evidence Bundle -02 `category_coverage_request`: an Evidence Request holding an unpaired surrogate
  escape such as `\ud800` is not read (`NOT_CHECKED`) in Python, Go, TypeScript and Rust (I-JSON,
  RFC 7493 Section 2.1); Python no longer keeps the surrogate and Go no longer reads it as U+FFFD.
  Vector `request-lone-surrogate`. How large an integer and how deep a nesting a request may hold
  is implementation-defined and not pinned.
- Python, strict: a producer-selected Bundle whose signed checkpoint is contradicted by a stated
  copy (#380) keeps per-record membership withheld (`checkpoint_unverified`), as Go, Rust and
  TypeScript report, unless its certificate carries `non_record_leaves`, which fails it
  (`completeness_certificate_invalid`, vector `neg-producer-selected-certificate-log-id-non-record-leaves`);
  the -02 reading against the stated checkpoint applies only when no signed
  checkpoint is carried.
- Evidence Bundle -02, empty-history Bundles (Go and Python): a Bundle with an empty `records`
  array and no `root` shows that a stream has no history to disclose, whether never started or
  cleared (a new stream, new `log_id`). When well formed (`records_mode` `complete`,
  `payloads_mode` `none`, no certificate, disclosures or disclosure record), graph closure passes,
  interval coverage and per-record membership are withheld with `no_records`, and the result
  carries `history` (Go `VerificationResult.History`, Python `BundleVerificationResult.history`):
  no history, since the signed checkpoint's `timestamp` when `checkpoint.cose` verifies. Otherwise
  the Bundle fails graph closure. Go `bundle.EmptyHistory` and Python
  `bundle.is_empty_history` test the shape. In `composed/v1` (Go), a join with an empty-history
  member derives `one_sided`; under `controller_binding` only when the key that signed its
  checkpoint is bound, `unjoined` when not, and `not_derivable` without a verified checkpoint.
  Strict mode is unchanged: a standalone empty-history Bundle is still INVALID there
  (`no_records`). TypeScript and Rust read an empty-history Bundle as malformed (no `root`).
- Python: the Evidence Request octets of `category_coverage` are read under the one JSON nesting
  limit (`loads_bounded`, #503): octets nested more than 128 levels deep leave the request property
  NOT_CHECKED.

## go 0.18.0 — 2026-10-31

Tag `go/v0.18.0`.

- One JSON nesting limit, 128 levels, in Go, Python, TypeScript and Rust (AAC#498, AAC#427). `[]`
  is one level. Before, Go's `evidencerequest.DecodeJSON` (Controller Binding, the history profiles,
  the request reader) read 33 levels, Go's interop reader 513, Go's canonicalizer and verifiers
  10,000, TypeScript 1,001, Rust 128 and Python up to its recursion limit, so one document could
  be read by one verifier and refused by another. Now every strict reader refuses deeper text as
  malformed, RFC 8785 JCS refuses a deeper value (Python `NestingTooDeepError`, a `ValueError`;
  Go and TypeScript errors as before), Class 1 verification reports only `verifier_internal_error`
  for a deeper Capsule, and Bundle verification `bundle_malformed` on every claim, in plain and
  strict mode. Go `canonical.MaxNestingDepth` is 128 (was 10,000); Go `bundle.DecodeFragment` and
  `bundle.Decode`, the Rekor entry reader and the settlement wrapped-object reader refuse deeper
  text too. Python adds `canonical.MAX_NESTING_DEPTH`, `too_deep`, `json_text_too_deep` (one linear
  pass) and `loads_bounded`; `decode_fragment` raises `ValueError` past the limit, and its JCS,
  `normalize`, strict readers, fragment decoder and verifiers no longer raise `RecursionError` at
  any depth on Python 3.9 to 3.14. TypeScript `verifyClass1` returns a result for input nested
  beyond the stack instead of rejecting with `RangeError`, and the Rekor entry and settlement
  wrapped-object readers refuse deeper JSON. Go `verify.DecodeCapsuleJSON`, `witness.ParseDirectory`
  and the `standardhistory` card reader refuse it too; Python `standard_history.check_card` reads a
  deeper card as no card, and the `capsule` command reads files and ledger lines through
  `loads_bounded`. A record or settlement leg nested past the limit is `invalid` / `capsule_invalid`
  alone in all four languages (Python and TypeScript used to grade an unsigned one `unclaimed`).
  Breaking: a disclosed payload nested 129 to 10,000
  levels deep, committed by an earlier Go or TypeScript producer, has no JSON-DIGEST any more, so it
  now reads as `disclosure_mismatch` (as tampered) instead of disclosed; such a Capsule never
  verified in Rust. New
  shared vectors `vectors/json-nesting/` (9 cases at and past the limit), regenerated by
  `python/scripts/generate_json_nesting_vectors.py`. The evidence-interop/1 profile (`spec/interop-profile-v1.md` §5.2) states the limit; the capsule draft does not yet.

- Witness Receipts over an anchor (SH-4, AAC#508). Spec: IP v1 §6.2.2 registers the kind
  `cll-witness-receipt`, an RFC 9942 COSE Receipt (RFC9162_SHA256) whose leaf entry is the anchor
  digest and which travels beside an answer, never in `verification`, and the check
  `anchor_witnessed`, outside the envelope properties and the §8 mapping: a Receipt passes when it
  verifies over the anchor under a witness key the relying party's policy lists, and the anchor's
  witnessed time is the earliest protected `iat` of a passing Receipt, always with that Receipt's
  witness (P-67). SH §6 "The witness line" now lets a verifier say a standard card's snapshot was
  witnessed, at that time and by that witness, only when `anchor_witnessed` is `PASS`, and never
  that a witness checked the counts; `anchor_inclusion` stays `NOT_CHECKED` for a card. No card
  member, counting table, wording pack or envelope check changes. Go `witness.CheckAnchorWitnessed`,
  Python `witness.check_anchor_witnessed` and TypeScript `checkAnchorWitnessed` (the `witness`
  entry point) run the new `vectors/anchor-witness-v1/` (69 cases, positive and MUST-reject).
- Spec: a verifier may draw a `standard_history/1` card's `outcomes` tally as one bar (AAC#507,
  AAC#506). HF §4.6 gains an opt-in "count bar" that only SH §6 allows: it draws the counts and is not
  a ratio, carries no figure, scale or marker, is never aligned or ordered across subjects, and is
  none when `of` is 0; no other proportional graphic is allowed. SH §6 also says what a verifier may
  say about a witness receipt that came with a card: that one came with it, not checked against it,
  and never that a witness saw or checked the snapshot until SH-4 is closed. No card member, vector
  or wire form changes.
- Evidence Request -02 §4.7 unavailable-window statements are read in Go, Python and Rust (AAC#477).
  Go `evidencerequest.RecognizeUnavailableWindow` and Python
  `evidence_request.recognize_unavailable_window` say whether a reader recognizes a statement (a
  reason class from the closed list, `start` <= `end`, the responder key's signature checked in the
  vectors' signature profile (strict Ed25519 over the RFC 8785 form of the present members among
  `end`, `reason_class` and `start`; -02 §4.7 item 3 leaves the format to the deployment), and at
  least one accepted receipt) and give its registration time, the earliest accepted receipt's (the
  first given on a tie), or why it is ignored
  (`malformed`, `not_signed_by_responder`, `not_registered`). `DisplayAbsence` and
  `display_absence` show a recorded absence beside the statements held: covered by closed-interval
  overlap with the waiting window, shown as "no answer; holder states unavailability" with each
  covering statement's class, stated period, registration time and `stated_afterwards`. Refusal,
  pending and the retention classification are unchanged. Go and Rust now run every case of
  `vectors/evidence-request/unavailable-window.json` (35), and the Python vector test calls the
  library reader instead of its own copy. `scripts/evidence-request-interlock.sh` gains a step in
  which Python, Go and Rust each report exactly the corpus's expectation for all 35 cases. Go's
  strict Ed25519 check moves from `witness` to `internal/ed25519strict`, and Python's to
  `agent_action_capsule._ed25519_strict`, so the witness and evidence-request readers share it.
- Registry predicate table (AAC#496, closes #407): `REGISTRY.md` §19 lists nine predicates
  (`performed`, `acknowledged`, `settled`, `refunded`, `disputed`, `adjudicated(outcome, judge, pack)`,
  `controls-domain`, `key-continuous-since`, `answered-within-deadline`), each with its version,
  allowed sources, unit and work class, and a verifier reports a predicate the table does not list
  as `NOT_CHECKED`. The section is a table, not a registry. The Go, Python and Rust embedded copies
  of `REGISTRY.md` are updated byte for byte.
- One History frame (`spec/history-frame-v0.md`, AAC#452): the rules every History shares, a
  closed set of fifteen frame parameters, and per instance a counting table and a wording pack
  pinned by digest (`spec/history-frame/`). Standard History (`standard_history/1`), the
  Personal-Agent History Basic and Outcome levels (`personal_history_basic/1`,
  `personal_history_outcome/1`) and Inference-Service History (`inference-service-history/0`) are
  restated as its instances. The period rules stay Inference-Service History's own. No identifier,
  definition digest or vector changes; SH §9 gains a "Differencing" note, and SH now states the
  frame's composition rule (separate subjects compose only by an evidence-backed key link), which
  it did not state before. New
  `vectors/history-frame-v0/` (9 cases: the four instances' documents, a mismatched pack digest
  and four other negatives), and the four instance generators assert that the documents match what
  they emit.

## ts 0.12.0 — 2026-10-31

Tag `ts/v0.12.0`.

- One JSON nesting limit, 128 levels, in Go, Python, TypeScript and Rust (AAC#498, AAC#427). `[]`
  is one level. Before, Go's `evidencerequest.DecodeJSON` (Controller Binding, the history profiles,
  the request reader) read 33 levels, Go's interop reader 513, Go's canonicalizer and verifiers
  10,000, TypeScript 1,001, Rust 128 and Python up to its recursion limit, so one document could
  be read by one verifier and refused by another. Now every strict reader refuses deeper text as
  malformed, RFC 8785 JCS refuses a deeper value (Python `NestingTooDeepError`, a `ValueError`;
  Go and TypeScript errors as before), Class 1 verification reports only `verifier_internal_error`
  for a deeper Capsule, and Bundle verification `bundle_malformed` on every claim, in plain and
  strict mode. Go `canonical.MaxNestingDepth` is 128 (was 10,000); Go `bundle.DecodeFragment` and
  `bundle.Decode`, the Rekor entry reader and the settlement wrapped-object reader refuse deeper
  text too. Python adds `canonical.MAX_NESTING_DEPTH`, `too_deep`, `json_text_too_deep` (one linear
  pass) and `loads_bounded`; `decode_fragment` raises `ValueError` past the limit, and its JCS,
  `normalize`, strict readers, fragment decoder and verifiers no longer raise `RecursionError` at
  any depth on Python 3.9 to 3.14. TypeScript `verifyClass1` returns a result for input nested
  beyond the stack instead of rejecting with `RangeError`, and the Rekor entry and settlement
  wrapped-object readers refuse deeper JSON. Go `verify.DecodeCapsuleJSON`, `witness.ParseDirectory`
  and the `standardhistory` card reader refuse it too; Python `standard_history.check_card` reads a
  deeper card as no card, and the `capsule` command reads files and ledger lines through
  `loads_bounded`. A record or settlement leg nested past the limit is `invalid` / `capsule_invalid`
  alone in all four languages (Python and TypeScript used to grade an unsigned one `unclaimed`).
  Breaking: a disclosed payload nested 129 to 10,000
  levels deep, committed by an earlier Go or TypeScript producer, has no JSON-DIGEST any more, so it
  now reads as `disclosure_mismatch` (as tampered) instead of disclosed; such a Capsule never
  verified in Rust. New
  shared vectors `vectors/json-nesting/` (9 cases at and past the limit), regenerated by
  `python/scripts/generate_json_nesting_vectors.py`. The evidence-interop/1 profile (`spec/interop-profile-v1.md` §5.2) states the limit; the capsule draft does not yet.

- Witness Receipts over an anchor (SH-4, AAC#508). Spec: IP v1 §6.2.2 registers the kind
  `cll-witness-receipt`, an RFC 9942 COSE Receipt (RFC9162_SHA256) whose leaf entry is the anchor
  digest and which travels beside an answer, never in `verification`, and the check
  `anchor_witnessed`, outside the envelope properties and the §8 mapping: a Receipt passes when it
  verifies over the anchor under a witness key the relying party's policy lists, and the anchor's
  witnessed time is the earliest protected `iat` of a passing Receipt, always with that Receipt's
  witness (P-67). SH §6 "The witness line" now lets a verifier say a standard card's snapshot was
  witnessed, at that time and by that witness, only when `anchor_witnessed` is `PASS`, and never
  that a witness checked the counts; `anchor_inclusion` stays `NOT_CHECKED` for a card. No card
  member, counting table, wording pack or envelope check changes. Go `witness.CheckAnchorWitnessed`,
  Python `witness.check_anchor_witnessed` and TypeScript `checkAnchorWitnessed` (the `witness`
  entry point) run the new `vectors/anchor-witness-v1/` (69 cases, positive and MUST-reject).
- Spec: a verifier may draw a `standard_history/1` card's `outcomes` tally as one bar (AAC#507,
  AAC#506). HF §4.6 gains an opt-in "count bar" that only SH §6 allows: it draws the counts and is not
  a ratio, carries no figure, scale or marker, is never aligned or ordered across subjects, and is
  none when `of` is 0; no other proportional graphic is allowed. SH §6 also says what a verifier may
  say about a witness receipt that came with a card: that one came with it, not checked against it,
  and never that a witness saw or checked the snapshot until SH-4 is closed. No card member, vector
  or wire form changes.
- One History frame (`spec/history-frame-v0.md`, AAC#452): the rules every History shares, a
  closed set of fifteen frame parameters, and per instance a counting table and a wording pack
  pinned by digest (`spec/history-frame/`). Standard History (`standard_history/1`), the
  Personal-Agent History Basic and Outcome levels (`personal_history_basic/1`,
  `personal_history_outcome/1`) and Inference-Service History (`inference-service-history/0`) are
  restated as its instances. The period rules stay Inference-Service History's own. No identifier,
  definition digest or vector changes; SH §9 gains a "Differencing" note, and SH now states the
  frame's composition rule (separate subjects compose only by an evidence-backed key link), which
  it did not state before. New
  `vectors/history-frame-v0/` (9 cases: the four instances' documents, a mismatched pack digest
  and four other negatives), and the four instance generators assert that the documents match what
  they emit.

## python 0.14.0 — 2026-10-31

Tag `python/v0.14.0`.

- Witness Receipts over an anchor (SH-4, AAC#508). Spec: IP v1 §6.2.2 registers the kind
  `cll-witness-receipt`, an RFC 9942 COSE Receipt (RFC9162_SHA256) whose leaf entry is the anchor
  digest and which travels beside an answer, never in `verification`, and the check
  `anchor_witnessed`, outside the envelope properties and the §8 mapping: a Receipt passes when it
  verifies over the anchor under a witness key the relying party's policy lists, and the anchor's
  witnessed time is the earliest protected `iat` of a passing Receipt, always with that Receipt's
  witness (P-67). SH §6 "The witness line" now lets a verifier say a standard card's snapshot was
  witnessed, at that time and by that witness, only when `anchor_witnessed` is `PASS`, and never
  that a witness checked the counts; `anchor_inclusion` stays `NOT_CHECKED` for a card. No card
  member, counting table, wording pack or envelope check changes. Go `witness.CheckAnchorWitnessed`,
  Python `witness.check_anchor_witnessed` and TypeScript `checkAnchorWitnessed` (the `witness`
  entry point) run the new `vectors/anchor-witness-v1/` (69 cases, positive and MUST-reject).
- Spec: a verifier may draw a `standard_history/1` card's `outcomes` tally as one bar (AAC#507,
  AAC#506). HF §4.6 gains an opt-in "count bar" that only SH §6 allows: it draws the counts and is not
  a ratio, carries no figure, scale or marker, is never aligned or ordered across subjects, and is
  none when `of` is 0; no other proportional graphic is allowed. SH §6 also says what a verifier may
  say about a witness receipt that came with a card: that one came with it, not checked against it,
  and never that a witness saw or checked the snapshot until SH-4 is closed. No card member, vector
  or wire form changes.
- One JSON nesting limit, 128 levels, in Go, Python, TypeScript and Rust (AAC#498, AAC#427). `[]`
  is one level. Before, Go's `evidencerequest.DecodeJSON` (Controller Binding, the history profiles,
  the request reader) read 33 levels, Go's interop reader 513, Go's canonicalizer and verifiers
  10,000, TypeScript 1,001, Rust 128 and Python up to its recursion limit, so one document could
  be read by one verifier and refused by another. Now every strict reader refuses deeper text as
  malformed, RFC 8785 JCS refuses a deeper value (Python `NestingTooDeepError`, a `ValueError`;
  Go and TypeScript errors as before), Class 1 verification reports only `verifier_internal_error`
  for a deeper Capsule, and Bundle verification `bundle_malformed` on every claim, in plain and
  strict mode. Go `canonical.MaxNestingDepth` is 128 (was 10,000); Go `bundle.DecodeFragment` and
  `bundle.Decode`, the Rekor entry reader and the settlement wrapped-object reader refuse deeper
  text too. Python adds `canonical.MAX_NESTING_DEPTH`, `too_deep`, `json_text_too_deep` (one linear
  pass) and `loads_bounded`; `decode_fragment` raises `ValueError` past the limit, and its JCS,
  `normalize`, strict readers, fragment decoder and verifiers no longer raise `RecursionError` at
  any depth on Python 3.9 to 3.14. TypeScript `verifyClass1` returns a result for input nested
  beyond the stack instead of rejecting with `RangeError`, and the Rekor entry and settlement
  wrapped-object readers refuse deeper JSON. Go `verify.DecodeCapsuleJSON`, `witness.ParseDirectory`
  and the `standardhistory` card reader refuse it too; Python `standard_history.check_card` reads a
  deeper card as no card, and the `capsule` command reads files and ledger lines through
  `loads_bounded`. A record or settlement leg nested past the limit is `invalid` / `capsule_invalid`
  alone in all four languages (Python and TypeScript used to grade an unsigned one `unclaimed`).
  Breaking: a disclosed payload nested 129 to 10,000
  levels deep, committed by an earlier Go or TypeScript producer, has no JSON-DIGEST any more, so it
  now reads as `disclosure_mismatch` (as tampered) instead of disclosed; such a Capsule never
  verified in Rust. New
  shared vectors `vectors/json-nesting/` (9 cases at and past the limit), regenerated by
  `python/scripts/generate_json_nesting_vectors.py`. The evidence-interop/1 profile (`spec/interop-profile-v1.md` §5.2) states the limit; the capsule draft does not yet.

- Evidence Request -02 §4.7 unavailable-window statements are read in Go, Python and Rust (AAC#477).
  Go `evidencerequest.RecognizeUnavailableWindow` and Python
  `evidence_request.recognize_unavailable_window` say whether a reader recognizes a statement (a
  reason class from the closed list, `start` <= `end`, the responder key's signature checked in the
  vectors' signature profile (strict Ed25519 over the RFC 8785 form of the present members among
  `end`, `reason_class` and `start`; -02 §4.7 item 3 leaves the format to the deployment), and at
  least one accepted receipt) and give its registration time, the earliest accepted receipt's (the
  first given on a tie), or why it is ignored
  (`malformed`, `not_signed_by_responder`, `not_registered`). `DisplayAbsence` and
  `display_absence` show a recorded absence beside the statements held: covered by closed-interval
  overlap with the waiting window, shown as "no answer; holder states unavailability" with each
  covering statement's class, stated period, registration time and `stated_afterwards`. Refusal,
  pending and the retention classification are unchanged. Go and Rust now run every case of
  `vectors/evidence-request/unavailable-window.json` (35), and the Python vector test calls the
  library reader instead of its own copy. `scripts/evidence-request-interlock.sh` gains a step in
  which Python, Go and Rust each report exactly the corpus's expectation for all 35 cases. Go's
  strict Ed25519 check moves from `witness` to `internal/ed25519strict`, and Python's to
  `agent_action_capsule._ed25519_strict`, so the witness and evidence-request readers share it.
- Registry predicate table (AAC#496, closes #407): `REGISTRY.md` §19 lists nine predicates
  (`performed`, `acknowledged`, `settled`, `refunded`, `disputed`, `adjudicated(outcome, judge, pack)`,
  `controls-domain`, `key-continuous-since`, `answered-within-deadline`), each with its version,
  allowed sources, unit and work class, and a verifier reports a predicate the table does not list
  as `NOT_CHECKED`. The section is a table, not a registry. The Go, Python and Rust embedded copies
  of `REGISTRY.md` are updated byte for byte.
- Security, strict Ed25519 on trusted-key paths: each Ed25519 check under a pinned, registered or
  trusted key now uses the strict rule of #447 (A and R canonical and not of small order, S < L,
  then the cofactorless check), so a small-order key no longer verifies a forgery over any message,
  except the record-key paths left for #322 (Go `evidencerequest.VerifySignature` in `reply.go`, and
  the Go, Rust, TypeScript and Python producer envelopes). Go: the
  interop profile's envelope, refusal and acceptance signatures, the CLL checkpoint
  (`anchor_inclusion` step 10), the native JWS check (`CheckJWSEdDSA`), controller-binding and
  revocation signatures by an `ed25519` key, and the settlement `wrapped_resigned` check; the
  helper moves from `witness` to `internal/ed25519strict`. Python: `interop_profile` (every
  signature it checks), `evidence_request` (which already refused a small-order key, and whose
  `cryptography` verify already refused a non-canonical R and S >= L; a small-order R is now
  refused too), the settlement `wrapped_resigned` check and `verify --transparent` (the Signed
  Statement under the issuer key and each receipt under the log key); the helper moves from
  `witness` to `agent_action_capsule._ed25519_strict`. TypeScript: the settlement
  `wrapped_resigned` check and countersign/v1 signatures, which no longer depend on whether the
  runtime's WebCrypto, which varies by version, refuses these; the helper moves from
  `cose-receipt.ts` to `ed25519-strict.ts`. Honest signatures verify as before. (#448)
- One History frame (`spec/history-frame-v0.md`, AAC#452): the rules every History shares, a
  closed set of fifteen frame parameters, and per instance a counting table and a wording pack
  pinned by digest (`spec/history-frame/`). Standard History (`standard_history/1`), the
  Personal-Agent History Basic and Outcome levels (`personal_history_basic/1`,
  `personal_history_outcome/1`) and Inference-Service History (`inference-service-history/0`) are
  restated as its instances. The period rules stay Inference-Service History's own. No identifier,
  definition digest or vector changes; SH §9 gains a "Differencing" note, and SH now states the
  frame's composition rule (separate subjects compose only by an evidence-backed key link), which
  it did not state before. New
  `vectors/history-frame-v0/` (9 cases: the four instances' documents, a mismatched pack digest
  and four other negatives), and the four instance generators assert that the documents match what
  they emit.
- Controller Binding v0: a using profile may declare a revocation list complete (AAC#482,
  `spec/controller-binding-v0.md` §5.1, §6.1, §9.4, §12; CB-1 narrowed). Additive: with no
  declaration every result is as before.
  - The list is a JSON array of revocation statements. The declaration beside it names the
    `profile`, the party that asserts completeness (`asserted_by`), the `binding`, the list's
    SHA-256 (`list_digest`), `as_of` and the profile's freshness bound `max_age` in seconds.
  - `controller_binding_revocation` is `PASS` when the declaration counts: it names this binding
    and these octets, `as_of` is at or after every T and at or before the evaluation time E, and
    E is at most `max_age` after `as_of`. The `PASS` is reported as the asserting party's statement
    about that list, never as proof that no statement exists. Otherwise it is `NOT_CHECKED`, never
    `FAIL`; a statement in the list that applies is `FAIL` whether or not the declaration counts.
  - A malformed declaration does not count, and the list's entries are still received statements.
    With no T, no declaration counts. E is the evaluation time, which a using profile may pin.
    `max_age` is compared in whole seconds. The declaration is unsigned, so a verifier takes it only
    through the using profile's own channel and reports `asserted_by` as delivered.
  - `vectors/controller-binding-v0/`: sixteen new cases (`complete-list`,
    `complete-list-statement-by-other-key`, `complete-list-revoked`, `complete-list-stale`,
    `complete-list-past-max-age`, `complete-list-as-of-future`, `complete-list-other-binding`,
    `complete-list-digest-mismatch`, `complete-list-not-an-array`, `complete-list-large-max-age`,
    `complete-list-extra-member`, `complete-list-max-age-negative`,
    `complete-list-max-age-fractional`, `complete-list-max-age-too-large`,
    `complete-list-as-of-malformed`, `complete-list-malformed-revoked`), 42 in all; the first 26
    are unchanged.
  - Go: `controllerbinding` gains `Declaration`, `ParseDeclaration`, `RevocationList`
    (`Options.RevocationList`, carrying the declaration's JSON object as received) and `ListReport`
    (`Report.RevocationList`, with a diagnostic `reason` when the declaration does not count).
    `cross_language binding` reads an optional `revocation_list` member (`declaration`, `list`,
    `evaluated_at`); its exit codes are unchanged, and only a declaration that is not a JSON object
    is exit 2.
- Inference-Service History is written against `evidence-interop/1` (AAC#484): a node serves a
  History under /0 or /1, whichever the request names, and under /1 sheds load with
  `capacity_exceeded` (`UNKNOWN`) instead of `policy_declined` (`WITHHELD`). Its definitions,
  Histories and digests do not change. `vectors/inference-service-history-v0/` stays the frozen /0
  set; new `vectors/inference-service-history-v0-interop-v1/` (28 cases: the 27 under /1 and
  `refused-capacity-exceeded`), from the same generator with `--profile 1`.
- Interop profile `evidence-interop/1` (`spec/interop-profile-v1.md`, AAC#479): `evidence-interop/0`
  with Evidence Request re-pinned from -01 to -02 as posted (2026-10-31, archive SHA-256
  `ee5e2b90…`). §9.1 lists ten refusal reasons, and §8.1 maps `capacity_exceeded` and
  `request_unauthenticated` to `UNKNOWN`, never `WITHHELD`. Load shedding is `capacity_exceeded`,
  so `policy_declined` and `not_authorized` are statements about policy. A refusal's reason is
  checked against the tokens of the identifier its request asks for. -02 §4.7 (unavailable-window
  statements) is deferred (P-66); adopting it later most likely takes `evidence-interop/2`.
  `spec/interop-profile-v0.md` and its corpora are unchanged and frozen at 1456285. New corpora
  `vectors/interop-profile-v1/` (58 cases) and `vectors/interop-profile-v1-requirement-facts/`
  (2), from the same generator with `--profile 1`. The six host profiles that cite
  `evidence-interop/0` each state that they stay on it. Python `interop_profile` and Go
  `evidencerequest` verify both identifiers (`PROFILE_IDS`, `Profiles`); Python
  `evidence_request.sign_envelope` and `Envelope.verify_for` take `profile` (default /0; the
  envelope must name the identifier requested), and Go `ParseRequest` accepts a /1 request and
  `Refusal.ConformingUnder` and `VerifyForProfile` check a refusal under a given identifier
  (`Conforming` and `VerifyFor` stay /0's).
- Evidence Request -02 refusal reasons `capacity_exceeded` (a limit of the responder's own: load, a
  size limit, a full replay cache, a transient fault) and `request_unauthenticated` (a requester
  authentication a deployment profile defines does not verify) (AAC#478, Mesh-LLM/capsules-plugin#114).
  Load shedding refuses `capacity_exceeded`, not `policy_declined`, so `policy_declined` and
  `not_authorized` are statements about policy; `capacity_exceeded` is never a retention breach and
  `request_unauthenticated` is a property of the request. New corpus
  `vectors/evidence-request/refusal-02.json` (11 cases). Go `evidencerequest` and Python
  `agent_action_capsule.evidence_request` register both tokens (`RefusalReasons`,
  `REFUSAL_REASONS`) and classify them under a retention commitment; both read the new corpus. The
  interop profile's `evidence-interop/0` keeps the eight -01 tokens, so Go `Refusal.Conforming`
  and `VerifyFor` refuse a refusal with either new token, while `CheckRefusal` (the ER-level
  check) accepts it; `evidence-interop/1` registers both (below).
- Evidence Request -02 (`spec/draft-mih-agent-evidence-request-02.md`, dated 2026-10-30, not
  posted), cut from the posted -01; `spec/Makefile` `EVREQ` builds -02. New §4.7 "Unavailable-Window
  Statements" (AAC#473): a responder MAY seal a signed, registered statement that it was unavailable
  from `start` to `end`, with one `reason_class` from a closed list (`flood`, `maintenance`,
  `outage`, `other_declared`), not a registry. A reader that holds an absence and a statement
  covering it shows "no answer; holder states unavailability" with the class and the stated period,
  never a refusal and never as if no statement existed; shows the statement as the responder's own
  word, never as proof of attack; and shows its registration time (its earliest receipt from a
  transparency service the reader accepts as independent of the responder) relative to the close of
  the waiting window, labelled "stated afterwards" when later. The absence record and any retention
  commitment it cites are unchanged. §3 adds the terms, §4.4, §4.5 and §4.6 say the absence is
  unchanged, Security, Privacy and IANA Considerations cover the statement, and Appendix A has a
  worked example. Every -01 section number is unchanged. Vectors: new
  `vectors/evidence-request/unavailable-window.json` (35 cases) naming -02, generated by
  `python/scripts/generate_evidence_request_vectors.py` and checked by
  `python/tests/test_evidence_request_vectors.py`. Changed released files:
  `vectors/evidence-request/manifest.json`, `vectors/evidence-request/SHA256SUMS`,
  `vectors/evidence-request/README.md`, `vectors/SHA256SUMS` and `vectors/README.md`. No existing
  case file changed.

- Evidence Request -01 (`spec/draft-mih-agent-evidence-request-01.md`, dated and posted
  2026-10-29). The source edited in place below is now the -01 file. `spec/draft-mih-agent-evidence-request-00.{md,xml,txt}`
  are restored to the posted -00 (commit `bab723f`; xml and txt byte-equal to the IETF archive),
  and `spec/Makefile` `EVREQ` builds -01. New in -01 besides §3.1.1 below: the artifact response
  envelope carries the request digest, an issuance time and a signature over both, the artifact
  digest and the resolved anchor (§4.1); the OPTIONAL `categories` request field, a category set
  identifier and category names, OPTIONAL to implement, an input of the artifact when honored
  and honored alike for every requester, with `coverage` unchanged (§3.9, §5); carriage rules
  and A2A and MCP bindings (§10.1-§10.3); RFC 4648 normative. Vectors: new
  `vectors/evidence-request/categories.json` (14 cases) and `carriage.json` (21 cases), both
  naming -01; `carries.json` now names -01, its cases unchanged. The -00 corpora are unchanged.
  `python/tests/test_evidence_request_vectors.py` checks each corpus's cited sections against the
  revision it names.
- Evidence Request (source then named `-00.md`, now `spec/draft-mih-agent-evidence-request-01.md`): new §3.1.1 "What
  a Record Carries" defines which record members carry a `correlation` identifier and what makes
  a record cite an `exchange` half. The record's format fixes it. For Evidence Layer records that
  is the header's `subject_ref` and any field a profile adds as an equivalent correlation field
  (such as a `correlation` map), and a `links` entry of type `cites`. For Capsules it is the
  correlation fields the Capsule draft names (§3.4 there), and a `references` entry with `citation_purpose` `counterparty_half`
  (`responds_to` does not cite a half). A requester that does not implement a record's format
  treats the record as unchecked, never as not carrying. Vectors: new
  `vectors/evidence-request/carries.json` (5 cases: a positive and a negative per subject form,
  plus a `counterparty_half` entry naming another half). Changed released files: `vectors/evidence-request/manifest.json`,
  `vectors/evidence-request/SHA256SUMS` and `vectors/evidence-request/README.md`, plus
  `vectors/SHA256SUMS` and `vectors/README.md`. No existing case file changed.

- Controller Binding v0: a `bip340` key type, so a key can be bound to a Nostr identity
  (`spec/controller-binding-v0.md` §3.3, §4.1, §9.3; new open points CB-8 and CB-9). Additive: a
  record without the new optional `key_types` member binds two `ed25519` keys, as before, and no
  existing vector changes.
  - **`key_types`** names each bound key's type, because an Ed25519 key and a BIP-340 x-only key are
    both 64 hex characters. A token a verifier does not know gives `controller_binding_signatures`
    `NOT_CHECKED`.
  - **How a `bip340` key signs** a binding record or a revocation statement: a Nostr event (NIP-01)
    of kind 3374, with no tags and the content `<version>:<digest>`, so a key holder signs with the
    tools that already hold a Nostr key. `sig` carries the event's `created_at` and its BIP-340
    signature.
  - `spec/REGISTRY.md`: new provisional rows for the two key types and the event kind.
  - **The nonce** of a record with a `bip340` key is at least 32 hex characters, drawn from 128
    random bits (§3.1, §9.3): the binding digest does not cover `sigs`, so the nonce alone keeps a
    publicly listed digest from being matched to a guessed pair of keys.
  - `vectors/controller-binding-v0/`: eleven new cases (`valid-nostr-key`, `nostr-key-read-as-ed25519`,
    `nostr-wrong-digest`, `nostr-other-kind`, `nostr-revoked`, `nostr-nonce-short`,
    `nostr-sig-malformed`, `nostr-created-at-negative`, `nostr-created-at-text`,
    `key-types-malformed`, `key-types-unknown`), 25 in all. The Python test
    checks them with a BIP-340 check written from the BIP and run against five of its own test
    vectors.

- Spec, schemas and vectors: Result v0's `type: close` claim is normative
  (`spec/evidence-result-v0.md` §4.1, the 2026-10-26 ruling), using the `close/v1` body. A close
  claim's `close_ref` MUST cite a `close/v1` record and its `period` MUST equal that Close's; a
  verifier in this revision still reads only the cited Close's header. `close/v1`'s `head` and
  `counts_by_kind` describe the range of its store's records the Close covers: `head` is that
  range's last record (for an empty range, the record just before it), not necessarily the store's
  last record when the Close is appended, and `counts_by_kind` counts the records in it, which can
  begin before `period.start`; the Close's `closes` links can name a subset of that range
  (`spec/judge-record-family-v1.md` §3; descriptions only in `schemas/judge/close-v1.json`, so
  validation is unchanged). The close fixtures' Close records now carry `close/v1` bodies, which
  changes every close fixture's digests, and the checker validates them. The `ClaimType` description
  in `schemas/evidence-result-v0.json` and the Go copy say `close` is normative.
- Vectors: `vectors/controller-binding-v0/` gains `no-half-key-bound`, its 26th case: a valid
  binding of the third producer key to the `bip340` key, naming neither half's key, so it does not
  bind the pair (`spec/controller-binding-v0.md` §6.2, §10). It catches a port that decides
  `binds_pair` by whether the record names both halves' keys alike, which `other-keys` does not,
  and it is the case where the `cross_language binding` vector test's node key is not named
  (exit 1). Go: `Binds` documents that it reports membership only; a caller that needs the key's
  role reads `Claim` and `Delegator` (#468). No behavior change.

## go 0.17.0 — 2026-10-31

Tag `go/v0.17.0`.

- Security, strict Ed25519 on trusted-key paths: each Ed25519 check under a pinned, registered or
  trusted key now uses the strict rule of #447 (A and R canonical and not of small order, S < L,
  then the cofactorless check), so a small-order key no longer verifies a forgery over any message,
  except the record-key paths left for #322 (Go `evidencerequest.VerifySignature` in `reply.go`, and
  the Go, Rust, TypeScript and Python producer envelopes). Go: the
  interop profile's envelope, refusal and acceptance signatures, the CLL checkpoint
  (`anchor_inclusion` step 10), the native JWS check (`CheckJWSEdDSA`), controller-binding and
  revocation signatures by an `ed25519` key, and the settlement `wrapped_resigned` check; the
  helper moves from `witness` to `internal/ed25519strict`. Python: `interop_profile` (every
  signature it checks), `evidence_request` (which already refused a small-order key, and whose
  `cryptography` verify already refused a non-canonical R and S >= L; a small-order R is now
  refused too), the settlement `wrapped_resigned` check and `verify --transparent` (the Signed
  Statement under the issuer key and each receipt under the log key); the helper moves from
  `witness` to `agent_action_capsule._ed25519_strict`. TypeScript: the settlement
  `wrapped_resigned` check and countersign/v1 signatures, which no longer depend on whether the
  runtime's WebCrypto, which varies by version, refuses these; the helper moves from
  `cose-receipt.ts` to `ed25519-strict.ts`. Honest signatures verify as before. (#448)
- Go `evidencerequest.ParseRequestTime` refuses a time with more than nine fraction digits instead
  of truncating it to nanoseconds, as the Python and Rust readers already do (AAC#492).
- Controller Binding v0: a using profile may declare a revocation list complete (AAC#482,
  `spec/controller-binding-v0.md` §5.1, §6.1, §9.4, §12; CB-1 narrowed). Additive: with no
  declaration every result is as before.
  - The list is a JSON array of revocation statements. The declaration beside it names the
    `profile`, the party that asserts completeness (`asserted_by`), the `binding`, the list's
    SHA-256 (`list_digest`), `as_of` and the profile's freshness bound `max_age` in seconds.
  - `controller_binding_revocation` is `PASS` when the declaration counts: it names this binding
    and these octets, `as_of` is at or after every T and at or before the evaluation time E, and
    E is at most `max_age` after `as_of`. The `PASS` is reported as the asserting party's statement
    about that list, never as proof that no statement exists. Otherwise it is `NOT_CHECKED`, never
    `FAIL`; a statement in the list that applies is `FAIL` whether or not the declaration counts.
  - A malformed declaration does not count, and the list's entries are still received statements.
    With no T, no declaration counts. E is the evaluation time, which a using profile may pin.
    `max_age` is compared in whole seconds. The declaration is unsigned, so a verifier takes it only
    through the using profile's own channel and reports `asserted_by` as delivered.
  - `vectors/controller-binding-v0/`: sixteen new cases (`complete-list`,
    `complete-list-statement-by-other-key`, `complete-list-revoked`, `complete-list-stale`,
    `complete-list-past-max-age`, `complete-list-as-of-future`, `complete-list-other-binding`,
    `complete-list-digest-mismatch`, `complete-list-not-an-array`, `complete-list-large-max-age`,
    `complete-list-extra-member`, `complete-list-max-age-negative`,
    `complete-list-max-age-fractional`, `complete-list-max-age-too-large`,
    `complete-list-as-of-malformed`, `complete-list-malformed-revoked`), 42 in all; the first 26
    are unchanged.
  - Go: `controllerbinding` gains `Declaration`, `ParseDeclaration`, `RevocationList`
    (`Options.RevocationList`, carrying the declaration's JSON object as received) and `ListReport`
    (`Report.RevocationList`, with a diagnostic `reason` when the declaration does not count).
    `cross_language binding` reads an optional `revocation_list` member (`declaration`, `list`,
    `evaluated_at`); its exit codes are unchanged, and only a declaration that is not a JSON object
    is exit 2.
- Inference-Service History is written against `evidence-interop/1` (AAC#484): a node serves a
  History under /0 or /1, whichever the request names, and under /1 sheds load with
  `capacity_exceeded` (`UNKNOWN`) instead of `policy_declined` (`WITHHELD`). Its definitions,
  Histories and digests do not change. `vectors/inference-service-history-v0/` stays the frozen /0
  set; new `vectors/inference-service-history-v0-interop-v1/` (28 cases: the 27 under /1 and
  `refused-capacity-exceeded`), from the same generator with `--profile 1`.
- Interop profile `evidence-interop/1` (`spec/interop-profile-v1.md`, AAC#479): `evidence-interop/0`
  with Evidence Request re-pinned from -01 to -02 as posted (2026-10-31, archive SHA-256
  `ee5e2b90…`). §9.1 lists ten refusal reasons, and §8.1 maps `capacity_exceeded` and
  `request_unauthenticated` to `UNKNOWN`, never `WITHHELD`. Load shedding is `capacity_exceeded`,
  so `policy_declined` and `not_authorized` are statements about policy. A refusal's reason is
  checked against the tokens of the identifier its request asks for. -02 §4.7 (unavailable-window
  statements) is deferred (P-66); adopting it later most likely takes `evidence-interop/2`.
  `spec/interop-profile-v0.md` and its corpora are unchanged and frozen at 1456285. New corpora
  `vectors/interop-profile-v1/` (58 cases) and `vectors/interop-profile-v1-requirement-facts/`
  (2), from the same generator with `--profile 1`. The six host profiles that cite
  `evidence-interop/0` each state that they stay on it. Python `interop_profile` and Go
  `evidencerequest` verify both identifiers (`PROFILE_IDS`, `Profiles`); Python
  `evidence_request.sign_envelope` and `Envelope.verify_for` take `profile` (default /0; the
  envelope must name the identifier requested), and Go `ParseRequest` accepts a /1 request and
  `Refusal.ConformingUnder` and `VerifyForProfile` check a refusal under a given identifier
  (`Conforming` and `VerifyFor` stay /0's).
- Evidence Request -02 refusal reasons `capacity_exceeded` (a limit of the responder's own: load, a
  size limit, a full replay cache, a transient fault) and `request_unauthenticated` (a requester
  authentication a deployment profile defines does not verify) (AAC#478, Mesh-LLM/capsules-plugin#114).
  Load shedding refuses `capacity_exceeded`, not `policy_declined`, so `policy_declined` and
  `not_authorized` are statements about policy; `capacity_exceeded` is never a retention breach and
  `request_unauthenticated` is a property of the request. New corpus
  `vectors/evidence-request/refusal-02.json` (11 cases). Go `evidencerequest` and Python
  `agent_action_capsule.evidence_request` register both tokens (`RefusalReasons`,
  `REFUSAL_REASONS`) and classify them under a retention commitment; both read the new corpus. The
  interop profile's `evidence-interop/0` keeps the eight -01 tokens, so Go `Refusal.Conforming`
  and `VerifyFor` refuse a refusal with either new token, while `CheckRefusal` (the ER-level
  check) accepts it; `evidence-interop/1` registers both (below).
- Evidence Request -02 (`spec/draft-mih-agent-evidence-request-02.md`, dated 2026-10-30, not
  posted), cut from the posted -01; `spec/Makefile` `EVREQ` builds -02. New §4.7 "Unavailable-Window
  Statements" (AAC#473): a responder MAY seal a signed, registered statement that it was unavailable
  from `start` to `end`, with one `reason_class` from a closed list (`flood`, `maintenance`,
  `outage`, `other_declared`), not a registry. A reader that holds an absence and a statement
  covering it shows "no answer; holder states unavailability" with the class and the stated period,
  never a refusal and never as if no statement existed; shows the statement as the responder's own
  word, never as proof of attack; and shows its registration time (its earliest receipt from a
  transparency service the reader accepts as independent of the responder) relative to the close of
  the waiting window, labelled "stated afterwards" when later. The absence record and any retention
  commitment it cites are unchanged. §3 adds the terms, §4.4, §4.5 and §4.6 say the absence is
  unchanged, Security, Privacy and IANA Considerations cover the statement, and Appendix A has a
  worked example. Every -01 section number is unchanged. Vectors: new
  `vectors/evidence-request/unavailable-window.json` (35 cases) naming -02, generated by
  `python/scripts/generate_evidence_request_vectors.py` and checked by
  `python/tests/test_evidence_request_vectors.py`. Changed released files:
  `vectors/evidence-request/manifest.json`, `vectors/evidence-request/SHA256SUMS`,
  `vectors/evidence-request/README.md`, `vectors/SHA256SUMS` and `vectors/README.md`. No existing
  case file changed.

- Evidence Request -01 (`spec/draft-mih-agent-evidence-request-01.md`, dated and posted
  2026-10-29). The source edited in place below is now the -01 file. `spec/draft-mih-agent-evidence-request-00.{md,xml,txt}`
  are restored to the posted -00 (commit `bab723f`; xml and txt byte-equal to the IETF archive),
  and `spec/Makefile` `EVREQ` builds -01. New in -01 besides §3.1.1 below: the artifact response
  envelope carries the request digest, an issuance time and a signature over both, the artifact
  digest and the resolved anchor (§4.1); the OPTIONAL `categories` request field, a category set
  identifier and category names, OPTIONAL to implement, an input of the artifact when honored
  and honored alike for every requester, with `coverage` unchanged (§3.9, §5); carriage rules
  and A2A and MCP bindings (§10.1-§10.3); RFC 4648 normative. Vectors: new
  `vectors/evidence-request/categories.json` (14 cases) and `carriage.json` (21 cases), both
  naming -01; `carries.json` now names -01, its cases unchanged. The -00 corpora are unchanged.
  `python/tests/test_evidence_request_vectors.py` checks each corpus's cited sections against the
  revision it names.
- Evidence Request (source then named `-00.md`, now `spec/draft-mih-agent-evidence-request-01.md`): new §3.1.1 "What
  a Record Carries" defines which record members carry a `correlation` identifier and what makes
  a record cite an `exchange` half. The record's format fixes it. For Evidence Layer records that
  is the header's `subject_ref` and any field a profile adds as an equivalent correlation field
  (such as a `correlation` map), and a `links` entry of type `cites`. For Capsules it is the
  correlation fields the Capsule draft names (§3.4 there), and a `references` entry with `citation_purpose` `counterparty_half`
  (`responds_to` does not cite a half). A requester that does not implement a record's format
  treats the record as unchecked, never as not carrying. Vectors: new
  `vectors/evidence-request/carries.json` (5 cases: a positive and a negative per subject form,
  plus a `counterparty_half` entry naming another half). Changed released files: `vectors/evidence-request/manifest.json`,
  `vectors/evidence-request/SHA256SUMS` and `vectors/evidence-request/README.md`, plus
  `vectors/SHA256SUMS` and `vectors/README.md`. No existing case file changed.

- Spec, schemas and vectors: Result v0's `type: close` claim is normative
  (`spec/evidence-result-v0.md` §4.1, the 2026-10-26 ruling), using the `close/v1` body. A close
  claim's `close_ref` MUST cite a `close/v1` record and its `period` MUST equal that Close's; a
  verifier in this revision still reads only the cited Close's header. `close/v1`'s `head` and
  `counts_by_kind` describe the range of its store's records the Close covers: `head` is that
  range's last record (for an empty range, the record just before it), not necessarily the store's
  last record when the Close is appended, and `counts_by_kind` counts the records in it, which can
  begin before `period.start`; the Close's `closes` links can name a subset of that range
  (`spec/judge-record-family-v1.md` §3; descriptions only in `schemas/judge/close-v1.json`, so
  validation is unchanged). The close fixtures' Close records now carry `close/v1` bodies, which
  changes every close fixture's digests, and the checker validates them. The `ClaimType` description
  in `schemas/evidence-result-v0.json` and the Go copy say `close` is normative.
- Vectors: `vectors/controller-binding-v0/` gains `no-half-key-bound`, its 26th case: a valid
  binding of the third producer key to the `bip340` key, naming neither half's key, so it does not
  bind the pair (`spec/controller-binding-v0.md` §6.2, §10). It catches a port that decides
  `binds_pair` by whether the record names both halves' keys alike, which `other-keys` does not,
  and it is the case where the `cross_language binding` vector test's node key is not named
  (exit 1). Go: `Binds` documents that it reports membership only; a caller that needs the key's
  role reads `Claim` and `Delegator` (#468). No behavior change.

## ts 0.11.0 — 2026-10-31

Tag `ts/v0.11.0`.

- **Breaking**, TypeScript: the two calibration readers read
  `calibration-summary/v1` as `schemas/judge/calibration-summary-v1.json` defines it, and the cited
  per-case ratings as `schemas/judge/human-rating-v1.json` does (AAC#446). New module
  `calibration-summary` (`readCalibrationSummary`, `readHumanRating`) returns a record only when it
  matches its schema exactly and every count has `k <= n`; a record with a stored rate or any other
  member the schema lacks reads as not matching. The outcome-report model's `calibration` is now
  `CalibrationReading[]`: one per `calibration` claim, with the summary it cites, its clauses' stated
  agreement and drift, and the `human-rating/v1` records it cites (each digest read once). Each
  clause's agreement is recomputed from those ratings and compared with the stated count
  (`agreementCheck`: `matches`, `mismatch` only when the ratings contradict the stated count, or
  `not_recomputable`); the stated count is never replaced, and `ratingsOutsideClauses` counts
  ratings no clause counts. The recompute rests on reader conventions that neither the schemas nor
  the judge record family spec state, pending evidencebook-skills#73 and #74: a rating is bound
  to the requirement claim that cites its rated case, a `clause_ref` is read as that claim's
  `requirement_ref`, a rating counts in k and n only when both its `label` and the judge's verdict
  are `met` or `not_met` (agreeing when they are equal; `not_evaluable`, `out_of_scope` and any
  other value on either side leave it out, as settled with Sherlock2), and the cited ratings are a
  sample of a clause's cases, not all of them. `heldCount` (judge `met`, rater `not_met`) and
  `addedCount` (judge `not_met`, rater `met`) are read from the bound ratings, each rating digest
  counted once across claims.
  `CalibrationWeek` and `CalibrationSample` are removed. The evidence graph's `calibration` node is
  `{capsuleId, matchesSchema, summary}`, matched on `record_version`; `CalibrationCount`,
  `calibrationCount`, `confusion`, `correctedRate` and `periodWindow` are removed. No reader computes
  or stores a rate or percentage. capsule-viewer#121 adopts the new shapes. New devDependency
  `ajv` 8.20.0, used only by the test that checks the fixtures against the schemas.

- Security, strict Ed25519 on trusted-key paths: each Ed25519 check under a pinned, registered or
  trusted key now uses the strict rule of #447 (A and R canonical and not of small order, S < L,
  then the cofactorless check), so a small-order key no longer verifies a forgery over any message,
  except the record-key paths left for #322 (Go `evidencerequest.VerifySignature` in `reply.go`, and
  the Go, Rust, TypeScript and Python producer envelopes). Go: the
  interop profile's envelope, refusal and acceptance signatures, the CLL checkpoint
  (`anchor_inclusion` step 10), the native JWS check (`CheckJWSEdDSA`), controller-binding and
  revocation signatures by an `ed25519` key, and the settlement `wrapped_resigned` check; the
  helper moves from `witness` to `internal/ed25519strict`. Python: `interop_profile` (every
  signature it checks), `evidence_request` (which already refused a small-order key, and whose
  `cryptography` verify already refused a non-canonical R and S >= L; a small-order R is now
  refused too), the settlement `wrapped_resigned` check and `verify --transparent` (the Signed
  Statement under the issuer key and each receipt under the log key); the helper moves from
  `witness` to `agent_action_capsule._ed25519_strict`. TypeScript: the settlement
  `wrapped_resigned` check and countersign/v1 signatures, which no longer depend on whether the
  runtime's WebCrypto, which varies by version, refuses these; the helper moves from
  `cose-receipt.ts` to `ed25519-strict.ts`. Honest signatures verify as before. (#448)
- Controller Binding v0: a using profile may declare a revocation list complete (AAC#482,
  `spec/controller-binding-v0.md` §5.1, §6.1, §9.4, §12; CB-1 narrowed). Additive: with no
  declaration every result is as before.
  - The list is a JSON array of revocation statements. The declaration beside it names the
    `profile`, the party that asserts completeness (`asserted_by`), the `binding`, the list's
    SHA-256 (`list_digest`), `as_of` and the profile's freshness bound `max_age` in seconds.
  - `controller_binding_revocation` is `PASS` when the declaration counts: it names this binding
    and these octets, `as_of` is at or after every T and at or before the evaluation time E, and
    E is at most `max_age` after `as_of`. The `PASS` is reported as the asserting party's statement
    about that list, never as proof that no statement exists. Otherwise it is `NOT_CHECKED`, never
    `FAIL`; a statement in the list that applies is `FAIL` whether or not the declaration counts.
  - A malformed declaration does not count, and the list's entries are still received statements.
    With no T, no declaration counts. E is the evaluation time, which a using profile may pin.
    `max_age` is compared in whole seconds. The declaration is unsigned, so a verifier takes it only
    through the using profile's own channel and reports `asserted_by` as delivered.
  - `vectors/controller-binding-v0/`: sixteen new cases (`complete-list`,
    `complete-list-statement-by-other-key`, `complete-list-revoked`, `complete-list-stale`,
    `complete-list-past-max-age`, `complete-list-as-of-future`, `complete-list-other-binding`,
    `complete-list-digest-mismatch`, `complete-list-not-an-array`, `complete-list-large-max-age`,
    `complete-list-extra-member`, `complete-list-max-age-negative`,
    `complete-list-max-age-fractional`, `complete-list-max-age-too-large`,
    `complete-list-as-of-malformed`, `complete-list-malformed-revoked`), 42 in all; the first 26
    are unchanged.
  - Go: `controllerbinding` gains `Declaration`, `ParseDeclaration`, `RevocationList`
    (`Options.RevocationList`, carrying the declaration's JSON object as received) and `ListReport`
    (`Report.RevocationList`, with a diagnostic `reason` when the declaration does not count).
    `cross_language binding` reads an optional `revocation_list` member (`declaration`, `list`,
    `evaluated_at`); its exit codes are unchanged, and only a declaration that is not a JSON object
    is exit 2.
- Inference-Service History is written against `evidence-interop/1` (AAC#484): a node serves a
  History under /0 or /1, whichever the request names, and under /1 sheds load with
  `capacity_exceeded` (`UNKNOWN`) instead of `policy_declined` (`WITHHELD`). Its definitions,
  Histories and digests do not change. `vectors/inference-service-history-v0/` stays the frozen /0
  set; new `vectors/inference-service-history-v0-interop-v1/` (28 cases: the 27 under /1 and
  `refused-capacity-exceeded`), from the same generator with `--profile 1`.
- Interop profile `evidence-interop/1` (`spec/interop-profile-v1.md`, AAC#479): `evidence-interop/0`
  with Evidence Request re-pinned from -01 to -02 as posted (2026-10-31, archive SHA-256
  `ee5e2b90…`). §9.1 lists ten refusal reasons, and §8.1 maps `capacity_exceeded` and
  `request_unauthenticated` to `UNKNOWN`, never `WITHHELD`. Load shedding is `capacity_exceeded`,
  so `policy_declined` and `not_authorized` are statements about policy. A refusal's reason is
  checked against the tokens of the identifier its request asks for. -02 §4.7 (unavailable-window
  statements) is deferred (P-66); adopting it later most likely takes `evidence-interop/2`.
  `spec/interop-profile-v0.md` and its corpora are unchanged and frozen at 1456285. New corpora
  `vectors/interop-profile-v1/` (58 cases) and `vectors/interop-profile-v1-requirement-facts/`
  (2), from the same generator with `--profile 1`. The six host profiles that cite
  `evidence-interop/0` each state that they stay on it. Python `interop_profile` and Go
  `evidencerequest` verify both identifiers (`PROFILE_IDS`, `Profiles`); Python
  `evidence_request.sign_envelope` and `Envelope.verify_for` take `profile` (default /0; the
  envelope must name the identifier requested), and Go `ParseRequest` accepts a /1 request and
  `Refusal.ConformingUnder` and `VerifyForProfile` check a refusal under a given identifier
  (`Conforming` and `VerifyFor` stay /0's).
- Evidence Request -02 refusal reasons `capacity_exceeded` (a limit of the responder's own: load, a
  size limit, a full replay cache, a transient fault) and `request_unauthenticated` (a requester
  authentication a deployment profile defines does not verify) (AAC#478, Mesh-LLM/capsules-plugin#114).
  Load shedding refuses `capacity_exceeded`, not `policy_declined`, so `policy_declined` and
  `not_authorized` are statements about policy; `capacity_exceeded` is never a retention breach and
  `request_unauthenticated` is a property of the request. New corpus
  `vectors/evidence-request/refusal-02.json` (11 cases). Go `evidencerequest` and Python
  `agent_action_capsule.evidence_request` register both tokens (`RefusalReasons`,
  `REFUSAL_REASONS`) and classify them under a retention commitment; both read the new corpus. The
  interop profile's `evidence-interop/0` keeps the eight -01 tokens, so Go `Refusal.Conforming`
  and `VerifyFor` refuse a refusal with either new token, while `CheckRefusal` (the ER-level
  check) accepts it; `evidence-interop/1` registers both (below).
- Evidence Request -02 (`spec/draft-mih-agent-evidence-request-02.md`, dated 2026-10-30, not
  posted), cut from the posted -01; `spec/Makefile` `EVREQ` builds -02. New §4.7 "Unavailable-Window
  Statements" (AAC#473): a responder MAY seal a signed, registered statement that it was unavailable
  from `start` to `end`, with one `reason_class` from a closed list (`flood`, `maintenance`,
  `outage`, `other_declared`), not a registry. A reader that holds an absence and a statement
  covering it shows "no answer; holder states unavailability" with the class and the stated period,
  never a refusal and never as if no statement existed; shows the statement as the responder's own
  word, never as proof of attack; and shows its registration time (its earliest receipt from a
  transparency service the reader accepts as independent of the responder) relative to the close of
  the waiting window, labelled "stated afterwards" when later. The absence record and any retention
  commitment it cites are unchanged. §3 adds the terms, §4.4, §4.5 and §4.6 say the absence is
  unchanged, Security, Privacy and IANA Considerations cover the statement, and Appendix A has a
  worked example. Every -01 section number is unchanged. Vectors: new
  `vectors/evidence-request/unavailable-window.json` (35 cases) naming -02, generated by
  `python/scripts/generate_evidence_request_vectors.py` and checked by
  `python/tests/test_evidence_request_vectors.py`. Changed released files:
  `vectors/evidence-request/manifest.json`, `vectors/evidence-request/SHA256SUMS`,
  `vectors/evidence-request/README.md`, `vectors/SHA256SUMS` and `vectors/README.md`. No existing
  case file changed.

- Evidence Request -01 (`spec/draft-mih-agent-evidence-request-01.md`, dated and posted
  2026-10-29). The source edited in place below is now the -01 file. `spec/draft-mih-agent-evidence-request-00.{md,xml,txt}`
  are restored to the posted -00 (commit `bab723f`; xml and txt byte-equal to the IETF archive),
  and `spec/Makefile` `EVREQ` builds -01. New in -01 besides §3.1.1 below: the artifact response
  envelope carries the request digest, an issuance time and a signature over both, the artifact
  digest and the resolved anchor (§4.1); the OPTIONAL `categories` request field, a category set
  identifier and category names, OPTIONAL to implement, an input of the artifact when honored
  and honored alike for every requester, with `coverage` unchanged (§3.9, §5); carriage rules
  and A2A and MCP bindings (§10.1-§10.3); RFC 4648 normative. Vectors: new
  `vectors/evidence-request/categories.json` (14 cases) and `carriage.json` (21 cases), both
  naming -01; `carries.json` now names -01, its cases unchanged. The -00 corpora are unchanged.
  `python/tests/test_evidence_request_vectors.py` checks each corpus's cited sections against the
  revision it names.
- Evidence Request (source then named `-00.md`, now `spec/draft-mih-agent-evidence-request-01.md`): new §3.1.1 "What
  a Record Carries" defines which record members carry a `correlation` identifier and what makes
  a record cite an `exchange` half. The record's format fixes it. For Evidence Layer records that
  is the header's `subject_ref` and any field a profile adds as an equivalent correlation field
  (such as a `correlation` map), and a `links` entry of type `cites`. For Capsules it is the
  correlation fields the Capsule draft names (§3.4 there), and a `references` entry with `citation_purpose` `counterparty_half`
  (`responds_to` does not cite a half). A requester that does not implement a record's format
  treats the record as unchecked, never as not carrying. Vectors: new
  `vectors/evidence-request/carries.json` (5 cases: a positive and a negative per subject form,
  plus a `counterparty_half` entry naming another half). Changed released files: `vectors/evidence-request/manifest.json`,
  `vectors/evidence-request/SHA256SUMS` and `vectors/evidence-request/README.md`, plus
  `vectors/SHA256SUMS` and `vectors/README.md`. No existing case file changed.

- Controller Binding v0: a `bip340` key type, so a key can be bound to a Nostr identity
  (`spec/controller-binding-v0.md` §3.3, §4.1, §9.3; new open points CB-8 and CB-9). Additive: a
  record without the new optional `key_types` member binds two `ed25519` keys, as before, and no
  existing vector changes.
  - **`key_types`** names each bound key's type, because an Ed25519 key and a BIP-340 x-only key are
    both 64 hex characters. A token a verifier does not know gives `controller_binding_signatures`
    `NOT_CHECKED`.
  - **How a `bip340` key signs** a binding record or a revocation statement: a Nostr event (NIP-01)
    of kind 3374, with no tags and the content `<version>:<digest>`, so a key holder signs with the
    tools that already hold a Nostr key. `sig` carries the event's `created_at` and its BIP-340
    signature.
  - `spec/REGISTRY.md`: new provisional rows for the two key types and the event kind.
  - **The nonce** of a record with a `bip340` key is at least 32 hex characters, drawn from 128
    random bits (§3.1, §9.3): the binding digest does not cover `sigs`, so the nonce alone keeps a
    publicly listed digest from being matched to a guessed pair of keys.
  - `vectors/controller-binding-v0/`: eleven new cases (`valid-nostr-key`, `nostr-key-read-as-ed25519`,
    `nostr-wrong-digest`, `nostr-other-kind`, `nostr-revoked`, `nostr-nonce-short`,
    `nostr-sig-malformed`, `nostr-created-at-negative`, `nostr-created-at-text`,
    `key-types-malformed`, `key-types-unknown`), 25 in all. The Python test
    checks them with a BIP-340 check written from the BIP and run against five of its own test
    vectors.

- Spec, schemas and vectors: Result v0's `type: close` claim is normative
  (`spec/evidence-result-v0.md` §4.1, the 2026-10-26 ruling), using the `close/v1` body. A close
  claim's `close_ref` MUST cite a `close/v1` record and its `period` MUST equal that Close's; a
  verifier in this revision still reads only the cited Close's header. `close/v1`'s `head` and
  `counts_by_kind` describe the range of its store's records the Close covers: `head` is that
  range's last record (for an empty range, the record just before it), not necessarily the store's
  last record when the Close is appended, and `counts_by_kind` counts the records in it, which can
  begin before `period.start`; the Close's `closes` links can name a subset of that range
  (`spec/judge-record-family-v1.md` §3; descriptions only in `schemas/judge/close-v1.json`, so
  validation is unchanged). The close fixtures' Close records now carry `close/v1` bodies, which
  changes every close fixture's digests, and the checker validates them. The `ClaimType` description
  in `schemas/evidence-result-v0.json` and the Go copy say `close` is normative.
- Vectors: `vectors/controller-binding-v0/` gains `no-half-key-bound`, its 26th case: a valid
  binding of the third producer key to the `bip340` key, naming neither half's key, so it does not
  bind the pair (`spec/controller-binding-v0.md` §6.2, §10). It catches a port that decides
  `binds_pair` by whether the record names both halves' keys alike, which `other-keys` does not,
  and it is the case where the `cross_language binding` vector test's node key is not named
  (exit 1). Go: `Binds` documents that it reports membership only; a caller that needs the key's
  role reads `Claim` and `Delegator` (#468). No behavior change.

- Inference-Service History Profile v0 (`spec/inference-service-history-profile-v0.md`, new open
  points SH-1 to SH-14), a host profile beside the personal-agent one. A History's subject is a node
  key; it counts exchanges served and requested apart, checkpoints, witness receipts and referee
  verdicts; it embeds `history_card/1` unchanged.
  - Two levels: Standard (the same bytes for every requester; `stream_interval`, with the
    population `NOT_CHECKED` for counts) and Detailed (recipient-specific; `holder_selected`).
  - Period counts are REQUIRED to be closed, aligned, non-overlapping and fixed once produced, with
    a per-cell floor and complementary suppression; any other interval is refused `policy_declined`.
    A Standard History is answered only at an anchor on a period boundary, and refused
    `policy_declined` at any other (`period_anchor`).
  - Labels `self_reported`, `peer_confirmed` (the other party's own signed half, joined by client
    nonce and citation) and `corroborated` (never derived in v0); a label is never stronger than its
    evidence.
  - Session agreements use IP §11.1.3 unchanged. No score, ordering or routing output.
  - A host definition conforms by its digest when it carries `profile`, `coverage_declaration` and
    `period_policy` (SH-13).
- New corpus `vectors/inference-service-history-v0/` (twenty-seven cases), generated by
  `python/scripts/generate_inference_service_history_v0_vectors.py` and checked by
  `python/tests/test_inference_service_history_v0_vectors.py`. Its definitions, history card, period
  counts and halves are fixed for the vectors only (profile §9). Changed released files:
  `vectors/README.md`, `vectors/manifest.json`, `vectors/SHA256SUMS` and
  `python/scripts/generate_all_vectors.py`. (#315)

- Spec: `spec/inference-service-history-profile-v0.md`'s Dependency boundary and §12 "No ordering"
  bullet now say the profile defines no score, rank or ordering of nodes and a verifier outputs none,
  and that a requester MAY read a History or a history card as input to its own admission policy,
  which admits or refuses each candidate and never ranks them. The definition frame is unchanged, so
  no definition digest changes. (#451, #459)

- Spec: `spec/interop-profile-v0.md` §11.1.5 rule 2 (`acceptance_ordering` `FAIL`) now applies only
  when the accepted record's `issued_at` is later than a time held for the action. An `issued_at`
  equal to that time after the reduction to the §5.2 form (to the second) no longer reads as an
  acceptance made after the action; rules 4 and 5 decide, and a receipt at that same time gives
  `INCONCLUSIVE`. Times are compared as written, so a producer that coarsens committed times (for
  example to the minute, Evidence Layer -00 §12.1) coarsens `issued_at` and `received_at` the same
  way. The Python verifier follows, and
  `vectors/interop-profile-v0/` adds `acceptance-equal-time-H` and
  `acceptance-after-action-by-a-second-I`, one on each side of the boundary.

- Spec and vectors, Interop Profile re-pinned to Evidence Request -01: `spec/interop-profile-v0.md`
  now pins `draft-mih-agent-evidence-request-01` as posted (SHA-256 of the `.txt`) instead of -00,
  still under `evidence-interop/0` (P-64). A responder under the profile ignores ER -01's
  `categories`, so the artifact stays a function of (subject, resolved anchor, derivation). The
  text no longer says the profile overrides ER on GET, credits the envelope's request digest,
  issuance time and signature to ER -01 §4.1 items 4–6, and cites ER -01 §10.1–§10.3 for the A2A
  and MCP bindings, which match §11.4. The MCP `evidence_request` schema's `request` pattern
  now admits the empty string (`*`, not `+`), which ER -01 §10.3 refuses `request_malformed`;
  the Python and Go carriage checks already did. **Vector change for every implementation:** the manifest
  `drafts` value in `vectors/interop-profile-v0/` is now `draft-mih-agent-evidence-request-01`
  (four occurrences, in the `carriage-*` cases); no other byte of the vectors and no case count
  changes. The ER conformance vectors (`vectors/evidence-request/`) and the ER
  implementations stay on -00. (#453)

## go 0.16.0 — 2026-10-30

Tag `go/v0.16.0`.

- Go: `controllerbinding` verifies the `bip340` key type of Controller Binding v0. It reads
  `key_types` (absent means both `ed25519`; a token §3.3 does not list gives
  `controller_binding_signatures` `NOT_CHECKED`), requires a `nonce` of at least 32 lowercase hex
  characters when a `bip340` key is named, and checks a `bip340` key's signature and revocation statement by
  rebuilding the kind 3374 Nostr event's id and verifying it under BIP-340, with
  `github.com/btcsuite/btcd/btcec/v2/schnorr` (new dependency), checked against the five BIP-340
  test vectors the Python test uses. `cross_language binding` accepts these records unchanged.
  Both run all 25 cases of `vectors/controller-binding-v0/`. `Applies()` and the CLI's exit codes
  are unchanged.

- Controller Binding v0: a `bip340` key type, so a key can be bound to a Nostr identity
  (`spec/controller-binding-v0.md` §3.3, §4.1, §9.3; new open points CB-8 and CB-9). Additive: a
  record without the new optional `key_types` member binds two `ed25519` keys, as before, and no
  existing vector changes.
  - **`key_types`** names each bound key's type, because an Ed25519 key and a BIP-340 x-only key are
    both 64 hex characters. A token a verifier does not know gives `controller_binding_signatures`
    `NOT_CHECKED`.
  - **How a `bip340` key signs** a binding record or a revocation statement: a Nostr event (NIP-01)
    of kind 3374, with no tags and the content `<version>:<digest>`, so a key holder signs with the
    tools that already hold a Nostr key. `sig` carries the event's `created_at` and its BIP-340
    signature.
  - `spec/REGISTRY.md`: new provisional rows for the two key types and the event kind.
  - **The nonce** of a record with a `bip340` key is at least 32 hex characters, drawn from 128
    random bits (§3.1, §9.3): the binding digest does not cover `sigs`, so the nonce alone keeps a
    publicly listed digest from being matched to a guessed pair of keys.
  - `vectors/controller-binding-v0/`: eleven new cases (`valid-nostr-key`, `nostr-key-read-as-ed25519`,
    `nostr-wrong-digest`, `nostr-other-kind`, `nostr-revoked`, `nostr-nonce-short`,
    `nostr-sig-malformed`, `nostr-created-at-negative`, `nostr-created-at-text`,
    `key-types-malformed`, `key-types-unknown`), 25 in all. The Python test
    checks them with a BIP-340 check written from the BIP and run against five of its own test
    vectors.

## python 0.13.0 — 2026-10-30

Tag `python/v0.13.0`.

- Inference-Service History Profile v0 (`spec/inference-service-history-profile-v0.md`, new open
  points SH-1 to SH-14), a host profile beside the personal-agent one. A History's subject is a node
  key; it counts exchanges served and requested apart, checkpoints, witness receipts and referee
  verdicts; it embeds `history_card/1` unchanged.
  - Two levels: Standard (the same bytes for every requester; `stream_interval`, with the
    population `NOT_CHECKED` for counts) and Detailed (recipient-specific; `holder_selected`).
  - Period counts are REQUIRED to be closed, aligned, non-overlapping and fixed once produced, with
    a per-cell floor and complementary suppression; any other interval is refused `policy_declined`.
    A Standard History is answered only at an anchor on a period boundary, and refused
    `policy_declined` at any other (`period_anchor`).
  - Labels `self_reported`, `peer_confirmed` (the other party's own signed half, joined by client
    nonce and citation) and `corroborated` (never derived in v0); a label is never stronger than its
    evidence.
  - Session agreements use IP §11.1.3 unchanged. No score, ordering or routing output.
  - A host definition conforms by its digest when it carries `profile`, `coverage_declaration` and
    `period_policy` (SH-13).
- New corpus `vectors/inference-service-history-v0/` (twenty-seven cases), generated by
  `python/scripts/generate_inference_service_history_v0_vectors.py` and checked by
  `python/tests/test_inference_service_history_v0_vectors.py`. Its definitions, history card, period
  counts and halves are fixed for the vectors only (profile §9). Changed released files:
  `vectors/README.md`, `vectors/manifest.json`, `vectors/SHA256SUMS` and
  `python/scripts/generate_all_vectors.py`. (#315)

- Spec: `spec/inference-service-history-profile-v0.md`'s Dependency boundary and §12 "No ordering"
  bullet now say the profile defines no score, rank or ordering of nodes and a verifier outputs none,
  and that a requester MAY read a History or a history card as input to its own admission policy,
  which admits or refuses each candidate and never ranks them. The definition frame is unchanged, so
  no definition digest changes. (#451, #459)

- Spec: `spec/interop-profile-v0.md` §11.1.5 rule 2 (`acceptance_ordering` `FAIL`) now applies only
  when the accepted record's `issued_at` is later than a time held for the action. An `issued_at`
  equal to that time after the reduction to the §5.2 form (to the second) no longer reads as an
  acceptance made after the action; rules 4 and 5 decide, and a receipt at that same time gives
  `INCONCLUSIVE`. Times are compared as written, so a producer that coarsens committed times (for
  example to the minute, Evidence Layer -00 §12.1) coarsens `issued_at` and `received_at` the same
  way. The Python verifier follows, and
  `vectors/interop-profile-v0/` adds `acceptance-equal-time-H` and
  `acceptance-after-action-by-a-second-I`, one on each side of the boundary.

- Spec and vectors, Interop Profile re-pinned to Evidence Request -01: `spec/interop-profile-v0.md`
  now pins `draft-mih-agent-evidence-request-01` as posted (SHA-256 of the `.txt`) instead of -00,
  still under `evidence-interop/0` (P-64). A responder under the profile ignores ER -01's
  `categories`, so the artifact stays a function of (subject, resolved anchor, derivation). The
  text no longer says the profile overrides ER on GET, credits the envelope's request digest,
  issuance time and signature to ER -01 §4.1 items 4–6, and cites ER -01 §10.1–§10.3 for the A2A
  and MCP bindings, which match §11.4. The MCP `evidence_request` schema's `request` pattern
  now admits the empty string (`*`, not `+`), which ER -01 §10.3 refuses `request_malformed`;
  the Python and Go carriage checks already did. **Vector change for every implementation:** the manifest
  `drafts` value in `vectors/interop-profile-v0/` is now `draft-mih-agent-evidence-request-01`
  (four occurrences, in the `carriage-*` cases); no other byte of the vectors and no case count
  changes. The ER conformance vectors (`vectors/evidence-request/`) and the ER
  implementations stay on -00. (#453)

- Interop profile verifier (Python): times take ASCII digits only, as RFC 3339's DIGIT is, so a
  time written in another script's digits is no longer read (`_common.parse_time`,
  `is_profile_time`); and a §11.5 fixture execution record that JCS cannot represent, for example
  one holding an unpaired surrogate, is unreadable, as an acceptance record or receipt already was
  (`acceptance.read_fixture_execution_record`); and `evaluate_acceptance` refuses a contract whose
  `id` or `version` is not text, or whose `requirements` is not an array (`ValueError`), rather
  than evaluating it. Found while porting §11.1 to Rust
  (`rust/evidence-request`, feature `acceptance`).

- Evidence Result v0 `plan_ref` and `dataset_ref` (Go, Python, TypeScript): the optional members,
  digest refs that must appear together, name the Plan IR and the dataset a Result was computed
  from (spec section 7.3). TypeScript's `validateEvidenceResult` accepts them and reports a
  malformed ref or one present without the other; ts 0.9.0 refused a Result that carries either.
  The Plan IR v0 also gains a dataset plan (population, window, filter) and a dataset document,
  with Go and Python gates and vectors. (#443, evidencebook#107)

- Spec: `spec/standard-history-v0.md` defines the derivation `standard_history/1`, now a row of
  the Evidence Request derivation registry (`spec/REGISTRY.md` §16): a recipient-free card, as of
  one anchor, that counts the holder's deals in the window its policy sets, by outcome, value band,
  role, how it happened and disputes, every count with its denominator and no ratio. It also
  defines the deal member `counterparty_class` (`person_agent`, `business_agent`, `shop_preauth`;
  a `shop_preauth` deal is not counted) and the record kind `receipt_document`. Python:
  `agent_action_capsule.standard_history` (`derive_card`, `check_card`) is the reference. Go: the
  new package `standardhistory` (`Derive`, `Check`) is at parity with it. Both run
  `vectors/standard-history-v0/` (9 positive, 19 negative). (#437, #440)

- Security, strict witness receipts: an EdDSA witness receipt now verifies only under strict
  Ed25519. The key A and the signature's R must be canonical and not of small order, and S must
  be less than L, before the cofactorless check. Go's `crypto/ed25519.Verify` and Python's
  `cryptography` accept a small-order key, and under the identity key the signature R = the
  identity, S = 0 verifies over any root, so anyone could forge a receipt for a directory row
  that pins such a key. Go (`witness.VerifyCOSEReceipt`), Python (`agent_action_capsule.witness`)
  and TypeScript (`verifyCoseReceipt`, which no longer depends on the runtime's WebCrypto for
  this) refuse it. `vectors/bundle/strict/` gains `neg-witness-cll-small-order-key` and its
  directory row, and checkpointed-local-log's shared `ed25519-vectors.json` moves from
  `ts/test/testdata/` to `vectors/cross-language/cll-ed25519-vectors.json`, which the Go, Python,
  TypeScript and Rust tests all run. (#439, #447)

- Vectors: `vectors/bundle/composed/` gains `agree-with-checkpoints`, the agree composition in
  which the container and each member Bundle are their party's whole log, with a completeness
  certificate and a signed COSE checkpoint under that party's published test seed. Every claim
  passes, so the strict verdict of each Bundle and the full verdict are VALID; the case records
  `expect.strict` and `expect.verdict`. The five existing cases are byte-identical. The Go, Python
  and TypeScript vector tests check the strict verdicts and that no other case reaches VALID.
  (#413)

- Vectors: three Evidence Result v0 schema negatives on which Python's `re` and ECMA-262, the
  regular-expression dialect of JSON Schema's `pattern`, disagree: a digest and an `applies_from`
  followed by a newline, and a `contract_ref` holding U+FEFF. The Python reference
  `schemas/check_evidence_result_examples.py` now reads the schema's patterns as ECMA-262, as the Go
  gate `evidenceresult` already did, so it refuses all three. The schema is unchanged. (#434, #436)

- Schemas: `schemas/evidence-contract-v0.json`, the Evidence Contract v0 schema, now lives here
  beside `evidence-result-v0.json` with `$id`
  `https://agentactioncapsule.org/schemas/evidence-contract-v0.json`. Its bytes are capsule-engine's
  copy (SHA-256 `6b969610e6f120a9f5b98555aa5045644c62665f14075bb83fb9e78bab21b770`, the interop
  profile's EC pin) with only the `$id` line changed, which `schemas/check_evidence_contract_examples.py`
  checks. That checker also validates the contract in every vector corpus that carries one, with
  its pinned schema digest (`personal-history-basic-v0` still pins capsule-engine's older copy). The
  interop profile's EC pin is unchanged.

- **Breaking**, spec: the presentation contract moved to capsule-viewer, so this repository no
  longer states conformance for manifests, registries, resolution or I4; a claim of
  `presentation-contract-v0` conformance now refers to capsule-viewer's copy. What a page states
  about verification stays here, in the new `spec/verification-display-v0.md`, with its words
  unchanged except the edits listed in #400 and the contract's section numbers: the "Verified" gate
  (§1), the check lists (§6.1), the banner (§6.2), evidentiary words (§7.1), `sha256-jcs-nonce256`
  (§7.2) and invariants I1 (failure collapses to the refusal) and I3. It defines every term it uses
  and has its own conformance line; `spec/check-verification-display-terms.py` checks the terms in
  the Spec workflow. `spec/presentation-contract-v0.md` and `spec/presentation-builder-v0.md` are
  now informative pointers that map each old section to its new home. `spec/contract-report-v1.md`
  keeps §1 (the block) and §5 (earlier kinds); its §2 to §4 and example pack moved. The deprecation
  table of the earlier kinds is now in `spec/REGISTRY.md` §14, its removal column rewritten (ts
  0.8.0; the Go readers left with `go/presentation`). `spec/deal-reconcile-contract-v0.md` and
  `spec/personal-agent-history-outcome-v0.md` cite `sha256-jcs-nonce256` there. (#379)

- Vectors and schemas: `vectors/presentation-resolution/`, `schemas/presentation-manifest-v0.json`
  with its examples and checker, and the contract-report wording-pack check moved to
  capsule-viewer. The fragment codec vectors moved unchanged from
  `ts/test/testdata/presentation-fragment-vectors.json` to `vectors/bundle/fragment/`, read by
  the TypeScript and Go codec tests. `vectors/viewer-core-text/` cites the new document; its
  bytes change, no case does. (#379)

- Interop profile v0: the "Pins, never redefines" table pins CPB
  (`draft-mih-sokolov-scitt-payload-binding`) -05 and composition
  (`draft-mih-sato-agent-accountability-composition`) -01 by the SHA-256 of the posted `.txt`, as
  CLL and MMR are pinned. The profile's `as-transmitted` citation is now [CPB §4.4] of -05; the
  profile takes nothing normative from composition -01. The README says a Capsule is declared
  under CPB, not registered in it: CPB keeps no registry of payload classes or artifact types.
  (#405)

- Evidence Request refusals (Rust, Python): the signers carry the optional `detail` the Go signer
  already does (profile P-6). Rust adds `refusal::sign_with_detail` and a `Refusal.detail` field
  (`sign` is unchanged); Python adds `sign_refusal(..., detail=)` and a `Refusal.detail` field, and
  `parse_reply` now keeps a refusal's `detail`. `detail` stays outside the signed members, so the
  signature and the request digest are the same with or without it. One new vector,
  `pos-detail-outside-signature`, is produced and read by Go, Python and Rust in both bindings.
  (#340)

- Strict witness receipts (Go, Python, Rust, TypeScript): each receipt result also reports
  `key_id`, the directory key id a passing receipt verified under, and `registration_time`, the
  `iat` (claim 6) the witness signed into a passing COSE Receipt's protected CWT claims (label 15),
  in seconds since the epoch. It is never read from the unprotected header or the checkpoint's own
  `timestamp`. When there is no time, `registration_time_reason` names why: `receipt_not_passed`,
  `iat_absent`, `iat_invalid` or `binding_without_iat` (rekor). Existing members and every status
  and verdict are unchanged. Ten new strict vectors, `pos-witness-registration-time` and its
  siblings, pin it; every existing receipt result gains the three members. Rust's
  `WitnessReceiptResult` and `ReceiptCheck`, and TypeScript's `WitnessReceiptResult` and
  `ReceiptOutcome`, gain members, so code that builds them by hand must add them. (#392)

- Strict witness receipts (Go, Python, Rust, TypeScript): a `checkpoint.witnesses` entry is
  malformed unless every member is present, `ts_url`, `entry_hash` and `receipt_b64` are non-empty
  strings, and `receipt_b64` is canonical standard base64. An entry with every member and a string
  `ts_url` that failed one of these checks was read as a receipt: withheld when no usable key
  checked it (no directory row, a row without a usable key, or a stub), and passed when only its
  `entry_hash` was empty or not a string beside a rekor or scrapi receipt that verified, since only
  the cll binding reads it. The Bundle stayed VALID. It now fails as
  `witness_receipt_malformed:<index>`, with or without a row. Three new strict vectors,
  `neg-witness-malformed-member-no-row`, `neg-witness-malformed-members` and
  `neg-witness-malformed-shapes`, pin it. (capsule-cli#438)

- Class 1 verify (Go, Python, TypeScript) does bounded work on hostile numbers, as Rust does since
  #382. It reports at most 64 `float_in_digest_field` and 64 `unsafe_integer_in_digest_field`
  findings, each quoting at most 256 code points of its path, then `...`, and writes a path only for
  a failing number. Python 0.12.0 needed about 200 MB for a 60 KB record with 2,000 floats under a
  50 KB key (measured in #383). Python and TypeScript now list object members in code point order,
  as Go and Rust do, so all four report the same findings. Verdicts don't change, and finding codes
  change only in the Python case below. What does change, in all three: a record with more than 64
  failing numbers of one kind lists only the first 64, and a long path is cut. Python and TypeScript
  also list findings in a different order, and a Python record nested past the recursion limit
  reports `capsule_id_uncomputable` where it reported `verifier_internal_error`. A new
  cross-language fixture, `vectors/cross-language/verify-number-findings.json`, pins the findings.
  (#383)

- Strict Bundle verification (Go, Python, Rust, TypeScript): the `checkpoint` claim also holds the
  completeness certificate's `log_id`, when stated, to the signed log identifier, and reports
  `checkpoint_field_mismatch:log_id` when it differs (bundle -01 §Completeness). A producer-selected
  Bundle whose certificate names another log was INCOMPLETE and is now INVALID; a new strict vector,
  `neg-producer-selected-certificate-log-id`, pins it. Go exports the claim on its own as
  `bundle.VerifyCheckpoint`, which also returns the authenticated checkpoint and its COSE bytes.
  (capsule-cli#438)

- Evidence Result v0 §3: `aggregate.coverage.requirements_covered`, OPTIONAL, lists the requirements
  a run evaluated or excluded as `NOT_APPLICABLE`, as (`contract_ref`, `requirement_ref`) pairs. A
  requirement outside the list was not run: in no count and no bucket. Absent means every
  requirement of every cited contract, so existing Results read and digest unchanged. The checker
  and the TypeScript validator refuse a list that omits a claimed requirement, lists a pair twice,
  or lists more unclaimed requirements than `excluded_not_applicable`, and `ResultRoot` exposes it
  as `requirementsCovered`. One positive and three negative vectors in `vectors/evidence-result/`.
  A reader reads missing evaluations as not applicable only when the exclusions account for all of
  them, and otherwise as a gap. (#355)

## go 0.15.0 — 2026-10-30

Tag `go/v0.15.0`.

- Inference-Service History Profile v0 (`spec/inference-service-history-profile-v0.md`, new open
  points SH-1 to SH-14), a host profile beside the personal-agent one. A History's subject is a node
  key; it counts exchanges served and requested apart, checkpoints, witness receipts and referee
  verdicts; it embeds `history_card/1` unchanged.
  - Two levels: Standard (the same bytes for every requester; `stream_interval`, with the
    population `NOT_CHECKED` for counts) and Detailed (recipient-specific; `holder_selected`).
  - Period counts are REQUIRED to be closed, aligned, non-overlapping and fixed once produced, with
    a per-cell floor and complementary suppression; any other interval is refused `policy_declined`.
    A Standard History is answered only at an anchor on a period boundary, and refused
    `policy_declined` at any other (`period_anchor`).
  - Labels `self_reported`, `peer_confirmed` (the other party's own signed half, joined by client
    nonce and citation) and `corroborated` (never derived in v0); a label is never stronger than its
    evidence.
  - Session agreements use IP §11.1.3 unchanged. No score, ordering or routing output.
  - A host definition conforms by its digest when it carries `profile`, `coverage_declaration` and
    `period_policy` (SH-13).
- New corpus `vectors/inference-service-history-v0/` (twenty-seven cases), generated by
  `python/scripts/generate_inference_service_history_v0_vectors.py` and checked by
  `python/tests/test_inference_service_history_v0_vectors.py`. Its definitions, history card, period
  counts and halves are fixed for the vectors only (profile §9). Changed released files:
  `vectors/README.md`, `vectors/manifest.json`, `vectors/SHA256SUMS` and
  `python/scripts/generate_all_vectors.py`. (#315)

- Spec: `spec/inference-service-history-profile-v0.md`'s Dependency boundary and §12 "No ordering"
  bullet now say the profile defines no score, rank or ordering of nodes and a verifier outputs none,
  and that a requester MAY read a History or a history card as input to its own admission policy,
  which admits or refuses each candidate and never ranks them. The definition frame is unchanged, so
  no definition digest changes. (#451, #459)

- Go: `controllerbinding` verifies a Controller Binding v0 record (`spec/controller-binding-v0.md`)
  as received: form, both signatures, window and received revocation statements. It reports the
  binding properties, claim type and keys, whether the binding applies to a pair, and the pair's
  `issuer_independence`. It ships no credential verifier or trust anchors: a credential is
  `NOT_CHECKED` unless the caller passes a verifier for its method. `cross_language binding` runs it
  on stdin. Exit 0 means the binding applies and names the given `key`. It is not a trust verdict.
  Exit 1 means it does not apply because a property is `FAIL` or the key is not named. Exit 3 means
  it does not apply because its method is not implemented. Exit 2 is bad input. Both run
  `vectors/controller-binding-v0/` (agent-action-capsule#432).

- Go: `cross_language signature` reads one record on stdin (a Capsule with its local-only
  `signature` and `key_id`) and prints its producer-signature verdict from
  `envelope.VerifyRecordSignature`: `authored` (exit 0), `invalid` (exit 1) or `unclaimed`
  (exit 3); exit 2 is input that is not one JSON value. `authored` means the Producer Envelope
  verifies under the record's own, self-attested `key_id`; the caller decides whether that is the
  key it expects. It gives a consumer of the command a producer signature check in a second
  implementation (agent-action-capsule#431).

- Go: `cross_language seal` and `verify` read stdin with `verify.DecodeCapsuleJSON`, the reader
  `signature` uses, so invalid UTF-8, a lone surrogate escape, trailing data and a value that is not
  a JSON object exit 2 instead of being sealed or verified as altered bytes. Valid input behaves as
  before. (#466, #465)

- Go: `canonical.JCS`, `ComputeCapsuleID` and `verify.Verify` end on a value that contains itself,
  or is nested deeper than `MaxNestingDepth`, instead of walking it forever or overflowing the stack.
  `Verify` reports `verifier_internal_error`, as Python does, and `JCS` returns an error. Only a
  value built in Go can be either; decoded JSON cannot. No spec or vector change. (#411, #388)

- Go: the new package `evidenceresult` is the Go gate for an Evidence Result v0 document, at
  parity with the Python reference `schemas/check_evidence_result_examples.py`. `Decode` reads
  one document with its numbers kept, and `Check` validates it against the schema and runs the
  cross-element rules: claim ids are unique, the bucket partition with `out_of_scope`,
  `applies_from`, `requirements_covered`, the coverage counts, a `coverage_report`, and each close
  claim's state recomputed from the records it cites (`DecodeRecords`). It returns the claims. The
  schema is embedded and a test keeps it byte-equal to `schemas/evidence-result-v0.json`. Every case
  in `vectors/evidence-result/` (20 positive, 55 negative) gets the Python reference's verdict. New
  dependency: `github.com/santhosh-tekuri/jsonschema/v6`. capsule-cli's own gate will move to
  this one. (#428)

- Go: `bundle.Decode` reads an Evidence Bundle from its JSON text, with numbers kept as
  `json.Number` and invalid UTF-8, unpaired surrogates and trailing data refused (the decoding
  `DecodeFragment` already used). It checks transport only; `VerifyBundle` applies the Bundle
  checks. It moves here from capsule-cli (`DecodeBundleJSON`), which will consume it from here.
  (evidencebook#144)

- Spec: `spec/interop-profile-v0.md` §11.1.5 rule 2 (`acceptance_ordering` `FAIL`) now applies only
  when the accepted record's `issued_at` is later than a time held for the action. An `issued_at`
  equal to that time after the reduction to the §5.2 form (to the second) no longer reads as an
  acceptance made after the action; rules 4 and 5 decide, and a receipt at that same time gives
  `INCONCLUSIVE`. Times are compared as written, so a producer that coarsens committed times (for
  example to the minute, Evidence Layer -00 §12.1) coarsens `issued_at` and `received_at` the same
  way. The Python verifier follows, and
  `vectors/interop-profile-v0/` adds `acceptance-equal-time-H` and
  `acceptance-after-action-by-a-second-I`, one on each side of the boundary.

- Spec and vectors, Interop Profile re-pinned to Evidence Request -01: `spec/interop-profile-v0.md`
  now pins `draft-mih-agent-evidence-request-01` as posted (SHA-256 of the `.txt`) instead of -00,
  still under `evidence-interop/0` (P-64). A responder under the profile ignores ER -01's
  `categories`, so the artifact stays a function of (subject, resolved anchor, derivation). The
  text no longer says the profile overrides ER on GET, credits the envelope's request digest,
  issuance time and signature to ER -01 §4.1 items 4–6, and cites ER -01 §10.1–§10.3 for the A2A
  and MCP bindings, which match §11.4. The MCP `evidence_request` schema's `request` pattern
  now admits the empty string (`*`, not `+`), which ER -01 §10.3 refuses `request_malformed`;
  the Python and Go carriage checks already did. **Vector change for every implementation:** the manifest
  `drafts` value in `vectors/interop-profile-v0/` is now `draft-mih-agent-evidence-request-01`
  (four occurrences, in the `carriage-*` cases); no other byte of the vectors and no case count
  changes. The ER conformance vectors (`vectors/evidence-request/`) and the ER
  implementations stay on -00. (#453)

- Evidence Result v0 `plan_ref` and `dataset_ref` (Go, Python, TypeScript): the optional members,
  digest refs that must appear together, name the Plan IR and the dataset a Result was computed
  from (spec section 7.3). TypeScript's `validateEvidenceResult` accepts them and reports a
  malformed ref or one present without the other; ts 0.9.0 refused a Result that carries either.
  The Plan IR v0 also gains a dataset plan (population, window, filter) and a dataset document,
  with Go and Python gates and vectors. (#443, evidencebook#107)

- Spec: `spec/standard-history-v0.md` defines the derivation `standard_history/1`, now a row of
  the Evidence Request derivation registry (`spec/REGISTRY.md` §16): a recipient-free card, as of
  one anchor, that counts the holder's deals in the window its policy sets, by outcome, value band,
  role, how it happened and disputes, every count with its denominator and no ratio. It also
  defines the deal member `counterparty_class` (`person_agent`, `business_agent`, `shop_preauth`;
  a `shop_preauth` deal is not counted) and the record kind `receipt_document`. Python:
  `agent_action_capsule.standard_history` (`derive_card`, `check_card`) is the reference. Go: the
  new package `standardhistory` (`Derive`, `Check`) is at parity with it. Both run
  `vectors/standard-history-v0/` (9 positive, 19 negative). (#437, #440)

- Security, strict witness receipts: an EdDSA witness receipt now verifies only under strict
  Ed25519. The key A and the signature's R must be canonical and not of small order, and S must
  be less than L, before the cofactorless check. Go's `crypto/ed25519.Verify` and Python's
  `cryptography` accept a small-order key, and under the identity key the signature R = the
  identity, S = 0 verifies over any root, so anyone could forge a receipt for a directory row
  that pins such a key. Go (`witness.VerifyCOSEReceipt`), Python (`agent_action_capsule.witness`)
  and TypeScript (`verifyCoseReceipt`, which no longer depends on the runtime's WebCrypto for
  this) refuse it. `vectors/bundle/strict/` gains `neg-witness-cll-small-order-key` and its
  directory row, and checkpointed-local-log's shared `ed25519-vectors.json` moves from
  `ts/test/testdata/` to `vectors/cross-language/cll-ed25519-vectors.json`, which the Go, Python,
  TypeScript and Rust tests all run. (#439, #447)

- Vectors: `vectors/bundle/composed/` gains `agree-with-checkpoints`, the agree composition in
  which the container and each member Bundle are their party's whole log, with a completeness
  certificate and a signed COSE checkpoint under that party's published test seed. Every claim
  passes, so the strict verdict of each Bundle and the full verdict are VALID; the case records
  `expect.strict` and `expect.verdict`. The five existing cases are byte-identical. The Go, Python
  and TypeScript vector tests check the strict verdicts and that no other case reaches VALID.
  (#413)

- Vectors: three Evidence Result v0 schema negatives on which Python's `re` and ECMA-262, the
  regular-expression dialect of JSON Schema's `pattern`, disagree: a digest and an `applies_from`
  followed by a newline, and a `contract_ref` holding U+FEFF. The Python reference
  `schemas/check_evidence_result_examples.py` now reads the schema's patterns as ECMA-262, as the Go
  gate `evidenceresult` already did, so it refuses all three. The schema is unchanged. (#434, #436)

## ts 0.10.0 — 2026-10-29

Tag `ts/v0.10.0`.

- Evidence Result v0 `plan_ref` and `dataset_ref` (Go, Python, TypeScript): the optional members,
  digest refs that must appear together, name the Plan IR and the dataset a Result was computed
  from (spec section 7.3). TypeScript's `validateEvidenceResult` accepts them and reports a
  malformed ref or one present without the other; ts 0.9.0 refused a Result that carries either.
  The Plan IR v0 also gains a dataset plan (population, window, filter) and a dataset document,
  with Go and Python gates and vectors. (#443, evidencebook#107)

- Security, strict witness receipts: an EdDSA witness receipt now verifies only under strict
  Ed25519. The key A and the signature's R must be canonical and not of small order, and S must
  be less than L, before the cofactorless check. Go's `crypto/ed25519.Verify` and Python's
  `cryptography` accept a small-order key, and under the identity key the signature R = the
  identity, S = 0 verifies over any root, so anyone could forge a receipt for a directory row
  that pins such a key. Go (`witness.VerifyCOSEReceipt`), Python (`agent_action_capsule.witness`)
  and TypeScript (`verifyCoseReceipt`, which no longer depends on the runtime's WebCrypto for
  this) refuse it. `vectors/bundle/strict/` gains `neg-witness-cll-small-order-key` and its
  directory row, and checkpointed-local-log's shared `ed25519-vectors.json` moves from
  `ts/test/testdata/` to `vectors/cross-language/cll-ed25519-vectors.json`, which the Go, Python,
  TypeScript and Rust tests all run. (#439, #447)

- Spec: `spec/standard-history-v0.md` defines the derivation `standard_history/1`, now a row of
  the Evidence Request derivation registry (`spec/REGISTRY.md` §16): a recipient-free card, as of
  one anchor, that counts the holder's deals in the window its policy sets, by outcome, value band,
  role, how it happened and disputes, every count with its denominator and no ratio. It also
  defines the deal member `counterparty_class` (`person_agent`, `business_agent`, `shop_preauth`;
  a `shop_preauth` deal is not counted) and the record kind `receipt_document`. Python:
  `agent_action_capsule.standard_history` (`derive_card`, `check_card`) is the reference. Go: the
  new package `standardhistory` (`Derive`, `Check`) is at parity with it. Both run
  `vectors/standard-history-v0/` (9 positive, 19 negative). (#437, #440)

## ts 0.9.0 — 2026-10-28

Tag `ts/v0.9.0`.

- **Breaking**, TypeScript (ts 0.9.0): the `@action-state-group/cll` pin, dev and optional peer,
  is now exactly 0.3.0, so upgrade cll to 0.3.0 alongside this release; any other cll, 0.2.x
  included, is a peer conflict. Its browser entry
  exports the COSE checkpoint verifier with strict Ed25519, and a page that bundles the browser
  entry now checks the checkpoint signature as Node does, with or without WebCrypto. With
  WebCrypto Ed25519, the strict `checkpoint` claim is no longer withheld as
  `checkpoint_verifier_unavailable`, so an honest signed Bundle reads valid instead of
  incomplete; without it there is still no strict verdict, as before, but the checkpoint reads
  verified. Browser pages now also report the checkpoint failures the library already reported,
  so a Bundle that read incomplete there can now read failed. Browser tests read a valid, a
  tampered and a small-order-key forged checkpoint, the forgeries from checkpointed-local-log's
  Ed25519 vectors. (#435, #442)

- Vectors: `vectors/bundle/composed/` gains `agree-with-checkpoints`, the agree composition in
  which the container and each member Bundle are their party's whole log, with a completeness
  certificate and a signed COSE checkpoint under that party's published test seed. Every claim
  passes, so the strict verdict of each Bundle and the full verdict are VALID; the case records
  `expect.strict` and `expect.verdict`. The five existing cases are byte-identical. The Go, Python
  and TypeScript vector tests check the strict verdicts and that no other case reaches VALID.
  (#413)

- Vectors: three Evidence Result v0 schema negatives on which Python's `re` and ECMA-262, the
  regular-expression dialect of JSON Schema's `pattern`, disagree: a digest and an `applies_from`
  followed by a newline, and a `contract_ref` holding U+FEFF. The Python reference
  `schemas/check_evidence_result_examples.py` now reads the schema's patterns as ECMA-262, as the Go
  gate `evidenceresult` already did, so it refuses all three. The schema is unchanged. (#434, #436)

## ts 0.8.0 — 2026-10-26

Tag `ts/v0.8.0`.

- **Breaking**, TypeScript (ts 0.8.0): the presentation registry, the built-in manifests and the
  builder's fragment packaging moved to capsule-viewer (`@action-state-group/capsule-viewer`),
  which carries them with every public name unchanged. Removed here: `presentation-registry.ts`
  (`PresentationRegistry`, `resolveModules`, `describeContext`, `manifestMatches`,
  `manifestsCoMatchable`, `manifestProblems`, the manifest, module, runtime, descriptor,
  resolution and refusal types, `PresentationAmbiguityError`, `PresentationRegistrationError`,
  `presentationRefusalRow`, `presentationRefusalLine`, `presentationRefusalReason` and the
  `PRESENTATION_*` constants), `builtin-manifests.ts` (`BUILTIN_MANIFESTS`,
  `BUILTIN_SECTION_MANIFESTS` and each `BUILTIN_MANIFEST_*`) and `presentation-fragment.ts`.
  `bundleVerified`, the verification gate, moved unchanged to `verification-page.ts`. (#379)

- **Breaking**, TypeScript (ts 0.8.0): presentation refusals leave AAC's verification page model.
  `buildVerificationPageModel(bundle, verified, applied, options)` and
  `extensionRows(extensions, applied)` drop their `refused` input, so the check-list options
  move from the fifth argument to the fourth, and `ExtensionRow.refusal`,
  `PresentationRefusalNotice`, `VerificationPageModel.presentationRefusals` and
  `presentationRefusalNotices` are removed. capsule-viewer's registry adds its refusal rows and
  notices on top of this model, taking the integrity words from each row's `integrity`. (#379)

- **Breaking**, TypeScript (ts 0.8.0): the deprecated aliases of `contract-report/v1` lose their
  readers, as `spec/REGISTRY.md` §14 schedules: `readOutcomeReportPresentation` and
  `OutcomeReportPresentation` (`outcome-report-presentation.ts`), the internal compliance reader,
  and their extension interpreters (`outcome-report-card` and `compliance-card` leave
  `ExtensionInterpreterId`). `verifyBundle` now reports an `outcome-report/v1` or
  `eu-ai-act-compliance/v1` block as uninterpreted; a producer writes `contract-report/v1`.
  (#379, #351)

- **Breaking**, spec: the presentation contract moved to capsule-viewer, so this repository no
  longer states conformance for manifests, registries, resolution or I4; a claim of
  `presentation-contract-v0` conformance now refers to capsule-viewer's copy. What a page states
  about verification stays here, in the new `spec/verification-display-v0.md`, with its words
  unchanged except the edits listed in #400 and the contract's section numbers: the "Verified" gate
  (§1), the check lists (§6.1), the banner (§6.2), evidentiary words (§7.1), `sha256-jcs-nonce256`
  (§7.2) and invariants I1 (failure collapses to the refusal) and I3. It defines every term it uses
  and has its own conformance line; `spec/check-verification-display-terms.py` checks the terms in
  the Spec workflow. `spec/presentation-contract-v0.md` and `spec/presentation-builder-v0.md` are
  now informative pointers that map each old section to its new home. `spec/contract-report-v1.md`
  keeps §1 (the block) and §5 (earlier kinds); its §2 to §4 and example pack moved. The deprecation
  table of the earlier kinds is now in `spec/REGISTRY.md` §14, its removal column rewritten (ts
  0.8.0; the Go readers left with `go/presentation`). `spec/deal-reconcile-contract-v0.md` and
  `spec/personal-agent-history-outcome-v0.md` cite `sha256-jcs-nonce256` there. (#379)

- Vectors and schemas: `vectors/presentation-resolution/`, `schemas/presentation-manifest-v0.json`
  with its examples and checker, and the contract-report wording-pack check moved to
  capsule-viewer. The fragment codec vectors moved unchanged from
  `ts/test/testdata/presentation-fragment-vectors.json` to `vectors/bundle/fragment/`, read by
  the TypeScript and Go codec tests. `vectors/viewer-core-text/` cites the new document; its
  bytes change, no case does. (#379)

- Interop profile v0: the "Pins, never redefines" table pins CPB
  (`draft-mih-sokolov-scitt-payload-binding`) -05 and composition
  (`draft-mih-sato-agent-accountability-composition`) -01 by the SHA-256 of the posted `.txt`, as
  CLL and MMR are pinned. The profile's `as-transmitted` citation is now [CPB §4.4] of -05; the
  profile takes nothing normative from composition -01. The README says a Capsule is declared
  under CPB, not registered in it: CPB keeps no registry of payload classes or artifact types.
  (#405)

- TypeScript: the outcome-report model keeps a claim not yet in force (Evidence Result v0 §4.3,
  contract-report-v1 §2) instead of dropping it. It sits in `Conversation.notYetInForce`, outside
  every tally, count and roll-up. A conversation whose every claim is later is in
  `OutcomeReportModel.notYetInForce` and in no day, count or roll-up, so it no longer reads as
  "could not decide". A later claim that failed verification is still drawn failed. (#393)

- Evidence Result v0 §3: `aggregate.coverage.requirements_covered`, OPTIONAL, lists the requirements
  a run evaluated or excluded as `NOT_APPLICABLE`, as (`contract_ref`, `requirement_ref`) pairs. A
  requirement outside the list was not run: in no count and no bucket. Absent means every
  requirement of every cited contract, so existing Results read and digest unchanged. The checker
  and the TypeScript validator refuse a list that omits a claimed requirement, lists a pair twice,
  or lists more unclaimed requirements than `excluded_not_applicable`, and `ResultRoot` exposes it
  as `requirementsCovered`. One positive and three negative vectors in `vectors/evidence-result/`.
  A reader reads missing evaluations as not applicable only when the exclusions account for all of
  them, and otherwise as a gap. (#355)

- **Breaking**, TypeScript (ts 0.8.0): the outcome-report model reads a criterion with no claim as
  not applicable only when `excluded_not_applicable` accounts for every missing claim; otherwise it
  is the new verdict `no_claim`, a gap that rolls up as `not_evaluable`, never as passing. This
  changes how existing Results read, without the member too: such a criterion used to read as not
  applicable and count as passing. Without the member, the cited contract's `<check>.<criterion>`
  requirements that no claim cites are criteria too. `OutcomeReportModel` adds `noClaimCount` and
  `notRun`, the cited contract's requirements outside the covered list. (#355)

- Strict witness receipts (Go, Python, Rust, TypeScript): each receipt result also reports
  `key_id`, the directory key id a passing receipt verified under, and `registration_time`, the
  `iat` (claim 6) the witness signed into a passing COSE Receipt's protected CWT claims (label 15),
  in seconds since the epoch. It is never read from the unprotected header or the checkpoint's own
  `timestamp`. When there is no time, `registration_time_reason` names why: `receipt_not_passed`,
  `iat_absent`, `iat_invalid` or `binding_without_iat` (rekor). Existing members and every status
  and verdict are unchanged. Ten new strict vectors, `pos-witness-registration-time` and its
  siblings, pin it; every existing receipt result gains the three members. Rust's
  `WitnessReceiptResult` and `ReceiptCheck`, and TypeScript's `WitnessReceiptResult` and
  `ReceiptOutcome`, gain members, so code that builds them by hand must add them. (#392)

- **Breaking**, TypeScript (ts 0.8.0): the page renderers under the `browser` condition are removed:
  `renderEvidenceGraph`, `mountPresentation`, the outcome-report, compliance and composed card
  renderers and their styles, the EU compliance card model, and `dist/evidence-graph.iife.js`.
  capsule-viewer (`@action-state-group/capsule-viewer`) draws the page from AAC's verification
  model. `browser.ts` now also exports `evidence-graph`, `outcome-report`, `report-rows` and
  `contract-report` (`CONTRACT_REPORT_KIND`, `readContractReport`), and `UNABLE_TO_VERIFY_LINES`
  moved to `verification-page.ts` unchanged. (#379)

## go 0.14.0 — 2026-10-26

Tag `go/v0.14.0`.

- **Breaking**, Go (the next minor after go v0.13.x): `go/presentation` is removed; it is now
  `github.com/action-state-group/capsule-viewer/go/presentation`. What a page needs from
  verification stays in `go/bundle`: `bundle.Verified` (moved unchanged from
  `presentation.Verified`) and `bundle.VerifyBundleForPage`, the reading
  `presentation.DescribeBundle` did inline (the plain result, with a producer selection the
  strict checks do not reject read through `VerifyStrict`). A new test runs the nine
  producer-selected strict vectors through both. (#379)

- **Breaking**, spec: the presentation contract moved to capsule-viewer, so this repository no
  longer states conformance for manifests, registries, resolution or I4; a claim of
  `presentation-contract-v0` conformance now refers to capsule-viewer's copy. What a page states
  about verification stays here, in the new `spec/verification-display-v0.md`, with its words
  unchanged except the edits listed in #400 and the contract's section numbers: the "Verified" gate
  (§1), the check lists (§6.1), the banner (§6.2), evidentiary words (§7.1), `sha256-jcs-nonce256`
  (§7.2) and invariants I1 (failure collapses to the refusal) and I3. It defines every term it uses
  and has its own conformance line; `spec/check-verification-display-terms.py` checks the terms in
  the Spec workflow. `spec/presentation-contract-v0.md` and `spec/presentation-builder-v0.md` are
  now informative pointers that map each old section to its new home. `spec/contract-report-v1.md`
  keeps §1 (the block) and §5 (earlier kinds); its §2 to §4 and example pack moved. The deprecation
  table of the earlier kinds is now in `spec/REGISTRY.md` §14, its removal column rewritten (ts
  0.8.0; the Go readers left with `go/presentation`). `spec/deal-reconcile-contract-v0.md` and
  `spec/personal-agent-history-outcome-v0.md` cite `sha256-jcs-nonce256` there. (#379)

- Vectors and schemas: `vectors/presentation-resolution/`, `schemas/presentation-manifest-v0.json`
  with its examples and checker, and the contract-report wording-pack check moved to
  capsule-viewer. The fragment codec vectors moved unchanged from
  `ts/test/testdata/presentation-fragment-vectors.json` to `vectors/bundle/fragment/`, read by
  the TypeScript and Go codec tests. `vectors/viewer-core-text/` cites the new document; its
  bytes change, no case does. (#379)

- Interop profile v0: the "Pins, never redefines" table pins CPB
  (`draft-mih-sokolov-scitt-payload-binding`) -05 and composition
  (`draft-mih-sato-agent-accountability-composition`) -01 by the SHA-256 of the posted `.txt`, as
  CLL and MMR are pinned. The profile's `as-transmitted` citation is now [CPB §4.4] of -05; the
  profile takes nothing normative from composition -01. The README says a Capsule is declared
  under CPB, not registered in it: CPB keeps no registry of payload classes or artifact types.
  (#405)

- Evidence Request refusals (Rust, Python): the signers carry the optional `detail` the Go signer
  already does (profile P-6). Rust adds `refusal::sign_with_detail` and a `Refusal.detail` field
  (`sign` is unchanged); Python adds `sign_refusal(..., detail=)` and a `Refusal.detail` field, and
  `parse_reply` now keeps a refusal's `detail`. `detail` stays outside the signed members, so the
  signature and the request digest are the same with or without it. One new vector,
  `pos-detail-outside-signature`, is produced and read by Go, Python and Rust in both bindings.
  (#340)

- Strict witness receipts (Go, Python, Rust, TypeScript): each receipt result also reports
  `key_id`, the directory key id a passing receipt verified under, and `registration_time`, the
  `iat` (claim 6) the witness signed into a passing COSE Receipt's protected CWT claims (label 15),
  in seconds since the epoch. It is never read from the unprotected header or the checkpoint's own
  `timestamp`. When there is no time, `registration_time_reason` names why: `receipt_not_passed`,
  `iat_absent`, `iat_invalid` or `binding_without_iat` (rekor). Existing members and every status
  and verdict are unchanged. Ten new strict vectors, `pos-witness-registration-time` and its
  siblings, pin it; every existing receipt result gains the three members. Rust's
  `WitnessReceiptResult` and `ReceiptCheck`, and TypeScript's `WitnessReceiptResult` and
  `ReceiptOutcome`, gain members, so code that builds them by hand must add them. (#392)

- Go presentation gate: `presentation.DescribeBundle` reads a producer-selected Bundle as the
  TypeScript context does, taking interval coverage and per-record membership from the strict
  checks when they do not reject it, and `presentation.Verified` exempts its interval coverage as
  `bundleVerified` does. Go refused the valid selection (`incomplete-producer-selected`) that the
  TypeScript page renders, so capsule-cli's `presentation list` and `build` resolved a refusal for
  it; every selection the strict checks call INVALID stays refused. The nine producer-selected
  strict cases join `vectors/presentation-resolution/descriptors.json`, which both languages run;
  no existing case changes. (#395)

## ts 0.7.0 — 2026-10-24

Tag `ts/v0.7.0`.

- TypeScript: `verificationBanner(context, stamps)` in `verification-page.ts` returns the banner a
  page draws for a verified bundle context (presentation contract §6.2): its state, fixed line,
  strict verdict, checkpoint state, details line, uncheckpointed count and, for a refused bundle,
  the refusal line. The logic moved unchanged from the page renderer, which now draws from it, so a
  viewer can state AAC's verdict in the core's words without computing one. Additive; the drawn page
  does not change. (#379, capsule-viewer#79)

- Strict witness receipts (Go, Python, Rust, TypeScript): a `checkpoint.witnesses` entry is
  malformed unless every member is present, `ts_url`, `entry_hash` and `receipt_b64` are non-empty
  strings, and `receipt_b64` is canonical standard base64. An entry with every member and a string
  `ts_url` that failed one of these checks was read as a receipt: withheld when no usable key
  checked it (no directory row, a row without a usable key, or a stub), and passed when only its
  `entry_hash` was empty or not a string beside a rekor or scrapi receipt that verified, since only
  the cll binding reads it. The Bundle stayed VALID. It now fails as
  `witness_receipt_malformed:<index>`, with or without a row. Three new strict vectors,
  `neg-witness-malformed-member-no-row`, `neg-witness-malformed-members` and
  `neg-witness-malformed-shapes`, pin it. (capsule-cli#438)

- Class 1 verify (Go, Python, TypeScript) does bounded work on hostile numbers, as Rust does since
  #382. It reports at most 64 `float_in_digest_field` and 64 `unsafe_integer_in_digest_field`
  findings, each quoting at most 256 code points of its path, then `...`, and writes a path only for
  a failing number. Python 0.12.0 needed about 200 MB for a 60 KB record with 2,000 floats under a
  50 KB key (measured in #383). Python and TypeScript now list object members in code point order,
  as Go and Rust do, so all four report the same findings. Verdicts don't change, and finding codes
  change only in the Python case below. What does change, in all three: a record with more than 64
  failing numbers of one kind lists only the first 64, and a long path is cut. Python and TypeScript
  also list findings in a different order, and a Python record nested past the recursion limit
  reports `capsule_id_uncomputable` where it reported `verifier_internal_error`. A new
  cross-language fixture, `vectors/cross-language/verify-number-findings.json`, pins the findings.
  (#383)

- Strict Bundle verification (Go, Python, Rust, TypeScript): the `checkpoint` claim also holds the
  completeness certificate's `log_id`, when stated, to the signed log identifier, and reports
  `checkpoint_field_mismatch:log_id` when it differs (bundle -01 §Completeness). A producer-selected
  Bundle whose certificate names another log was INCOMPLETE and is now INVALID; a new strict vector,
  `neg-producer-selected-certificate-log-id`, pins it. Go exports the claim on its own as
  `bundle.VerifyCheckpoint`, which also returns the authenticated checkpoint and its COSE bytes.
  (capsule-cli#438)

## go 0.13.1 — 2026-10-23

Tag `go/v0.13.1`.

- Strict witness receipts (Go, Python, Rust, TypeScript): a `checkpoint.witnesses` entry is
  malformed unless every member is present, `ts_url`, `entry_hash` and `receipt_b64` are non-empty
  strings, and `receipt_b64` is canonical standard base64. An entry with every member and a string
  `ts_url` that failed one of these checks was read as a receipt: withheld when no usable key
  checked it (no directory row, a row without a usable key, or a stub), and passed when only its
  `entry_hash` was empty or not a string beside a rekor or scrapi receipt that verified, since only
  the cll binding reads it. The Bundle stayed VALID. It now fails as
  `witness_receipt_malformed:<index>`, with or without a row. Three new strict vectors,
  `neg-witness-malformed-member-no-row`, `neg-witness-malformed-members` and
  `neg-witness-malformed-shapes`, pin it. (capsule-cli#438)

## go 0.13.0 — 2026-10-23

Tag `go/v0.13.0`.

- Class 1 verify (Go, Python, TypeScript) does bounded work on hostile numbers, as Rust does since
  #382. It reports at most 64 `float_in_digest_field` and 64 `unsafe_integer_in_digest_field`
  findings, each quoting at most 256 code points of its path, then `...`, and writes a path only for
  a failing number. Python 0.12.0 needed about 200 MB for a 60 KB record with 2,000 floats under a
  50 KB key (measured in #383). Python and TypeScript now list object members in code point order,
  as Go and Rust do, so all four report the same findings. Verdicts don't change, and finding codes
  change only in the Python case below. What does change, in all three: a record with more than 64
  failing numbers of one kind lists only the first 64, and a long path is cut. Python and TypeScript
  also list findings in a different order, and a Python record nested past the recursion limit
  reports `capsule_id_uncomputable` where it reported `verifier_internal_error`. A new
  cross-language fixture, `vectors/cross-language/verify-number-findings.json`, pins the findings.
  (#383)

- Strict Bundle verification (Go, Python, Rust, TypeScript): the `checkpoint` claim also holds the
  completeness certificate's `log_id`, when stated, to the signed log identifier, and reports
  `checkpoint_field_mismatch:log_id` when it differs (bundle -01 §Completeness). A producer-selected
  Bundle whose certificate names another log was INCOMPLETE and is now INVALID; a new strict vector,
  `neg-producer-selected-certificate-log-id`, pins it. Go exports the claim on its own as
  `bundle.VerifyCheckpoint`, which also returns the authenticated checkpoint and its COSE bytes.
  (capsule-cli#438)

## ts 0.6.1 — 2026-10-23

Tag `ts/v0.6.1`.

- TypeScript: `contract-report/v1` has an extension interpreter, `contract-report` (a new
  `ExtensionInterpreterId` member), so a runtime whose contract-report module drew the page can
  list the block as interpreted (contract-report/v1 §4). Its reader is the descriptor's: a closed
  empty object only. `verifyBundle` now reports such a block `interpreted`; the core page still
  lists it as not interpreted, since the core ships no contract-report module. (capsule-viewer#72)

## 0.12.0 — 2026-10-22

Tags: `python/v0.12.0`, `ts/v0.6.0`, `go/v0.12.0`; the outcome report model entry also shipped in
`ts/v0.5.0`.

Python 0.12.0, TypeScript 0.6.0 and Go v0.12.0. The outcome report model entry (#317) already shipped
in TypeScript 0.5.0.

- Evidence Result v0: `out_of_scope` is a fourth verdict, and a requirement's applicability is
  sealed data (#349, #350), revised in place: `result_version` stays `evidence-result-v0`, and every
  new member is optional, so a Result that validated before validates unchanged. `out_of_scope`
  pairs only with `SATISFIED`, only on a requirement claim that carries `out_of_scope_allowed`
  (copied from the Evidence Contract), and sits in its own `buckets.out_of_scope`, present exactly
  when a claim is switched on; it is never in `met`. `applies_from` (copied from the contract's
  `clause.effective_from`) makes a claim later when it is after the UTC date of `generated_at`: a
  later claim keeps its verdict as readiness, sits in no bucket, and is counted in
  `coverage.not_yet_in_force`. The schema, the checker's new cross-element rules and the
  TypeScript reader enforce these, with a strict RFC 3339 date grammar. The core Result page draws
  the fourth bucket, a "not yet in force" list and the as-of date, labelled as copied from the
  contract; the two deprecated cards count `out_of_scope` on their own and leave later claims out.
  The Plan IR's decision verdict and the interop profile's pair invariant gain the fourth value,
  the Go and Python evaluators copy both facts (P-61) and refuse a contract whose `effective_from`
  is not a calendar date (P-62), and a new vector set, `vectors/interop-profile-v0-requirement-facts/`,
  pins the copy. `contract-report/v1` gains the fourth count, a "Not yet in force" section, the as-of
  date and wording keys. The interop profile re-pins the Evidence Contract v0 schema to
  capsule-engine `773ae9e` (SHA-256 `6b969610…b770`), which carries the verdict and the switch;
  the frozen personal-history Basic level keeps its released pin.
  (#368)
- Evidence Result v0 coverage counts evaluations, one per claim, as every implementation counted:
  the spec text now says so, the core page reads "N evaluations of M requirements … N with an
  unknown result", and no count rolls a requirement up to one verdict. (#362, #363)
- Judge records carry `out_of_scope` (#371). `x-judgment-v1` gains a second answer definition,
  `JudgeAnswerWithOutOfScope`; `JudgeAnswer` and its digest are unchanged, so every pin and record
  stays valid. A judge declaration names one definition by `schema_hash`, and the join gains check
  7: a disclosed answer matches its committed digest and fits the definition named. A withheld
  answer joins only as "produced by the declared judge; answer not disclosed, so not checked".
  `evaluation-report/v1` cases may be `out_of_scope`; a reader that counts case verdicts counts it
  on its own, never as `met` or `not_evaluable` and never as the not-applicable exclusion. A judge
  answers `out_of_scope` only for a switched-on requirement, and a producer never maps it to
  another verdict: the personal-history outcome profile gains `judge_verdict_allowed`, so such a
  case no longer falls through to `not_evaluable`.

- TypeScript viewer: the verification page's countersignature line now adds "Checking a
  countersignature is not one of the bundle's own checks, so its result never changes the
  bundle's verdict." A failed
  countersignature can sit under a verified banner, because a countersignature is outside the
  bundle digest (presentation contract section 6.2), and the line now says why the two do not
  disagree. `vectors/viewer-core-text/` carries the new line. (Sherlock2's review of #364)
- Python CLI: `verify --store` reads a ledger store directory (checkpointed-local-log's managed
  `LedgerStore`, `manifest.json` plus `segments/`), which capsule-emit's `seal()` will make its
  default ledger (capsule-emit#358, planned). A ledger's bookkeeping lines (`kind` `checkpoint_stamp`,
  `disclosure_record` or `checkpoint_witness_backfill`, each with exactly its kind's members) are
  counted and named in the summary instead of failing as capsules, so a witnessed `ledger.jsonl`
  no longer fails on its own checkpoint stamps. Any other `kind`, or a listed one with other
  members, is a problem (exit 1). Padding records are checked against the padding vectors' rules.
  In a JSONL file an unparseable line is skipped with a notice. In a ledger store the active
  segment's unterminated last line, and a later line identical to an earlier one under the same
  `capsule_id`, are skipped with a notice; any other unparseable line, and a different line under a
  repeated `capsule_id`, is a problem. A file is read as one JSON document first, then as JSONL,
  so a multi-line JSONL file that fails to parse no longer falls back to its first line alone.
  Under `--json`, stdout keeps the result document and the summary, notices and problems go to
  stderr.
- TypeScript viewer: a producer-selected Bundle (`completeness.selection: "producer-selected"`,
  which `buildEvidenceBundle(..., { intervalFrom: null })` produces) renders as `incomplete`, the
  strict verdict, instead of being refused as failed. The plain checks read a selection as an
  interval and failed per-record membership; the context now reads interval coverage
  (`selection_not_checkable`) and per-record membership as the strict checks do, so the render
  gate, the coverage statement and the check lists agree with the strict verdict. A selection
  the strict checks call INVALID is still refused. The browser build cannot authenticate the
  checkpoint, so the strict checks withhold a selection's proofs there, and the page still
  refuses it rather than show records a full verifier may call INVALID. (#361)
- TypeScript: `buildVerifiedBundleContext` no longer throws `RangeError` on input nested beyond
  the stack. Its copy and freeze of the input are iterative, so the verifier's own refusal
  (`bundle_malformed`, INVALID in strict mode) is what the context carries, and
  `renderEvidenceGraph` draws the refusal instead of rejecting. (#360)
- TypeScript viewer: plain words for the banner and the verification page (#346), and five
  verification states always distinct, with `checking` shown (#309). **Breaking for anything that
  matches the banner's words or `data-verify`.** `data-verify` now names the state the reader is
  told: `checking`, `verified`, `incomplete`, `failed` or `unable`. `verified` appears only with
  `data-verdict="valid"`; an incomplete page, and a page whose checks failed but whose records
  still render, no longer carry `verified`. Whether the records are refused is still the refusal
  line (`data-refusal="unverified-bundle"`). Each state has one fixed line
  (`VERIFICATION_BANNER_LINES`): "Checking…", "✓ Unchanged since it was sealed", "None of the
  bundle's checks failed, but some were not run" (with a pointer to the not-checked list when the
  page draws one), "✗ A check failed: do not rely on this page", "✗ This bundle did not verify: do
  not rely on it" and "Couldn't check this page here: check it with a full verifier". The findings
  #196 added to the banner move to a details line under it (`data-banner-detail`). `checking` is
  drawn as soon as `renderEvidenceGraph` starts on a bundle, and a render that rejects while its
  own `checking` is shown puts back what the root held. A module that, while it renders, changes
  the banner's words or attributes (other than the class `setChromeClass` sets), hides or moves
  it, removes it or its details line, or draws a second banner, is discarded for the
  `presentation-failed` refusal. The state follows the strict verdict, so a countersignature or a
  top-level witness receipt is listed on the verification page but never changes it. On the
  verification page, each check-list line keeps its words in `[data-check-line]` and gains its
  technical name (`VERIFICATION_CHECK_TECHNICAL_NAMES`) in `[data-check-name]`. The digests, the
  completeness statement and the ten checks move under a closed "Technical details" disclosure
  (`[data-technical-details]`); the ten checks' heading is "Each check, by its technical name", and
  "suppressed fields" with nothing suppressed reads "none", not `[]`. Extension rows say "Shown by
  the page's module", "Read by this page itself" or "not interpreted by this page's checks",
  always with whether the file's fingerprint covers the block; the interpreter's id moves to
  `data-interpreter`. `spec/presentation-contract-v0.md` gains section 6.2 (the banner's states),
  and the new `vectors/viewer-core-text/` pins every fixed line. `UNVERIFIED_BUNDLE_REFUSAL` and
  `renderChecking` are exported. Wording reviewed by Sherlock2.
- TypeScript viewer: the banner states the strict verdict (`verifyBundle`'s `strict`), the
  outcome a full verifier reports, and no longer says "Bundle verification passed" for a bundle
  that verifier calls INCOMPLETE. It sets `data-verdict` (`valid`, `incomplete`, `invalid`) and
  `data-checkpoint` (`verified`, `unverified`, `invalid`, `absent`); `data-verify` is still the
  render gate. "Passed" is kept for `valid`. `incomplete` names what the page did not check, and
  coverage or membership resting on a checkpoint the page did not authenticate is labelled
  `checkpoint_unverified`, relative to a producer-asserted checkpoint (Evidence Bundle,
  completeness). Records bound to no log position now read "Bundle verification failed: N of M
  records are uncheckpointed …" (INVALID, as every verifier says) where the banner said "passed";
  their rows still render. With no Ed25519 there is no strict verdict, and that alone is
  never a failure: a bundle that passes the page's own checks, with every record bound to a log
  position, reads `incomplete`. The verification page's
  check lists now list the producer signatures and the checkpoint signature as checked or failed
  when the page checked them. `VerifiedBundleContext` gains `strict`; `CheckListInputs` gains
  `strict`, and the lists also read the strict proof claims and the witness receipts in
  `checkpoint.witnesses`. `CHECKPOINT_NOT_CHECKED_NOTE`'s text changed: it no longer says the page
  shows the bundle as passing. A styled banner gets `oi-banner-incomplete` (a new
  `OUTCOME_REPORT_CSS` rule, so a page that hashes that stylesheet for its CSP gets a new hash), and
  an unsigned bundle no longer gets `oi-banner-ok`. Building a context now also runs the strict
  checks: one Ed25519 verification per record, the checkpoint and the witness receipts. Tests
  carried over from #197 (Steven Mih). (#196)
- Evidence Result v0: `Claim.evidence` now has `minItems: 1`, matching §1's Traceability rule that
  `evidence[]` is REQUIRED on every claim. A Result with a claim that cites nothing no longer
  validates. §2 says a claim about a `recorded_absence` cites the absence record by digest, and
  `vectors/evidence-result/` gains `pos-example-org-recorded-absence-result.json` and
  `neg-claim-evidence-empty.json`. The TypeScript viewer is unchanged: it still shows such a claim
  as `unsupported`. The deal-reconcile contract (§7.3) makes no Result for a period with no half.
  (#353)
- Registry: `contract-report/v1` registered in `REGISTRY.md` §14 (with the Go, Python and Rust
  mirrors), defined in the new `spec/contract-report-v1.md` with the schema
  `schemas/contract-report-v1.json`. One neutral Evidence Bundle extension kind for a report over
  any Evidence Contract's Result: the block is a closed empty object (a producer's opt-in), the
  view reads only the sealed Result (aggregate first, then one row per `contract_ref` and
  `requirement_ref` with its claims counted by verdict), and every word comes from the rendering
  module's wording pack, never from the bundle. A block that is not an empty object is declined.
  The kind defines its wording keys; `example-wording-pack-contract-report.json` is an example
  pack, and `schemas/check_contract_report_examples.py` (run by `schemas.yml`) checks the block
  fixtures, their mutants and the keys. TypeScript exports `CONTRACT_REPORT_KIND` and
  `readContractReport`.
- Presentation contract, TypeScript and Go: a `contract-report/v1` reader in §4.2 and in both
  descriptors, and a seventh built-in manifest, `aac.builtin.result-contract-report/v0`, which
  draws the generic Result page for a Result root that opts in; the core runtime ships no
  contract-report module, and a runtime that has one registers it in its place. The built-in
  Result page and the two earlier display cards forbid `contract-report/v1`, so the new kind wins
  over an earlier block. The resolution table grows to 3,072 cases; `vectors/presentation-resolution/`
  gains descriptor overlays for the new block (engaged and three declined forms) and registration
  cases for a contract-report module beside and in place of the built-in.
- Deprecated: `outcome-report/v1` and `eu-ai-act-compliance/v1`, aliases of `contract-report/v1`
  (presentation contract §4.2 deprecation table). Deprecated in ts 0.6.0 and go v0.12.0, removed
  in ts 0.7.0 and go v0.13.0 (the second not before a Result revision carries applicability,
  #350); until then their readers and cards are unchanged, and their built-in manifests differ
  only in forbidding `contract-report/v1`.
- Outcome report model, TypeScript: a case that names its agent model (`case.agent_model`) now
  matches the conversation id `benchmark:domain:<model>:task-N:trial-T`; the id without the model
  still matches, and the transcript is still tied to the judged case by digest. New `reportState`
  says what the bundle shows of each cited report: disclosed, withheld, mismatch (the original does
  not match its commitment), unreadable (not an object), invalid (a book record whose report
  capsule is missing or does not check out: never counted as withheld) or not carried; each
  criterion carries it. Only when every report of a conversation is withheld is its case read from
  the claims (`caseFrom: "claims"`), and only when the record is a case record for that
  conversation (a checked carried capsule whose own `action_id` declares the case, new
  `CitedRecord.carriedActionId`), each claim cites exactly one, every claim the same one, and no
  other conversation's claims cite it; otherwise there is no case. A case read from the claims
  never makes the transcript `verified`: the new transcript state `cited` says the claims cite this
  case and, the reports being withheld, which conversation the judge read is not shown. Disclosed
  reports that name no case, or mismatched, unreadable or invalid ones, leave the case unresolved
  and the transcript unverified. Only a withheld report's judged day falls back to its capsule's
  own stated timestamp. `runInfo.reportsWithheld` counts only withheld reports;
  `reportsMismatched`, `reportsUnreadable` and `reportsInvalid` are counted apart, all of
  `reportsCited`. Each criterion carries the judge pin digest its disclosed report states.
  `parseJudgeProbabilities` reads whole numeric tokens (signed exponents included) and drops the
  whole probabilities set when any value is outside [0, 1] or is not a whole number, never a
  partial set; a confidence outside [0, 1] is dropped. New exports `reportState`,
  `reportSealedDay`, `claimsCitedCase` and `withheldReports`. `resolveCarriedInput` tells a
  supplied payload that fails from one the bundle leaves out: payload bytes that do not hash to
  their commitment, or a JSON original whose JSON-DIGEST is not the capsule's committed digest,
  resolve `disclosure_mismatch` (reportState `mismatch`), never `withheld`, so they unlock no
  claims fallback; only a payload left out is withheld. First released in TypeScript 0.5.0 (#317).

- TypeScript Result root: a claim citing a capsule that a book record carries resolves only when
  the carried capsule's id, recomputed from its own bytes, matches both its stated `capsule_id`
  and the header's `subject_ref`. Previously the lookup keyed on the header's stated
  `subject_ref`, so a header naming an id with no carried capsule behind it could make the claim
  read as supported. Affects TypeScript releases 0.1.0 through 0.5.0. (#192)

## 0.11.0 — 2026-10-20

Tags: `go/v0.11.0`, `python/v0.11.0`, `ts/v0.4.0`, `crates/agent-action-capsule-v0.4.0`.

- TypeScript: outcome-report and bundle-page fixes. A resolved conversation's summary and
  drill-down count the criteria the pack judged instead of always saying "nine", and the report
  fits a phone (#323); with one criterion the Why line reads "1 criterion met" (#325). A bundle
  page that fails another check no longer says it shows the bundle as passing without the
  checkpoint (#326).
- Interlock: the Evidence Bundle producer is checked across implementations.
  `scripts/cross-language-interlock.sh` gains a producer step: Python, Go, TypeScript and Rust each
  build, with their own `proof_source_from_cll` and `build_evidence_bundle`, a whole-log Bundle, a
  suffix Bundle and a producer-selected Bundle from one checkpointed log of signed records
  (`vectors/cross-language/bundle-producer-log.json`, regenerated by
  `python/scripts/generate_bundle_producer_fixture.py`), plus a one-byte change of the whole-log
  Bundle. Every implementation's strict verifier reads all sixteen: whole-log and suffix VALID,
  producer-selected INCOMPLETE, the changed Bundle INVALID. The three built Bundles must be the
  same JCS bytes in all four languages. Each interlock adapter gains `bundle-produce <kind>` and
  `bundle-verify`; the Rust `cross_language` example now requires feature `strict`, and the
  conformance job installs the Python `bundle` extra.
- Evidence Bundle producer in each implementation's `bundle` module, beside the verifier: Python
  `build_evidence_bundle` / `build_unproven_bundle` / `proof_source_from_cll`, Go
  `BuildEvidenceBundle` / `BuildUnprovenBundle` / `ProofSourceFromCLL`, TypeScript
  `buildEvidenceBundle` / `buildUnprovenBundle` / `proofSourceFromCll`, Rust
  `build_evidence_bundle` / `build_unproven_bundle` / `proof_source_from_cll` (feature `strict`).
  The producer assembles an `evidence-bundle/v2` from a `ProofSource` (the log's signed COSE
  checkpoint, its leaves, records by Capsule ID, inclusion and range proofs) using the verifier's
  citation-closure rule, holds no key, and refuses any result strict verification calls INVALID.
  The interval is required: a range proof from a chosen seq to the checkpoint tip, or explicitly
  none (producer-selected records). `proof_source_from_cll` adapts a CLL backend and a record
  store; `build_unproven_bundle` builds the form with no log proof. Dependency floors: the Python
  `bundle` extra requires `checkpointed-local-log>=0.6.0` and the Rust `cll` dependency `0.3.1`,
  the first releases with the CLL backend interface (`load_cll`).
- Go: an evidence-interop/0 verifier and the Personal-Agent History Profile v0 Basic level
  evaluator, ported from the Python reference. `evidencerequest.Verifier.Verify` checks a set of
  exchanges as `InteropVerifier.verify` does: the §7.2 envelope and refusal properties, absence
  records, CLL `anchor_inclusion` (§6.2.1 steps 1 to 14), the JWS `native_check`,
  `caller_invariance` across every envelope held, and the §8 mapping with contract `uncertainty`.
  The new package `personalhistory` builds the Basic level definition and its derivation id,
  reads and writes the §8.2 one-file History, and evaluates §6.1, the seven §6.2 History
  properties and the §5 deal states. The tests run every exchange case of
  `vectors/interop-profile-v0` and every case of `vectors/personal-history-basic-v0` against each
  case's whole expected block. No vector or spec text changes. The History evaluator, in Go and
  in the Python test, reads an Artifact only when its octets are exactly the JCS of one object
  (PH §4.3), and each records entry's values only in their forms (a 64-hex `digest`, an unsigned
  `leaf_index`, a text string for each read member), so a re-signed Artifact with trailing data,
  a duplicate member or an object in a permitted member fails `artifact_form`, as does an Artifact
  `anchor` that is not a digest; every vector's expected result is unchanged. Received CBOR is
  read with a port of the reference's strict decoder (`interop_profile._cbor`): the first of a
  repeated key is kept, and undefined, other simple values and indefinite lengths are no data
  item. A JSON reply with an unpaired surrogate escape is not well formed.

- Vectors `capsule/canonical-integer-negative-zero` and
  `capsule/canonical-integer-negative-zero-as-zero` (spec-derived): `-0` as a direct member,
  nested in an object and inside an array, beside `0`, must serialize as `0` (RFC 8785), and
  the same input written with `0` must give the same `capsule_id`. Python, Go, TypeScript and
  Rust now also check each case's JCS bytes against its literal `canonical_preimages.capsule_id`,
  and a `same_capsule_id_as` twin against the case it names.
  `python/scripts/generate_negative_zero_vectors.py` regenerates them. First reviewed in #190,
  which merged into the already-merged #188 branch and so never reached main. Existing vector
  files are unchanged; `capsule/vectors.json` and the two `SHA256SUMS` files gained entries.
- Evidence Result v0 §4.1: `type: reconcile` is normative (`join_key`, `peer`, `period`, the six
  tallies, `state_of_record`). `type: close` stays PROPOSED. No schema structure, vector or
  rendering rule changes; the `ClaimType` description now states each type's status.
- UCP adapter declaration and vectors: `spec/adapters/ucp-v0.md` declares the five FR-19 items
  for UCP v2026-08-25 (`cd78fb38e819de77d9b527d110476eccb876f1bd`). The checkout carrying
  `ap2.merchant_authorization` (AP2 Mandates Extension) is the one merchant-signed object and gets
  a native check. The order object and a checkout without AP2 are possession-only. New vectors in
  `vectors/adapters/ucp/`: `positive` and `native-check-fails`, signed with the RFC 7515 Appendix
  A.3 example key and validated with `ucp-schema` 1.4.1 against UCP's published schema;
  `python/scripts/generate_ucp_adapter_vectors.py` regenerates them. The `ucp.checkout` wrapped
  object type is proposed, not registered.
- ACP adapter declaration v0 (`spec/adapters/acp-v0.md`), informational. ACP 2026-04-17 signs no
  object that an outside verifier can check. The checkout session, the order and the delegated
  payment token are unsigned, and the order webhook's HMAC is under a secret the two parties share.
  So the native check is `NOT_PRESENT` or `NOT_CHECKED`, mapped as interop profile §8.1 rows 3-4,
  and the declaration names what ACP would need to add. No vectors, by design.
- Personal-Agent History Profile v0 (`spec/personal-agent-history-profile-v0.md`): one History
  may span several evidence streams under one holder key, for example one stream per deal, all
  answered at one coverage anchor. Over two or more streams that anchor is a witnessed checkpoint
  tick that commits to each stream's checkpoint (§2, new open point PA-14). In §6.2,
  `single_anchor` now reads as one checkpoint or one witnessed tick, and `artifact_form` checks
  `evidence_stream` per envelope instead of requiring one stream across the History. A History
  over one stream at one checkpoint is accepted as before. Two derived cases are added to
  `vectors/personal-history-basic-v0/`: `multi-stream-one-tick` (accepted) and
  `mutant-multi-stream-mixed-anchor` (fails `single_anchor`). The existing twelve cases are
  unchanged. Changed released files: `vectors/personal-history-basic-v0/vectors.json`,
  `manifest.json`, `README.md` and `SHA256SUMS`, and `vectors/SHA256SUMS`.
- Coverage declaration (`spec/interop-profile-v0.md` §6.7, new open points P-58 to P-60). A set of
  answers under one derivation, such as a History, declares exactly one coverage kind:
  `holder_selected`, `stream_interval` (every record of the live set the holder opens at one
  anchor, under a rule, in an interval) or `source_authoritative` (the units a named external
  source lists, checked by its own method). A valid signature never implies completeness.
  - New coverage properties (§6.7.2). A completeness-dependent requirement is never `SATISFIED`
    unless every applicable property is `PASS` (§6.7.3).
  - `coverage_declaration_commitment` is `NOT_CHECKED` in v0, so no completeness-dependent
    requirement reaches `SATISFIED` from a `stream_interval` set yet.
  - `issuer_independence` (§6.7.4): one key gives `FAIL`, "redundant, not corroborating". Two keys
    with no evidence about their controllers give `NOT_CHECKED`, "not corroborating". No `PASS` in
    this revision.
- Personal-Agent History Profile v0: the Basic level's `completeness` `not_asserted` is the coverage
  kind `holder_selected` (§2, §4.1, §6.3, §9, new PA-15). The `personal_history_basic/1` bytes and
  its vectors are unchanged.
- Evidence Result v0: OPTIONAL `aggregate.coverage_declaration` `{"kind"}`, PROPOSED (§7.2).
  - The kind is never stronger than the evidence the claims rest on.
  - **A strict validator using the previous `schemas/evidence-result-v0.json` rejects an aggregate
    that carries the member**, because `Aggregate` is closed. Producers that omit it are unaffected,
    and every existing fixture is byte-identical.
  - New fixtures: `pos-example-org-coverage-declaration-result.json` and
    `neg-coverage-declaration-unknown-kind.json`.
- New corpus `vectors/coverage-declaration-v0/` (thirteen cases, built from the personal-history run):
  - one positive per kind;
  - `cherry-picked`, `stream-interval-record-missing`, `-anchor-mismatch` and `-unknown-rule`;
  - `aggregate-stronger-than-evidence`;
  - three source negatives;
  - `same-controller-halves-same-key` and `same-controller-halves-unbound-keys`.

  `python/scripts/generate_coverage_declaration_v0_vectors.py` regenerates it, and
  `python/tests/test_coverage_declaration_v0_vectors.py` checks it. Its example
  definition `coverage_declaration_example/0` and its population object are fixed for the vectors
  only and are not registered (IP §6.7.6).
- Changed released files: `spec/interop-profile-v0.md`,
  `spec/personal-agent-history-profile-v0.md`, `spec/evidence-result-v0.md`,
  `schemas/evidence-result-v0.json`, `schemas/_result_types.py`,
  `schemas/generate_result_examples.py`, `schemas/check_evidence_result_examples.py`,
  `vectors/evidence-result/README.md` and `SHA256SUMS`, `vectors/README.md`,
  `vectors/manifest.json`, `vectors/SHA256SUMS` and `python/scripts/generate_all_vectors.py`.
- Controller Binding v0 (`spec/controller-binding-v0.md`, new open points CB-1 to CB-6). It defines
  a binding record between two keys, for example a node key and a personal agent's holder key.
  - **Claim types.** There are three, each with its verification method: `same_controller_asserted`
    and `delegated_by` (`dual_signature/0`), and `same_organization_credentialed`
    (`dual_signature_credential/0`, with a credential named by digest).
  - **Signatures.** Both keys sign the same bytes: JCS of the record without `sigs`. A record that
    one key signed alone is not a binding. The binding digest is SHA-256 of those bytes, so a
    revocation names every copy of the record, whatever signatures it carries.
  - **Validity.** The record has a validity window. Either key can revoke it with a signed
    statement. No revocation source is registered, so revocation is `FAIL` or `NOT_CHECKED`.
  - **What a binding proves.** A verifier reports control of each key when it signed the record,
    and never an identity. A failed credential is reported, but it does not stop a binding from
    applying: both keys' signatures already state the claim.
- `spec/interop-profile-v0.md` §6.7.4 changes. A controller binding that applies to a pair now gives
  `issuer_independence` `FAIL`, "redundant, not corroborating". Before, that pair was `NOT_CHECKED`.
  - It never gives `PASS`: a binding shows common control, the opposite of independence. A binding
    that does not apply leaves the pair where it would be with no binding.
  - **This reverses P-60's earlier text**, which named a signed binding between two keys as the
    expected route to `PASS`. P-60 now says a binding gives `FAIL`, and that `PASS` needs evidence
    of distinct controllers, which is still open.
  - The binding is pinned as CB, and the catalogue has a new row for the controller binding
    properties.
- `spec/REGISTRY.md`: new provisional value `controller_binding` under "Provisional: composed/v1
  join basis values". It is held for ratification and not registered.
  - The Evidence Bundle `-01` `join-basis` list is closed and is not edited.
  - A producer MUST NOT carry the value in a `composed/v1` block until a posted Bundle revision lists
    it.
  - The Python, Go and Rust `data/REGISTRY.md` mirrors are updated to match.
- New corpus `vectors/controller-binding-v0/` (fourteen cases over pairs of agreeing halves):
  - one valid binding per claim type;
  - `credential-method-unimplemented`, `credential-forged`, `revoked-after-the-pair` and
    `revocation-by-other-key`, which still apply;
  - `expired`, `revoked`, `one-key-signed`, `same-key-halves`, `other-keys`, `unknown-method` and
    `delegator-not-bound`.

  `python/scripts/generate_controller_binding_v0_vectors.py` regenerates it, and
  `python/tests/test_controller_binding_v0_vectors.py` checks it. Existing vector bytes are
  unchanged.
- Changed released files: `spec/interop-profile-v0.md`, `spec/REGISTRY.md`,
  `python/agent_action_capsule/data/REGISTRY.md`, `go/registries/data/REGISTRY.md`,
  `rust/agent-action-capsule/data/REGISTRY.md`, `vectors/README.md`, `vectors/manifest.json`,
  `vectors/SHA256SUMS` and `python/scripts/generate_all_vectors.py`.
- Personal-Agent History Profile v0, Outcome level (`spec/personal-agent-history-outcome-v0.md`,
  new open points PO-1 to PO-8), informational. It is the level PA-9 named, with its own definition
  `personal_history_outcome/1`.
  - Each outcome claim names one source of four: the holder's own record, the other party's half,
    a native object read through an adapter declaration, or a judge's verdict given after the
    holder's consent. A verifier checks each claim against its source and shows the claims side by
    side, never combined.
  - Five shared predicates (`completed`, `delivered`, `paid`, `disputed`, `cancelled`) are one
    table, `outcome_predicates/1`, with digest
    `b5c7fe64bd1b4978aeef89cbc3bd9ecc23c2a57a48202a3d8d29e713ef4abfdc`. Every definition carries
    it. The table says which sources and adapter predicates count for each predicate. Evidence
    answers only its own question: payment evidence never establishes delivery.
  - `disputed` rests only on an IP §11.2 `disputes` statement, never on an outcome claim. Its EL
    link-type registration is still proposed for the Evidence Layer -01 (PO-4).
  - A deal's terms are committed as `sha256-jcs-nonce256`. The opening travels in the History or a
    bundle, never in an envelope.
  - The definition carries `coverage_declaration`, so the three coverage kinds of IP §6.7 become
    available to a History. `stream_interval` takes only the rule `all_records`.
  - A seller's and a buyer's History are two selection and requirement sets over this one level.
    Neither defines a figure across deals.
- Personal-Agent History Profile v0: the Status paragraph, §2, PA-9 and PA-15 now point to the
  Outcome level. No Basic level rule changes.
- New corpus `vectors/personal-history-outcome-v0/` (twenty-four cases, derived from the
  personal-history run and re-signed by the holder key):
  - one positive per source, and a `not_evaluable` delivery beside a `met` payment requirement;
  - the deal commitment unopened and wrongly opened;
  - a mutant for every level property that can be `FAIL`, except `native_check`.

  Its native object is the x402 adapter corpus's `positive` case, with the lookup stating `final`,
  so it holds under the released x402 adapter text and its pending revision.
  `python/scripts/generate_personal_history_outcome_v0_vectors.py` regenerates it, and
  `python/tests/test_personal_history_outcome_v0_vectors.py` checks it. Existing vector bytes are
  unchanged, the Basic level corpus included.
- Changed released files: `spec/personal-agent-history-profile-v0.md`, `vectors/README.md`,
  `vectors/manifest.json`, `vectors/SHA256SUMS` and `python/scripts/generate_all_vectors.py`.

## 0.10.0 — 2026-10-17

Tags: `go/v0.10.0`, `python/v0.10.0`, `ts/v0.3.0`, `crates/agent-action-capsule-v0.3.0`.

- **Breaking**, Python: `agent_action_capsule.emit` (the module and the root `emit` export) and
  `agent_action_capsule.integrations` (`crewai`, `langchain`) are removed, with the `langchain`
  and `crewai` extras. They were deprecated in 0.9.0 (#287). Use capsule-emit 0.11.0 or later:
  `capsule_emit.builder.build_capsule` is the former `emit()`, unchanged, and `capsule_emit.adapters.crewai`
  and `capsule_emit.adapters.langchain` replace the integrations (#281). `Capsule.seal()`,
  `build_disclosure_envelope` and the version constants in `agent_action_capsule.versions` stay.
- **Breaking**, Go: the `go/emitter` package is removed. It moved unchanged to capsule-viewer
  (`github.com/action-state-group/capsule-viewer/go/emitter`, from `go/v0.1.0`), which renders
  the page and keeps the Go/TypeScript byte-parity goldens (#281). Its presentation-fragment
  decoder and wording-pack check went with it, so Go has no twin of `presentation-fragment.ts`
  any more. `go/presentation` and the Evidence Bundle fragment codec (`bundle.EncodeFragment`,
  `bundle.DecodeFragment`, now checked against the shared fragment vectors in `go/bundle`) stay.
- **Breaking**, TypeScript: `emitter.ts` and `presentation-builder.ts` are removed, along with
  their root-entry exports (`emitEvidenceGraphHtml`, `emitStaticEvidenceGraphHtml`,
  `escapeJsonForHtmlScript`, `cspHashSourceFromHex`, `buildPresentation`, `availablePackagings`,
  `offlineHtmlFromFragment`, `buildFragmentViewerHtml`, `checkWordingPack`, the
  `PresentationBuildError` family and their constants and types) and `dist/emitter-shell.html`.
  They moved to `@action-state-group/capsule-viewer` 0.1.0, which imports AAC by package name
  (#281). The presentation contract,
  `presentation-fragment.ts`, `presentation-mount.ts`, the registry and the browser IIFE stay.
- Settlement, all four languages: a `fee_asset_differs` finding names the leg or legs whose fee is
  in another asset than its amount: the payer-observed leg for `routing_fee`, the payee-observed
  leg for `receive_fee`, payer first. It always named the payee leg, so a consumer had to repeat
  the pair selection to find the leg at fault. The code and the `unjoined` state are unchanged; a
  consumer reading `records` sees the payer leg where only the routing fee differs. New vectors
  `neg-ln-receive-fee-asset-differs`, `neg-ln-routing-fee-asset-differs` and
  `neg-ln-both-fee-assets-differ` in `vectors/settlement/`. This retires capsule-cli's own
  mapping (the known limitation in capsule-cli#233; #281).

- x402 adapter declaration v0 (`spec/adapters/x402-v0.md`), informational. It declares the five
  foreign-object items for an x402 v2 `exact`/`eip3009` payment. The `PaymentPayload` is
  payer-signed, and its native check is EIP-712 recovery with the domain taken from the relying
  party's policy. The `SettlementResponse` is unsigned: possession and transport-level provenance
  only, with settlement checked by a recorded transaction lookup. The payee receipt is declared for
  payload version 1 and both open version 2 proposals. New vectors in `vectors/adapters/x402/`:
  `positive` and `native-check-fails`, constructed (not recorded) and signed with a published
  development key; `python/scripts/generate_adapter_x402_vectors.py` regenerates them.
- Evidence Result v0 `coverage_report` (`spec/evidence-result-v0.md` §7.1, PROPOSED). An optional
  top-level member that reports, per requirement, which evidence exists, what is missing and which
  source would close each gap. A Result without it is unchanged and still valid, and coverage is never
  a verdict. New vectors in `vectors/evidence-result/`: `pos-example-org-coverage-result` and seven
  `neg-coverage-*` negatives. The TypeScript mirror (`validateEvidenceResult`) admits the member and
  does not check it.

- personal-history-basic-v0 vectors: `vectors/personal-history-basic-v0/` publishes the Basic level
  acceptance run of `spec/personal-agent-history-profile-v0.md` §6.4 (PA-11) as 12 cases: one
  History of three selected deals, the nine mutants of the §6.4 table, a second reading of the
  other-anchor mutant, and a refusal to a requester other than the recipient. The positive run is
  an IP responder's own octets (evidencebook `Book.Respond` at
  `43f3cb1b955d647bc92cb4da0d823973d1981cad`, reproduced by the corpus's `producer/main.go`);
  `python/scripts/generate_personal_history_basic_v0_vectors.py` builds the cases from it. The
  interop profile reference verifier gives every case's stated envelope statuses, and every
  accepted envelope maps to row 4, `UNKNOWN`/`not_evaluable`.
- Evidence Result v0 extension slot (`spec/evidence-result-v0.md` §8a). The document and each claim
  admit members named `x-...` (`patternProperties` `^x-` in `schemas/evidence-result-v0.json`).
  Verifiers ignore them, and an `x-` member never changes a claim's meaning or verdict. Every other
  member stays closed. The change is additive: every existing vector gets the same result. The
  TypeScript mirror (`validateEvidenceResult`) admits `x-` members at the top level. New vectors in
  `vectors/evidence-result/`: `pos-example-org-extended-result`, `neg-unprefixed-document-member`,
  `neg-unprefixed-claim-member`, plus a judging producer's output before
  (`neg-judge-producer-unprefixed-result`) and after (`pos-judge-producer-x-judge-result`) its
  members are renamed into the slot.

## 0.9.1 — 2026-10-16

Tags: `go/v0.9.1`, `python/v0.9.1`, `ts/v0.2.1`, `crates/agent-action-capsule-v0.2.1`.

- Settlement, all four languages: the `wrapped_resigned` check reads an SD-JWT as the
  issuer-signed JWS before the first `~`. It stripped only trailing `~`, so an SD-JWT with a
  disclosure (`JWT~disclosure~`) re-signed with the wrapping leg's key was not reported. New
  vectors `neg-wrapped-sd-jwt-resigned-with-disclosure` and
  `neg-wrapped-sd-jwt-resigned-no-disclosure` pin both forms (#280).

- TypeScript: `verifyBundle(bundle, { strict: true, requireSignature, witnessDirectory })` is
  the Python strict mode, and its result's `strict` member carries `verdict`, `claims`, per-record
  and per-receipt results (#280). It passes every case in `vectors/bundle/strict/`. It checks
  `cll` and `scrapi` receipts with a COSE Receipt verifier (tag-18 COSE_Sign1 with a detached
  payload, `vds` 1, EdDSA under an Ed25519 key or ES256 under a P-256 key, RFC 9162 inclusion)
  and `rekor` entries with WebCrypto, so the browser entries keep working. A Rekor key must be
  ECDSA P-256, and `integratedTime` and `logIndex` must be JSON integers. Every base64 field a
  receipt check reads is canonical padded base64, and a receipt check that cannot run is
  `withheld`, never `fail`; a key of the wrong type, including one WebCrypto cannot import, is
  `fail`. A directory `public_keys` entry counts only when it holds an Ed25519 key or an ECDSA
  P-256 key with its point on the curve, checked without WebCrypto. Without the Node-only CLL checkpoint verifier the `checkpoint` claim is `withheld`
  (`checkpoint_verifier_unavailable`); without Ed25519 strict mode throws
  `Ed25519UnavailableError` rather than return a verdict. The plain verifier is
  unchanged. `verifyRecordSignature` grades one record's producer signature (`jcs`, or `jcs-n`
  declared or implied). The new `@action-state-group/agent-action-capsule/witness` entry (also
  on the root entry) exports the receipt checks for reuse: `verifyCoseReceipt` (receipt, leaf
  bytes, public key), `verifyReceipt`, `verifyRekorReceipt`, `verifyScrapiReceipt`, and the
  directory and key helpers `witnessRowFor` and `witnessRowKeys`.

- Go: `bundle.VerifyStrict(value, StrictOptions{RequireSignature, WitnessDirectory})` is the
  strict `verify_bundle`, with `KindOK`, ordered `Claims`, `Records`, `Witnesses`,
  `WitnessReceipts`, `SignedCheckpoint`, `SignerMatchesCheckpoint` and `Verdict`; it passes every
  case in `vectors/bundle/strict/` (#280). `envelope.VerifyRecordSignature` grades one record's
  signature. The new package `witness` holds the witness directory (`ParseDirectory`, `RowFor`,
  `Row.Keys`), `BindingOf`, `EndpointOf`, `ParseSignedCheckpoint`, `CheckpointDigest`, a COSE
  Receipt check over any leaf (`VerifyCOSEReceipt`), the Rekor check (`VerifyRekorEntry`), the
  per-receipt `VerifyReceipt` and `VerifyReceipts`. The new package `settlement` holds `Verify`,
  which passes every case in `vectors/settlement/`. `VerifyBundle` is unchanged, and
  `veraison/go-cose` becomes a direct dependency.

- Rust: `agent-action-capsule` ports both (#280). With the new `strict` feature,
  `bundle::verify_bundle_strict(&bundle, &StrictOptions { require_signature, witness_directory })`
  returns a `StrictVerificationResult` with `verdict()`, the claims in report order, per-record
  and per-receipt results, and the plain `VerificationResult` unchanged as `base`; the `witness`
  module holds the `cll`, `rekor` and `scrapi` receipt checks, using `scitt-cose-receipt` for RFC
  9162 receipts and `p256` for Rekor's Signed Entry Timestamp. `envelope::verify_record_signature`
  grades one record's signature and `canonical::normalize` is the vintage `jcs-n` normalization.
  The new `settlement` feature adds `settlement::verify_settlements`, which compares amounts exactly
  as decimal digit strings. Every case in `vectors/bundle/strict/` and `vectors/settlement/`
  passes. `verify_bundle`, `verify_bundle_strict`, `verify_record_signature` and
  `verify_settlements` refuse a caller-built `Value` nested deeper than 128 levels (the decoder's
  limit) before any recursive work, so deep input cannot overflow the stack: the Bundle is
  `bundle_malformed` on every claim, the record `invalid`, the leg `capsule_invalid`.
- interop-profile-v0 vectors and reference verifier: a row 7 requirement with no content
  evaluator is reported `UNKNOWN`, sufficiency `UNKNOWN`, verdict `not_evaluable`, as §11.3.7
  requires, instead of three `null`s. The verifier does the same when no `content_evaluator` is
  supplied or it gives no result. The profile text is unchanged.
- interop-profile-v0 vectors: the corpus grows from 49 to 53 cases (§6.4). They are a
  requester-signed absence record, one signed over the refusal's signing input instead of the
  absence record's, and one each with `key_id` or `sig` alone. The MCP results and manifest
  result carry `resultType` `complete`, and the MCP calls carry `_meta`, as MCP 2026-07-28
  requires.

## 0.9.0 — 2026-10-16

Tags: `go/v0.9.0`, `python/v0.9.0`, `ts/v0.2.0`, `crates/agent-action-capsule-v0.2.0`.

- Python: `emit()` (`agent_action_capsule.emit.emit`, exported from the root as
  `agent_action_capsule.emit`) and the emit-tier adapters in `agent_action_capsule.integrations`
  (`LangChainCapsuleEmitter`, `CrewAICapsuleEmitter`, `emit_tool`, with the `langchain` and `crewai`
  extras) are deprecated (#281). Producing Capsules belongs to capsule-emit: use `capsule_emit.seal`
  in place of `emit()`, and capsule-emit's adapters
  (`capsule_emit.adapters.langchain.LangChainCapsuleEmitter`,
  `capsule_emit.adapters.crewai.CrewAICapsuleEmitter`, whose `wrap()` replaces `emit_tool`) in place
  of the integrations. Both keep working in this release: calling `emit()` raises a
  `DeprecationWarning` naming `capsule_emit.seal`, and importing the integrations or constructing an
  emitter raises one naming capsule-emit's adapters. They, and the `langchain` and `crewai` extras,
  are removed in the next minor release. The version constants (`DEFAULT_SPEC_VERSION`,
  `DEFAULT_FORMAT_VERSION`, `ACCEPTED_SPEC_VERSIONS`, `SPEC_VERSION`, `FORMAT_VERSION`) now live in
  `agent_action_capsule.versions`; the root exports and `agent_action_capsule.emit`'s re-exports
  keep working with no warning. `Capsule.seal()` stays this package's public sealing boundary, and
  `build_disclosure_envelope` stays, both unchanged. AAC's tests are now verifier-only: they seal
  test data with `Capsule.seal()`, and the emitter-behaviour tests move to capsule-emit.
- Python: `verify_bundle(bundle, strict=True, require_signature=..., witness_directory=...)`
  adds the checks capsule-emit ran on top of `verify_bundle`, so verification of Evidence Bundles
  lives in one place (#280). Strict mode checks each record's producer signature (vintage `jcs-n`
  records included), reads the checkpoint only from its signed COSE form, and refuses a plain
  VALID without one. It also reads producer-selected Bundles, reports the `disclosures` overlay as
  one claim, and checks witness receipts (`cll`, `rekor`, `scrapi`) in `checkpoint.witnesses`
  under a supplied witness directory, trusting none by default. The result carries `verdict`,
  `claims`, per-record results and per-receipt results. The plain verifier is unchanged.
  `producer_envelope.verify_record_signature` grades one record's signature, and
  `agent_action_capsule.witness` holds the receipt checks. `completeness.selection` and
  `checkpoint.witnesses` are not defined by the Bundle draft, so strict mode reads them as
  verifier extensions. New vectors: `vectors/bundle/strict/`.
- Python: `agent_action_capsule.settlement.verify_settlements` derives settlement states from
  both parties' leg records (`draft-mih-agent-settlement-records-00`), as capsule-emit did, and
  passes every case in `vectors/settlement/` (#280). Building and sealing legs stays with
  producers.
- CI: the Python job installs the released `checkpointed-local-log` (0.6) instead of a pinned
  commit, since strict mode needs its COSE checkpoint verifier.
- Python: `evidence_request.encode_cll_inclusion_proof(leaf, path)` and
  `encode_cll_consistency_proof(old_size, new_size, old_peaks, paths, new_peaks)` write the
  `cll-inclusion-proof` and `cll-consistency-proof` octets (`spec/interop-profile-v0.md` §6.2.1)
  for proofs a log has computed, as Go's `EncodeCLLInclusionProof` / `EncodeCLLConsistencyProof`
  and Rust's `encode_inclusion_proof` / `encode_consistency_proof` do. A Python responder serving a
  Checkpointed Local Log can now send the material `check_cll_material` reads. The consistency
  encoder computes the right peaks itself and refuses paths that do not reach the new peaks, as
  Rust's does. New corpus `vectors/cll-material/` (184 cases, including the §10.1 worked example's
  two proofs) gives each encoder's inputs and the exact octets; Python, Go and Rust check their
  encoders against it.

## 0.8.1 — 2026-10-15

Tag: `python/v0.8.1`.

- Python: `agent_action_capsule.evidence_request.sign_envelope` builds and signs the artifact
  response in the interop profile's form (`spec/interop-profile-v0.md` §6.2, `PROFILE =
  "evidence-interop/0"`): `Envelope.signing_body()` is JCS over the signed members, and
  `Envelope.encode("json" | "cbor")` writes the reply, byte strings as unpadded base64url in JSON
  and as CBOR byte strings in core deterministic CBOR (a new encoder beside the profile's CBOR
  decoder). -00 fixes no envelope members (§4.1), so until now a Python responder had no artifact
  response to send. Tests compare it byte for byte with the generator of
  `vectors/interop-profile-v0/`, and `scripts/evidence-request-interlock.sh` gains a step where
  Python and Go build identical envelopes in both bindings and Go verifies Python's (#271). Rust
  joined that step when `evidence-request` 0.2.0 adopted the profile's envelope (#273, #270).
  `sign_envelope` refuses, before signing, any envelope the profile does not allow: a subject or
  derivation no request could carry, an empty artifact, or an `issued_at` or time `freshness`
  outside the §5.2 form.
- Python: a requester can now read and verify the interop profile's artifact envelope (#272).
  `evidence_request.parse_reply(octets, binding)` reads a reply, an `Envelope` or a `Refusal`,
  in either binding, as the inverse of `Envelope.encode`. `Envelope.verify()` checks the strict
  Ed25519 signature by `responder`, the artifact digest and each verification item's digest;
  `Envelope.verify_for(request_bytes, responder)` also binds the profile, the pinned responder key
  and the request as sent. `check_cll_material(envelope, trust)` reports `anchor_inclusion` for
  the Checkpointed Local Log material (§6.2.1, steps 1 to 14), and `verify_cll_inclusion` and
  `verify_cll_consistency` check one proof against given peaks, as Go's `VerifyCLLInclusion` and
  `VerifyCLLConsistency` do. They reuse the profile verifier's MMR-02 code, so they need no
  `checkpointed-local-log`. Every envelope reply in `vectors/interop-profile-v0/` gets the
  statuses the corpus states. Like Go and Rust, `parse_reply` refuses a present but empty
  `verification`. The shared MMR path check now refuses a path that climbs past height 52, so a
  long proof no longer raises `OverflowError` here or in the profile reference verifier. In
  `scripts/evidence-request-interlock.sh`, Python, Go and Rust each verify all three languages'
  envelopes, and a new step checks the worked example's CLL material: Python, Go and Rust each
  sign it in an envelope, byte-identical, and each accepts every producer's, rejects a signed
  envelope whose inclusion or consistency proof is altered in a path node for that proof, and
  rejects material altered after signing for its digest. Rust uses `evidence-request`'s
  `check_anchor_inclusion` (feature `cll`); Go's adapter is given the checkpoint's peaks (#278).
- Evidence Layer (`draft-mih-agent-evidence-layer-00`): a padding record carries its random value
  in the member `store_nonce`, 32 bytes as 64 lowercase hex, as evidencebook and capsule-cli
  already write it. `vectors/evidence-layer/padding/` adds conformance cases for the record, and
  their generator runs in the full regeneration check. No library code changes (#277).
- Go: `evidencerequest.ParseReply` refuses an envelope whose `verification` is present and empty.
  The signer would have covered the empty array, but `SigningBody` omits it, so such an envelope
  verified under a signature over different members (#273).
- Python: the interop profile's time check no longer accepts seconds above 60
  (`2026-10-15T00:00:99Z`); it used to clamp them to 59.

## 0.8.0 — 2026-10-15

Tags: `go/v0.8.0`, `python/v0.8.0`, `crates/evidence-request-v0.1.0`, `crates/evidence-request-v0.2.0`.

- Evidence Request (`draft-mih-agent-evidence-request-00`): every implementation now lives in
  this repository next to the draft and its vectors, and passes `vectors/evidence-request/`
  (124 cases) (#262).
  - Python: `agent_action_capsule.evidence_request` implements -00: the six subject forms,
    `coverage` with exactly one of `expected_pin` or `min_freshness` (a malformed member is
    `request_malformed` before the both-or-neither check, A4), exact resolution only, the eight
    registered refusal reasons, the request digest over the bytes as received in the JSON and
    core-deterministic CBOR bindings, and signed refusals. The responder `answer()` runs over
    a caller's `EvidenceStore`. This replaces the pre-00 responder moved from capsule-emit in
    #244 (its `chain_segment` subject and `subject.kind` shape are gone); that module was never
    released. The module and its tests are Apache-2.0 (SPDX header on each file); the package
    declares `BSD-3-Clause AND Apache-2.0` and ships both licence files (#244, #266).
  - Rust: the crate `evidence-request` 0.1.0 (lib `evidence_request`), moved here with its
    history from capsule-emit, where it was `capsule-emit-evidence-request` through 0.0.4. The
    default `answer` feature adds the artifact answer path and witness receipts over
    checkpointed-local-log; without it the crate is the protocol core with no
    checkpointed-local-log dependency (#264, #265).
  - Go: the package `go/evidencerequest`, the protocol logic extracted from evidencebook
    (request parsing and validation, encodings and digests, resolution rules, reply parsing,
    refusal signing and verification) (#267).
  - `scripts/evidence-request-interlock.sh`, run in CI: Python, Go and Rust classify every
    request vector identically, sign byte-identical refusals and verify each other's (#268).
  - `LICENSING.md` section 3 lists the Apache-2.0 paths.
- Registry conformance, a producer-side check: `agent_action_capsule.registry_conformance`
  (also `python -m agent_action_capsule.registry_conformance FILE...`, exit 1 on a
  non-conformant value) and Go `registries.LoadAxes` / `CheckCapsule`. It classifies every
  registry-governed Capsule field as `registered`, `legacy_alias` (§6), `cross_axis` (registered
  on a different registry), `private` (`x-` domain) or `unregistered`, with the sets parsed from
  `spec/REGISTRY.md`. It is not verification: `verify()` still never rejects an unregistered
  value. No registered set changes. Vectors: `vectors/registry-conformance/` (26 sealed
  Capsules).
- Spec: `spec/personal-agent-history-profile-v0.md`, the Personal-Agent History Profile v0, an
  Informational host profile written against `spec/interop-profile-v0.md` and changing neither it
  nor any draft. It defines the Basic level: a holder's selection of their own deals for one
  recipient, as an IP §6.5 recipient-specific derivation (`personal_history_basic/1`, identified
  by its definition digest). It fixes:
  - the definition document's members, including the signed selection, the recipient and the
    declared field set;
  - two record kinds (`step_completed`, `step_failed`) and nothing else per record beyond its
    times;
  - the artifact form of each deal's answer;
  - one holder key and one anchor per History;
  - seven History properties in IP's status vocabulary, and the acceptance rule
    (`anchor_inclusion` is `NOT_CHECKED` for a derivation in IP v0, so the §8 mapping gives
    `not_evaluable`);
  - deals and records as separate units, with outcomes stated as not established;
  - lifecycle statements by their own `exchange` request, and a one-file History container.
- Vectors: `vectors/interop-profile-v0/` holds 49 conformance cases for
  `spec/interop-profile-v0.md`, generated deterministically by
  `python/scripts/generate_interop_profile_v0_vectors.py`. The cases cover:
  - the §10.1 exchange and caller invariance;
  - tampered, misbound, forged, declined, missing and unsupported-version responses, and each
    required envelope property failing on its own;
  - a carried foreign object failing its native check;
  - the backdated acceptance (§11.1.9 A to G);
  - the non-issuer supersession (§11.2.7 A to I);
  - carriage over the native stream, A2A and MCP (§11.4.8).

  Each case pins its trust policy (test keys only), verification policy, contract version and
  evaluation time. `python/tests/test_interop_profile_v0_vectors.py` derives every status from
  the inputs with code separate from the generator. It also asserts that no case yields `met` or
  `not_met` unless sufficiency is `SATISFIED`. §11.5 now points to the corpus, and open points
  P-54 to P-57 are added.
- Python: `agent_action_capsule.interop_profile` is a reference verifier for
  `spec/interop-profile-v0.md`. Its input is the requester's retained request octets, the
  replies, a trust policy, a verification policy, an evaluation time and the contract version.
  It reports:
  - every §7.2 property of each reply as `PASS`, `FAIL`, `NOT_PRESENT`, `NOT_CHECKED` or
    `INCONCLUSIVE`, with the method used, including the §6.2.1 Checkpointed Local Log
    `anchor_inclusion` procedure;
  - `caller_invariance` across every envelope held, and `native_check` of a carried JWS;
  - the §8.1 row for each requirement evaluated, with the claim's `evidence[]` and `proofs[]`.
    It also gives the row's status, sufficiency and verdict, except under row 7. There the
    contract judges the Artifact's content, which the profile does not define, so the result
    comes from an evaluator the caller supplies, or is left empty as the vectors leave it;
  - the acceptance properties and finding (§11.1). Acceptance records are read as JSON. Cited
    authority is labelled `agent_origin_assertion` and is not otherwise checked;
  - the lifecycle properties and findings, with what a verifier shows (§11.2). Links in an
    Evidence Layer record header are not evaluated;
  - reply classification over A2A and MCP, and the manifest properties (§11.4).

  It does not raise on malformed or hostile input; it reports it. It works offline and reads no
  clock. Online checks are `NOT_CHECKED` unless the caller supplies
  a resolver. Trust is checked as of each object's own time or as of the evaluation time, never
  "now". It needs `cryptography` for Ed25519, and nothing from outside this repository.
  `python/tests/test_interop_profile_verifier.py` runs it on all 49 cases and matches every
  expected value. It also checks the §10, §10.1 and §11.4 worked examples and each step of
  §6.2.1.
- Cross-language parity hardening. Each change aligns the four verifiers on the stricter
  behaviour one of them already had, and new shared vectors pin it:
  - TypeScript: a JSON member named `__proto__` is kept as an ordinary member, so it stays
    inside `capsule_id` (it previously set the object's prototype and dropped out of the
    canonical form, letting its content change undetected). Disclosure names `constructor` and
    `__proto__` are ineligible fields rather than prototype lookups.
  - Evidence Bundle graph closure visits each record once and stops when no new record is
    reached, in Go, Python, Rust and TypeScript, so its work is bounded by the records supplied
    rather than by the declared `closure_depth`; a dangling target is reported once.
  - TypeScript `decodeFragment` keeps a non-integer number's spelling, so `"closure_depth": 2.0`
    fails as in Go, Python and Rust; it still keeps the last of a repeated name, like them.
  - Producer Envelope protected headers: Python and TypeScript require integer labels, each
    once, and an integer `alg`; TypeScript checks `alg`, content type and `kid` before the label
    count, as Go and Python do. The TypeScript verifier no longer depends on `cborg`.
  - Check 9 (`provenance_mode`) in TypeScript; `provenance_mode` and
    `self_reported_reasoning` must be objects and `domain`/`provenance` strings in Go, Rust and
    TypeScript, as in Python.
  - TypeScript Disclosure Envelopes without a `capsule` member fail instead of verifying the
    envelope itself; Python requires a lowercase-hex committed digest (DE-2).
  - Go `DecodeCapsuleJSON` and `bundle.DecodeFragment` reject invalid UTF-8 and unpaired
    surrogate escapes, and `DecodeCapsuleJSON` rejects trailing data. Python Bundle integers are
    bounded to ±(2^53 − 1). Go, Python and TypeScript refuse base64url with non-zero trailing
    bits, as Rust does. Go reports withheld disclosures in a fixed order.
  - Vectors (`python/scripts/generate_parity_hardening_vectors.py`): five `capsule/` cases, six
    `producer-envelope/` cases, two `disclosure-envelope/` cases and two `bundle/` closure-depth
    cases. Released cases are unchanged.
- TypeScript evidence graph: `provenanceMode` is read from the `provenance_mode` block's `mode`,
  not from a string-valued member.
- Rust: new crate `agent-action-capsule` (`rust/agent-action-capsule/`), the
  Rust reference verifier: canonicalization and `capsule_id`, Class 1
  verification with checks 1-9 and the store checks, the profile registries,
  Producer Envelopes, and Evidence Bundle v2 behind the `bundle` feature. It
  runs the capsule, provenance-mode, producer-envelope and bundle corpora, and
  the interlock now seals and verifies in Rust as well. It replaces the
  unpublished `aac-bundle` crate (`rust/bundle/`). Released from
  `crates/agent-action-capsule-v*` tags through Release · Prepare.
- Interlock: the injected canonicalization divergence is now checked per
  consumer. Each of Python, Go, TypeScript and Rust must reject it as a
  `capsule_id_mismatch`; previously the script stopped at Python's rejection.

## 0.7.1 — 2026-10-14

Tags: `python/v0.7.1`, `ts/v0.1.1`, `crates/agent-action-capsule-v0.1.0`.

- Release: Python and TypeScript releases are now a merged version bump. Run
  **Release · Prepare** with the package and `patch`, `minor` or `major`; merging the
  pull request it links tags `python/v*` or `ts/v*` and publishes. TypeScript now
  publishes from a `ts/v*` tag through the `npm` environment instead of a manual run on
  `main`. See `RELEASING.md`.
- Release: Python releases are now tagged `python/v<version>`, matching the
  `go/v*`, `ts/v*` and `vectors/v*` tags of the other artifacts. The PyPI version
  is unchanged (`0.8.0`, not `python/0.8.0`). Releases up to 0.7.0 keep their bare
  `v<version>` tags.
- composed/v1 (`draft-mih-zhang-agent-disclosure-bundle-01`): an artifact member may carry
  `response`, the responder's signed response as received with the artifact bytes removed. A
  verifier requires its `request_digest` to equal the member's and its `artifact_digest` the
  member's digest (either mismatch fails the block). Its signature is checked under the
  deployment profile, as a refusal's is, and otherwise reported `signature_unverified`. It is
  outside the composed digest. Go: `Options.ResponseSignature` and
  `ComposedMemberResult.ResponseSignature`. TypeScript mirrors the check without a signature
  profile. Vectors: `artifact-response-bound` and `artifact-response-other-request`, and every
  composed/v1 case now states the block's expected `status`.
- Spec: `spec/interop-profile-v0.md`, the Minimum Evidence Interoperability Profile v0
  (`evidence-interop/0`). It is an Informational, pre-Internet-Draft profile that pins
  `draft-mih-agent-evidence-request-00` and its conformance vectors, the Disclosure Envelope
  digest rule, the settlement-records as-transmitted rule, and Evidence Result v0. It changes no
  draft. It fixes:
  - profile versions and unsupported-version behaviour;
  - one name table shared by the CBOR and JSON encodings;
  - canonical bytes, including the as-transmitted rule for foreign objects;
  - the signed response envelope that binds a request digest to the caller-invariant Artifact
    digest, responder and issuance time;
  - the refusal and absence-record shapes;
  - recipient-specific disclosures as definition-digest derivations with salted-digest
    commitments;
  - a five-value per-property verification status (`PASS`, `FAIL`, `NOT_PRESENT`,
    `NOT_CHECKED`, `INCONCLUSIVE`);
  - the mapping from outcome to status to Evidence Result;
  - the refusal registry as the only error codes, kept apart from transport errors.

  It includes a worked example with reproducible digests and Ed25519 signatures. The acceptance
  record, lifecycle links, Evidence Contract prose, carriage and vectors are placeholder
  headings for later revisions.
- Spec: `spec/interop-profile-v0.md` registers its first verification-material kinds:
  `cll-checkpoint`, `cll-inclusion-proof` and `cll-consistency-proof`, for a Checkpointed Local
  Log. They are pinned to the posted `draft-mih-scitt-checkpointed-local-log-01` and
  `draft-bryce-cose-receipts-mmr-profile-02`, each by the SHA-256 of its archive `.txt`. The new
  §6.2.1 gives their bytes and the step-by-step `anchor_inclusion` check. A `record` envelope can
  now reach `PASS` on every required property: §10.1 does so with real bytes, a computed
  seven-entry log, a signed checkpoint, and inclusion and consistency proofs. Open point P-13 is
  narrowed, and P-31 is added.

- Spec: `spec/interop-profile-v0.md` §11.1 now defines the acceptance record: one signed record
  type (`proposed`, then `accepted`, `declined` or `countered`) naming the contract version
  digest, a transaction reference and both parties, with an optional session scope. It also
  defines the proposer's signed acceptance receipt, and two normative forms of ordering evidence:
  a counterparty-signed receipt, and a transparency-service or witness receipt. Causal binding
  is informative. A verifier reports "accepted before action" only with one of those forms, and
  otherwise reports that the acceptance exists and execution cites it. An acknowledgment is a
  receipt, never an acceptance, and acceptance is never authority. The section adds the
  verification properties, five acceptance findings, and the backdated-acceptance case
  described as a future vector. It pins `draft-mih-agent-bilateral-attestation-02` and
  `draft-mih-agent-evidence-layer-00`.

- Spec: `spec/interop-profile-v0.md` §11.2 now defines lifecycle links. A correction or
  challenge is a new signed lifecycle statement naming the earlier record by digest, with one
  link of five tokens. `supersedes` and `rebuts` are the Evidence Layer's registered tokens, and
  contradiction is carried as `rebuts`. `amends`, `disputes` and `resolves` are the profile's own,
  proposed for registration in `draft-mih-agent-evidence-layer` -01, and are not edited into
  -00. Only the issuer of a record, the key that signed it, or a successor key that the trust
  policy names, may amend or supersede it. A non-issuer `supersedes` is reported
  `lifecycle_issuer` `FAIL` with the finding `lifecycle_not_issuer`, and changes nothing. Anyone
  may dispute or rebut, and neither changes the record. A `disputes` statement names a resolving
  process, and only that process's `resolves` statement, carrying the same process and an
  outcome, closes it. A `supersedes` link in an Evidence Layer record header follows the same
  issuer rule. A verifier always shows the historical claim beside the latest supported state,
  shows forks without choosing a branch, and shows every dispute and rebuttal. The section adds the verification properties, four
  lifecycle findings, and the non-issuer supersession described as a future vector.

- Spec: `spec/interop-profile-v0.md` §11.4 now carries the exchange over A2A and MCP as two
  more adapters of the same request, beside the native `evidence-request/1` stream. Every
  carriage moves the request and reply octets unchanged, so the same request octets give the
  same request digest and the same canonical Artifact on all three. A2A: an Agent Card extension
  whose URI is the draft's Datatracker URL, one `raw` part for the request, and one reply
  Artifact in a completed task. MCP: the tools `evidence_manifest` and `evidence_request`, with
  the octets in base64url and the reply in `structuredContent`. A2A task states, MCP errors and
  `TASK_STATE_REJECTED` are never refusals. The section fixes one manifest, served unchanged on
  every carriage and to every caller, and states what discovery must not reveal: no counts,
  sizes, evidence digests, activity times, parties or conduct summaries. It names a request on
  the `exchange` subject an "exchange inquiry", adds the discovery properties `manifest_form`
  and `manifest_consistency`, and describes the cross-carriage invariance case as a future
  vector. It pins A2A v1.0.1 and MCP 2026-07-28.

- Spec: `spec/interop-profile-v0.md` §11.3 now describes the Evidence Contract v0 schema, pinned
  by commit and file SHA-256. It covers every member and allowed value, with its type and
  presence: the root (`id`, `version`, `requirements` and four optional objects), the seven
  requirement profiles and the nine shapes they take, evidence requirements (accepted epistemic
  types, sources, independence, minimum assurance, freshness, coverage), and the native, abstract
  and stub members. It describes the schema and does not extend it. It also says how a contract
  feeds the profile: the acceptance record's `contract_digest` covers the whole contract object,
  `contract_ref` is built and compared and never split, each requirement gives one claim, and a
  requirement the verifier cannot apply is `UNKNOWN`. Requirement ids must be unique within a
  contract version. Open points P-46 to P-53 list what the schema does not say, among them
  whether evidence is needed before the action, which the schema has no member for.

- TypeScript: verification works without WebCrypto. `crypto.subtle` exists only in a secure
  context, so a report in a non-secure or opaque origin (some apps' attachment viewers, an http:
  or data: page) could not hash, and every digest, membership and range check failed on a valid
  bundle. `sha256Hex` now uses a plain
  SHA-256 (`src/sha256.ts`, FIPS 180-4 examples and node:crypto cross-checks in
  `test/sha256.test.ts`) when SubtleCrypto is absent, and `@action-state-group/cll` 0.2.1 does the
  same for MMR proofs: the built browser runtime, run with no `crypto` global, passes the same ten
  checks on a fixture as with WebCrypto (`test/no-webcrypto-iife.test.ts`). New:
  `digestCapability()` ("webcrypto" | "fallback" | "none"), `probeEd25519()` and
  `ed25519Available()`.
- TypeScript: a runtime with no SHA-256 at all (only reachable with the fallback switched off by
  `setSha256FallbackForTesting(false)`) is never reported as a failed verification:
  `verifyBundle` and `buildVerifiedBundleContext` throw `Sha256UnavailableError`, and
  `renderEvidenceGraph` draws the "unable to verify in this viewer" state
  (`renderUnableToVerify`, `data-verify="unable"`) with `options.verifyCommand` when given.
- TypeScript: without Ed25519 (no SubtleCrypto, or one that rejects Ed25519 as not supported), a
  countersign/v1 entry is stamped `{ kind: "unverified", reason: "no-ed25519" }`, "not checked in
  this viewer", instead of "invalid". The `unverified` stamp gains `reason` (`"type"` for a type
  this viewer does not implement, as before).
- TypeScript: without Ed25519 a record's Producer Envelope is not checked: its signer is a stated
  key_id with `keyNotChecked: true`, the ignored-link reasons say this viewer cannot check it, and
  a close claim's state is shown as asserted (`derivation: "producer-asserted"`) instead of being
  recomputed from links it cannot check. Before, the claim was failed for a state mismatch.
- Go: `go/presentation`, the presentation resolver of `spec/presentation-contract-v0.md` in Go
  (manifest parsing and the registry's structural rules, the section 4.2 descriptor over a bundle
  the Go verifier checked, the section 3.2 ABI refusal and its exact wording, the section 4.3
  match and tiers, the section 4.5 static ambiguity test, and the six built-in page manifests and
  the composition section manifest embedded byte for byte), so a Go command-line tool can list
  and resolve presentations without its own copy. New shared vectors,
  `vectors/presentation-resolution/` (the 1,536-case table, 53 registration and refusal cases,
  377 descriptor cases over real bundles), are generated by the TypeScript registry and run by
  both the TypeScript and the Go test suites.
- Registry §3 (`effect.type`): four values held for ratification, not yet registered:
  `make_offer`, `accept_agreement`, `cancel_commitment` and `sign_document`, each defined as the
  effect an agent's action commits for the party it acts for, with the meaning of
  `request_digest`, `response_digest` and a `confirmed` status. They are listed as provisional
  and the registry loaders do not read them as registered; a verifier treats them as
  unregistered values (informational, never a rejection) until the Internet-Draft carries them.
- TypeScript: `VerifiedBundleContext` (`buildVerifiedBundleContext`) verifies a bundle once and is
  what every builder reads. `buildReportRows`, `buildResultRoot`, `isResultRoot`,
  `buildEvidenceGraph` and `renderEvidenceGraph` take a context (new overload; the `(bundle)`
  form still works and builds one); the 24 per-builder disclosure re-resolution sites are gone and
  a payload reaches a builder only when `verifyBundle` classified it `disclosure_match`.
  `renderEvidenceGraph` reads the countersigner list from the context when no third argument is
  passed. Rendered output is byte-identical for every fixture. Called directly, a builder no
  longer reads a record whose capsule_id does not recompute (it previously could).
- TypeScript: a `VerifiedBundleContext` is effectively immutable. It is built over the library's
  own copy of the bundle and its whole object graph (verification result, `resolvedDisclosures`,
  records and `recordIndex`, countersignatures and the countersigner list, extensions,
  completeness) is frozen; the two maps are read-only views. Code that tries to change any of it
  throws, and every later reader sees what the verifier produced. The caller's bundle and
  countersigner list are copied, not frozen. Payload objects a builder returns from the context
  are the frozen ones.
- `spec/presentation-contract-v0.md` + `schemas/presentation-manifest-v0.json`: the presentation
  contract (module interface, `aac.presentation-manifest/v0` manifests, resolution where an
  ambiguous match is a hard error, two trust classes, the chrome and text-binding rules,
  `sha256-jcs-nonce256`, `wording_sha256`, invariants, depth levels L0/L1/L2 mapped to the shell
  slots). The six built-in manifests express today's dispatch; `schemas/check_presentation_manifest_examples.py`
  proves no pair is ambiguous and that they resolve as today over 1,536 cases. Documents and
  schema only; no runtime change.
- Presentation contract amendments: a presentation ABI versioned on its own. Every manifest
  declares `presentation_api` (`aac.presentation-api/v0`) and `runtime_min`; `id` is the module
  id. A runtime refuses a module whose `presentation_api` it does not implement, or whose
  `runtime_min` it does not meet, and says so on the page in fixed words, never by a silent
  fallback. The verified bundle context MUST be effectively immutable. Invariant I4 now holds
  for every packaging target supported for a bundle, and an unsupported target MUST be reported.
  A module MUST NOT take wording or depth from a bundle-carried presentation setting. New
  negatives: a manifest with no `presentation_api`, a module with an unsupported one (refused at
  resolution), and a declarative module naming a hint as its wording source.

- TypeScript: `ExtensionResult.status` is `interpreted` (with an `interpreter` id) or
  `uninterpreted`; only a block a viewer module actually reads is `interpreted`
  (`presentation/v1`, `producer-key/v1`, `outcome-report/v1`, `eu-ai-act-compliance/v1`,
  `evidencebook/payloads`, `capsulectl/agent-input-originals/v1`; `composed/v1` and unknown kinds
  stay uninterpreted). `integrityCovered` is now false when the bundle digest is uncomputable. The
  verification page renders one row per extension (id, integrity, semantics); an uninterpreted
  block reads "Integrity verified; meaning not interpreted by this viewer". No verdict changes.
- TypeScript: the presentation registry (`spec/presentation-contract-v0.md`).
  `renderEvidenceGraph` picks its page shape with `resolve(context, audience, format)` instead of
  an if-chain; the five page shapes and the no-aggregate note are six built-in modules whose
  manifests (`BUILTIN_MANIFESTS`) state the old precedence with `forbids`. `PresentationRegistry`,
  `createPresentationRegistry`, `registerPresentation`, `resolvePresentation` and
  `describeContext` are new. Registration refuses two same-tier manifests one descriptor could
  match; a tie is an error, never first-wins. Rendered output is byte-identical for every fixture.
- TypeScript and Go: one presentation builder (`spec/presentation-builder-v0.md`).
  `buildPresentation(context, {presentation, audience, format})` scopes the bundle for the
  audience, resolves the module through the registry, and packages the result as an offline
  `.html` file with its per-page CSP, a fragment permalink (`aac.presentation-fragment/v0`, the
  Evidence Bundle permalink codec, refused over 1,046,528 characters, never truncated) or a
  mount for a host element. `offlineHtmlFromFragment` (Go: `OfflineHTMLFromFragment`) rebuilds
  the exact offline file from a fragment; `BuildOfflineHTML` is the Go twin of the offline
  packaging. With the default settings the builder writes exactly the page the emitter writes.
  `renderEvidenceGraph` takes optional `depth` and `wording` options.
- TypeScript: the builder reports packaging availability and gains a static target.
  `availablePackagings(context, settings)` returns, for `html`, `fragment`, `embedded` and
  `static`, available or unavailable with a reason (`fragment-too-large` with the length and the
  limit, `runtime-missing`, `no-document`, `static-carries-script`), and returns no packaging.
  Fragments are packaged within a default budget of 65,536 characters
  (`FRAGMENT_TOKEN_DEFAULT_BUDGET`; `maxFragmentLength` lowers it or raises it up to the
  1,046,528 ceiling), so a monthly report of a few hundred kilobytes is reported unavailable as a
  link; a direct build still throws `FragmentTooLargeError`. `format: "static"` renders the page
  at build time into HTML with no script (`script-src 'none'`), no bundle and no runtime, stating
  "Not self-verifying; verify the bundle separately." and the verification result computed at
  build time. The default offline output is unchanged byte for byte.
- TypeScript: the presentation registry applies the presentation ABI. A `PresentationRegistry`
  takes the runtime's declaration (`REFERENCE_PRESENTATION_RUNTIME`: `aac.presentation-api/v0`,
  runtime 0.1.0); every manifest, the six built-ins included, carries `presentation_api` and
  `runtime_min`. A manifest missing either is malformed and throws at registration. A module whose
  `presentation_api` the runtime does not implement, or whose `runtime_min` it does not meet, is
  registered as refused (`register` returns the outcome; `refused()` lists them): never selected,
  none of its methods called, still counted for ambiguity, and every resolution it matches
  carries it in `refused`. `renderEvidenceGraph` names refused modules in
  `data-presentation-refused` on the page root; `presentationRefusalRow` and
  `presentationRefusalLine` give the contract's exact words for the verification page. Rendered
  output is byte-identical for every fixture.
- TypeScript: `composed/v1` is verified and shown. `verifyBundle` verifies the block as the Go
  reference does (`verifyComposed`, `composedDigest`, `composedDigestPreimage`; member bundles
  recursively) and reports it on the extension result as `composed`; the results equal
  `capsulectl verify --bundle` for every published vector and five derived cases. A new built-in
  composition section (`aac.builtin.composed/v0`, requires `composed/v1`) renders, on a bundle that
  verified, the composed digest, members, observers, composition closure, each join's declared and
  derived state, and per agreeing pair "redundant, not corroborating" or corroborating on declared
  custody. It is resolved in a section registry (`BUILTIN_SECTIONS`, `createSectionRegistry`) and
  drawn after the page module, because as a page module it is ambiguous with the five specific
  built-ins and with any composition-aware page module. Its extension row then reads "interpreted by
  aac.builtin.composed/v0". No viewer verdict changes; pages without `composed/v1` are unchanged.
- TypeScript: the verification page draws presentation refusals (contract section 3.2). Each
  extension a refused module requires gets the `presentationRefusalRow` wording in its semantics
  cell, with `data-semantics="refused"`, `data-refused-module` and `data-refusal`; a refusal
  outranks "interpreted by". A refused module that requires no extension gets the
  `presentationRefusalLine` after the extension rows (`data-presentation-refused`,
  `data-refusal`). The section registry applies the same ABI: the composition section manifest
  declares `aac.presentation-api/v0` and runtime 0.1.0, `createSectionRegistry` takes an optional
  runtime, and a refused section is named on the page root and in its `composed/v1` row, never
  skipped silently. `extensionRows` and `buildVerificationPageModel` take the refusals; the model
  gains `presentationRefusals`. Pages with no refusal are unchanged.
- TypeScript: the builder refuses a module the page's runtime would refuse (presentation contract
  section 3.2). A module-slot script may be passed with its `manifest`
  (`PresentationModuleScript`); when the page's runtime would refuse that module, or when
  `presentation` names a module the registry holds as refused, `buildPresentation` writes no page
  and throws `PresentationModuleRefusedError`, naming the module's id, `presentation_api` and
  `runtime_min` and the runtime's declaration. The builder's core runtime type is renamed
  `CoreRuntimeScript` (it was `PresentationRuntime`, now the name of the runtime's ABI
  declaration). Default output is unchanged byte for byte.
- Presentation contract revision 1 (`spec/presentation-contract-v0.md`,
  `schemas/presentation-manifest-v0.json`):
  - A declarative field may name `member`: `agent_input` (the default) or `agent_output`, so a
    declarative module can show rows a record keeps in `agent_output`. `source` points into that
    member's verified payload; a member that is not `disclosed` makes `canRender` false. New
    fixtures: `example-declarative-outcome.json` (with its wording pack) and
    `neg-declarative-member.json`; the checker models the source rule, with a mutant.
  - `module.title` is reserved in `aac.wording-pack/v0`: the presentation's own name for list and
    choice UIs, distinct from `page.title` (the page's `<title>`, which the builder reads). Both
    reserved keys are documented in one table; both example packs carry them.
  - `canRender` returns `boolean | Promise<boolean>`, as the reference runtime already types it.
  - **Pending ratification:** a `buildModel` failure on a verified bundle rejects the render and
    draws nothing (the reference runtime's behaviour); only a `render` failure shows the refusal.
    The contract previously required the refusal for both.
  - Appendix C brought up to date: extension interpretation status is now reported (item 6);
    the section registry, the unimplemented services and declarative renderer, and the single
    depth element are recorded. Appendix A and the `TITLE_SLOT` row describe the code as it is.
### Emitter (Go and TypeScript)
- The HTML shell has named slots: `TITLE_SLOT`, `THEME_SLOT`, `BUNDLE_SLOT`, `CORE_RUNTIME_SLOT`,
  `MODULE_SLOT` (zero or more digest-pinned scripts) and `BOOTSTRAP_SLOT`, plus `CSP_SLOT` for the
  policy. Each slot must occur exactly once in the shell. New entry points take the optional
  fills: `EmitEvidenceGraphHTMLWithOptions` (Go) and the third `options` argument of
  `emitEvidenceGraphHtml` (TypeScript). A supplied title is HTML-escaped; with none, the title
  stays "Evidence Graph". A module's bytes must match its lowercase hex SHA-256 pin, and a
  core-runtime pin is checked when given.
- A module carries a list of stylesheet pins (`Module.StyleSHA256` in Go, `styleSha256` in
  TypeScript): the lowercase hex SHA-256 of each stylesheet it inserts at render time, as in the
  presentation contract's `style_sha256`. The emitter lists each, in base64 form, in `style-src`
  after the core runtime's, and refuses a malformed pin. Pages with no module stylesheets are
  unchanged.
- The presentation builder passes each module's stylesheet pins through to the emitter
  (`buildPresentation`, `offlineHtmlFromFragment`; Go `BuildOfflineHTML`,
  `OfflineHTMLFromFragment`). A module given with its manifest (`PresentationModuleScript.manifest`;
  Go: the new optional `Module.Manifest`) must declare the same stylesheets in
  `executable.style_sha256`, compared as a set; on a mismatch no page is written and
  `PresentationStylePinsError` (Go: `*StylePinsError`) names both lists. Default output is
  unchanged byte for byte.
- Every emitted page carries a Content-Security-Policy meta element: `default-src 'none'`,
  `script-src` and `style-src` as SHA-256 hashes of the inline elements actually written (plus the
  two stylesheets the reference runtime inserts at render time, listed in
  `go/emitter/runtime-style-hashes.txt`), `img-src data:`, `connect-src 'none'`,
  `base-uri 'none'`, `form-action 'none'`. A script whose hash is not listed does not run. The core
  runtime's entry is the base64 form of the same digest as its hex `.sha256` pin.
- The shell carries a base stylesheet: theme tokens as CSS variables, a typography baseline,
  page width, overflow containment (wide tables scroll inside their own box below 760px), focus
  and reduced-motion defaults, details/summary disclosure, a verification-banner class and print
  defaults. Every rule has zero specificity, so a presentation's own stylesheet wins. No report
  layout is in the shell. Rendered page content is unchanged.
- Inline content that would change where its element ends (`</script`, `</style`, `<!--`) or
  that the HTML parser rewrites before hashing (CR, NUL) is refused.
- Pages emitted by this version run only the scripts the emitter wrote. A consumer that edits
  the emitted HTML afterwards to add a script or style element must pass it through the new
  slots instead, or the browser will refuse it.

## 0.7.0 — 2026-10-07

Tags: `v0.7.0`, `go/v0.7.0`.

**Headline: string-typed fields are type-checked in every verifier.** A list, an object or a
null where the profile requires a string now fails check 1 (`field_not_string`) in Python, Go,
TypeScript and Rust, and a malformed `references[].retention` declaration (§5.5.5) is rejected
(#147, #148, #149, #150). Records that 0.6.0 accepted with an informational finding, or silently,
are now refused. Capsule vector case files shipped in 0.6.0 / `go/v0.6.0` are byte-identical; the
new cases are added beside them. The Evidence Result and judge-record fixture vectors were
regenerated with the `EXAMPLE-ORG` placeholder and their positive files renamed (#158); a consumer
pinning those files by name or hash re-pins.

### Verifier (all four implementations)
- A non-string in a string-typed field fails check 1 (#147). The string-typed block members
  (`disposition.decision`, `verdict_class`; `effect.status`, `type`, `irreversibility_class`,
  `effect_attestation`; `chain.relation`; `assurance.effect_mode`, `attestation_mode`,
  `ledger_mode`, `cross_party_rung`) holding any other JSON type, null included, give
  `field_not_string` (error), in that order. A non-string `disposition.approver` gives
  `field_not_string`. Python's closed-set lookups take strings only, so a list or an object no
  longer raises and yields a single `verifier_internal_error`; a registry field holding a
  non-string is treated as any unseeded value (informational, never a rejection). Fixes #146.
- `provenance_mode.source_asserted_at`, `import_batch`, `imported_at` and
  `references[].retention.declarant`, `retained_until`, `not_retained_after` are type-checked
  the same way (#148).
- A malformed `references[].retention` (§5.5.5) is rejected in check 1 (#149): a retention that
  is not a JSON object (null included) is `field_not_object` and nothing else in it is checked; an
  absent or null `declarant` is `missing_required_field`; an empty retention is
  `retention_empty`.
- Vectors `neg-retention-null` and `neg-retention-declarant-missing-and-empty` pin the finding
  order; the generator now lets a case expect several findings (#150).

### Added
- Evidence Request vectors (`vectors/evidence-request/`) for
  `draft-mih-agent-evidence-request-00`, derived from the -00 text: the request map and its
  refusal reasons, the six subject forms, coverage, exact-match resolution, the request digest
  over the bytes as received (JSON and deterministic CBOR), signed refusals, the three outcomes
  and pending, caller invariance, and retention commitments. Open readings are listed as
  ambiguities in the README (#142). DIFFS items 1 and 2 are marked resolved (#170).
- Evidence Request vectors: three request cases for coverage that carries both members where a
  value does not conform (`neg-coverage-both-pin-malformed`, `neg-coverage-both-freshness-malformed`,
  `neg-coverage-both-both-malformed`), all refused `request_malformed`. Ambiguity note A4 is
  amended with the 2026-10-06 ruling: a responder checks each present member's value first, and
  only then refuses both-or-neither `coverage_unsatisfiable`. The normative sentence goes into
  `-01` §3.2; the posted `-00` files are unchanged. Existing vector bytes are unchanged (#189).
- Evidence Bundle `-01` working revision (`spec/draft-mih-zhang-agent-disclosure-bundle-01`;
  the posted `-00` files are unchanged). It defines the `countersign/v1` entry (signing input
  `UTF8(JCS({over, signer, statement, type}))`, five per-check results, self-countersignature
  rendered as not independent), the `producer-key/v1` extension kind, `composed/v1`, and
  provisional SD-JWT kinds (#167).
- `producer-key/v1` registered in `REGISTRY.md` §14 (with the Python and Go mirrors), and
  `countersign/v1` in §15. The block is `{"public_key": "<64 lowercase hex>"}`, digest-covered;
  a verifier uses it only to classify a countersignature by that key as not independent. A
  malformed block is ignored.
- TypeScript: `declaredProducerKeys(bundle)` and `PRODUCER_KEY_V1`, exported from the
  countersignature stamp; the evidence graph view now reads the declared key through it
  (unchanged behaviour).
- Vectors `vectors/bundle/producer-key/` (generator
  `python/scripts/generate_bundle_producer_key_vectors.py`): a declared self-countersignature
  is not independent; the same Bundle without the declaration, a different signer, and five
  malformed blocks are not. Consumed by Python and TypeScript tests. Existing vector files are
  unchanged; only the top-level `SHA256SUMS` and `manifest.json` gained entries.
- Go: `bundle.VerifyBundle` now interprets the `composed/v1` extension (bundle `-01` §7.2)
  instead of reporting it uninterpreted. `ExtensionResult.Composed` reports the recomputed
  composed digest, each member (outcome, body carried or declared missing, digest reproduced,
  and a carried member Bundle's own verification), composition closure
  (`pass`/`withheld`/`fail`), each join's declared and re-derived state
  (`pre_agreed_identifier`, `shared_artifact_digest`; the reserved bases are `not_derivable`),
  and per-join redundancy. `bundle.ComposedDigest` recomputes the digest from the block alone.
  Refusal signatures use a caller-supplied profile (`Options.RefusalSignature`) and are
  `signature_unverified` without one. Tested byte for byte against `vectors/bundle/composed/`.
  Python and TypeScript still report the block uninterpreted (#168).
- Evidence Result v0: optional claim `type` (`requirement` | `reconcile` | `close`; absent means
  `requirement`), with the `reconcile` and `close` bodies, fixtures and mutant checks. Existing
  fixtures validate unchanged (#140).
- TypeScript emitter: a sealed Result v0 as the bundle root (`buildResultRoot`). Headlines come
  from the root and drill-downs from the records it cites; a claim whose cited ids do not resolve
  renders `unsupported`, and a root that is not a Result v0 is an error (#141).
- TypeScript emitter: two Result v0 presentation profiles, the outcome-report card
  (`extensions["outcome-report/v1"]`, #160) and the EU AI Act obligations card (#164), each
  selected only after the verify-first gate. A claim citing a published capsule now resolves to
  the book record carrying it.
- `spec/draft-mih-agent-settlement-records-00` with `vectors/settlement/` (14 spec-derived cases;
  payer and payee legs, gross, fee and net per side, exact integer amount comparison), for
  review (#159).
- TypeScript package: isolated `./core` entry points and a manual npm trusted-publishing workflow
  (`publish-ts.yml`, `ts/v*` tags). The npm package is versioned on its own train; the PyPI
  release workflow ignores `ts/v*` releases (#184).

### Changed
- A null `references[].retention.declarant` is now reported as `missing_required_field` (check 1),
  as a null `disposition.approver` is: `declarant` is REQUIRED (§5.5.5). #148 had reported it as
  `field_not_string`; #149 changed the code in every verifier (Python, Go, TypeScript, Rust).
- `close/v1`: the peer-Close link moves off `citation_purpose` (`reconciles_with` was never
  registered) into an Evidence Layer `cites` link carried in `x-evidence-links`. A Close with
  `reconcile` carries exactly one `cites` link to the peer's Close for the same period. The old
  positive `pos-example-org-close.json` is frozen and now rejected; the new positive is
  `pos-example-org-close-linked.json` (#176).
- `REGISTRY.md` §6: the `chain.relation` tokens `resolves`, `escalates`, `adjudicates`, `assesses`
  are noted as read-only legacy aliases (never emitted; mapped to `supersedes` / `confirms`). The
  parsed table is unchanged (#178).
- Fixture placeholder org renamed to `EXAMPLE-ORG` across spec, schema descriptions, generators,
  checkers and vectors (#158); the fixture placeholder is called the counterparty placeholder
  (#154).

### Fixed
- Go `canonical.JCS` writes negative zero as `0`, as RFC 8785 and the Python and TypeScript
  serializers do; `-0` previously gave a different digest in Go (#188).
- TypeScript: a verified bundle whose root is not `report/v1`, a Result v0, or an
  `evaluation-summary/v1` renders with a plain-text note instead of throwing (#191).
- `vectors/disclosure-envelope/README.md` checksum refreshed in both `SHA256SUMS` files (#156).

### Spec
- Bilateral `-02`: retention decay of the bilateral property stated as a named mechanism property,
  with the three verifier states kept apart (#119). Bilateral `-03`: RFC 9943 terms, no
  "witnesses" role, "countersign" pinned (#151); the "anchor" verb replaced by SCITT registration
  terms (#174).
- Evidence Bundle `-01`: "anchored" becomes "bound" in Interval coverage (#173).
- Evidence Layer `-00`: freshness pass before first upload (references pinned to posted
  revisions, RFC 9942/9943 terms, Reconcile and Close states) (#175).
- Result v0: names the right enum for `NOT_APPLICABLE` and `UNKNOWN` (wording only, #181); Close
  rules stated without review-round attributions (#161).
- AAC `-05` draft artifacts regenerated for the October build date (#153); guide and Bundle author
  email refreshed (#183); rulings cited by date (#155); value sets and rules described directly
  (#145).

### CI
- Neutrality scanner: reads only regular files and does not follow symlinks; redacts terms on
  untrusted runs (#143); scans every tracked file (`git ls-files -z`) with pinned actions (#144);
  catches adoption claims about reference projects (#169); refuses a double-encoded
  `NEUTRALITY_TERMS` (#186).
- Leak lint reads its term list from the `LEAK_LINT_TERMS` secret and fails closed (#171).

## 0.6.0 — 2026-09-27

Tags: `v0.6.0`, `go/v0.6.0`.

**Headline: the -05 wire.** Producers now emit `spec_version`
`draft-mih-scitt-agent-action-capsule-05`; verifiers accept both `-04` and `-05`. The -05
registrations are seeded (below). Released vectors are unchanged: every vector case file
shipped in 0.5.0 / `go/v0.5.x` is byte-identical, and the -05 cases are added beside them
(only the corpus indexes, `SHA256SUMS` manifests and READMEs gained entries).

### Changed
- TypeScript countersignature stamp (`ts/src/countersignature-stamp.ts`) now verifies
  `countersign/v1` entries: `over` must equal the recomputed bundle digest, and the Ed25519
  signature (128 hex, under the 64-hex `signer.key_id`) must cover
  `UTF8(JCS({over, signer, statement, type}))`, with `signer` and `statement` signed as they
  appear on the wire. A result or `signer.id` edited after signing makes the entry `invalid`, and
  its checks are not shown. An absent or empty `type` is verified as `countersign/v1`: the input
  binds `"countersign/v1"`, so a signature over `""` fails. `cose-sign1` and any other type the
  viewer does not implement render as `unverified`. Previously the stamp accepted only
  `cose-sign1` and classed a `countersign/v1` entry as `invalid`.
- Countersigners are named from a list the caller passes in (`CountersignerSource`: `{name,
  key_ids[]}` listings), or one loaded by `pinnedCountersignerSource` against a pinned SHA-256.
  They are never read from the witness directory: a `witnesses.json` document resolves no signer.
  A key listed under two names resolves to neither. The checks and results come from the signed
  statement and are listed per check as the signer's statement, never totalled. The old flat
  directory (`publicKey`/`name`/`logoDataUrl`/`checksRecomputed`) and the stamp logo are removed.
  A present receipt is shown as unverified; the viewer does not verify receipts.
- Stamp states: `hollow`, `unverified`, `invalid`, `not-independent`, `unresolved-signer`,
  `resolved`. **Breaking (TypeScript API):** `classifyCountersignatures(entries, digest,
  producerKeys[], countersigners)`. `renderEvidenceGraph`'s third argument is a
  `CountersignerSource`, and the emitted report shell passes none. `CountersignerDirectoryEntry`
  and `BUNDLE_DIGEST_CONTENT_TYPE` are removed.
- Tests consume capsule-anchor's shared `countersign/v1` golden vector, vendored byte for byte as
  `ts/test/testdata/countersign-v1-anchor-golden.json` with its SHA-256 pinned (`d057691c…155fb`).
  Its negatives fail as the vector says: flipped result, digest-only signature, spoofed
  `signer.id`, and signature without `signer` are invalid, and a receipt for a different
  statement leaves the entry valid with the receipt unverified.

### Fix: bundle completeness without the CLL reference is not an invalid certificate
- `verify_bundle` (Python) reported every well-formed `completeness_certificate` as
  `completeness_certificate_invalid` on interval coverage and per-record membership when
  the CLL reference (`cll`) was not installed. `pip install agent-action-capsule` never
  installs it, so the clean report bundles were rejected there while the TS and in-report
  verifiers passed them. A certificate that is structurally valid but cannot be checked
  now fails closed as `completeness_verifier_unavailable`: it never passes, and it is never
  called invalid. A certificate that is wrong on its face is still
  `completeness_certificate_invalid` with or without CLL. A missing COSE checkpoint
  authenticator now leaves the checkpoint `checkpoint_unverified` (as in TS), not
  `checkpoint_authentication_invalid`.
- New `bundle` extra: `pip install 'agent-action-capsule[bundle]'` adds
  `checkpointed-local-log>=0.4.0`. It is an extra, not a core dependency, because
  `checkpointed-local-log` depends on this package.
- Vectors: `vectors/bundle/report-single-record.json` holds literal single-record report
  bundles (the rendered-report shape): the positive, `neg-checkpoint-root-mismatch` and
  `neg-leaf-index-equals-seq`, with `expected_without_cll` for the Python reference
  without the extra. Python and TS test it. `vectors/bundle/SHA256SUMS` now covers it, and
  its stale `README.md` line is corrected.

### Wire: `spec_version` -05
- **A producer conforming to -05 emits `draft-mih-scitt-agent-action-capsule-05`; a
  verifier accepts `-04` and `-05`** (the revisions that define format 4).
  `spec_version` never selects an algorithm, and an unrecognized value is informational,
  never by itself a rejection. Python `DEFAULT_SPEC_VERSION` (and `SPEC_VERSION`) moves to
  -05; Python, Go and TypeScript export the current and accepted values
  (`ACCEPTED_SPEC_VERSIONS`, `verify.CurrentSpecVersion` / `verify.AcceptedSpecVersions`,
  `CURRENT_SPEC_VERSION` / `ACCEPTED_SPEC_VERSIONS`). No verifier branches on
  `spec_version`, so a format-4 Capsule carrying -04 verifies unchanged; each
  implementation tests a committed -04 vector and its -05 twin, and an unrecognized value.
- Registrations in -05: `chain.relation` `follows` (and `duplicates`, with
  `provenance_mode`); `citation_purpose` `ran_under` (#95), `corroborates_source_time`,
  `counterparty_half` and `counterparty_inclusion`; `effect.type` `inference_completion`;
  `effect_attestation` `host_served_observed`. Python check 8 (and Go, which reads the same
  `REGISTRY.md`) now reports `inference_completion` and `host_served_observed` as seeded
  values rather than unknown ones.
- Vectors: released vectors are unchanged. The capsule corpus keeps its -04 cases and adds
  five `pos-v05-*` cases (`python/scripts/generate_v05_vectors.py`); the provenance-mode
  corpus and the cross-language interlock fixture each gain `-v05` twins beside the
  released -04 files.
  The top-level `vectors/SHA256SUMS` also now lists the correct digests for three
  `interop/composition/` files whose bytes did not change; the 0.5.0 manifest had stale
  entries. Go's registry-vocabulary test fixture (`go/verify/testdata/vocabulary.json`) is
  regenerated for the new registrations; it is test data, not a conformance vector.
- TypeScript `registries.ts` now matches `spec/REGISTRY.md` (it was on the draft-04 seed
  sets) and is checked against it by a test.

### Spec
- `spec/draft-mih-agent-evidence-request-00.md` — new Internet-Draft, "An
  Interaction Model for Requesting Verifiable Evidence" (sole author Steven
  Mih), defining a transport-agnostic request/response interaction for
  verifiable evidence: a request naming a subject and a coverage anchor,
  resolving to exactly one of three outcomes — the evidence artifact, a
  signed refusal carrying a machine-readable reason (registry includes
  `derivation_unsupported`), or a recorded absence — with a distinct
  pending state for a request still inside its waiting window. Defines no
  evidence format, identity scheme, trust policy, or availability
  guarantee; requester identity, purpose, authorization, and disclosure
  policy are explicit non-goals.
- `spec/judge-record-family-v1.md` — added the Judge Record Family: eight companion JSON
  Schemas (`schemas/judge/*.json`) unifying two previously-divergent record families for the
  same two capsules (`evaluation-compiler` fixtures vs. a private judge's
  `judge_judgment`/`judge_adjudication`) into one — `contract-compile/v1` (`producer_claim`),
  `evaluation-report/v1` (`semantic_judgment`; per-case `met`/`not_met`/`not_evaluable`),
  `close/v1` (`producer_claim`; period + counts + head + optional reconcile), `sample-manifest/v1`
  (`producer_claim`), `human-rating/v1` (`human_report`; `blind: true` fixed, rater as
  `principal_ref`, never a name), `calibration-summary/v1` (`derived_metric`; k-of-n per clause,
  never a rate), plus the mesh family (`adjudication/v1`, `adjudication-response/v1`) schema-ing
  capsule-emit-mesh's twin `adjudication`/`adjudication_delivery_receipt`/`ack`/`rebuttal` so
  `evaluation-report/v1` is the single-party case of the same adjudication shape rather than a
  parallel one. `epistemic_type` is fixed per schema and vendored from the Evidence Layer's closed
  set (`schemas/vendor/epistemic-types.json`), held in sync by a three-way parity check (schema
  `const`, python-side table, vendored set) with its own mutant check. §9 maps every old judge/capsule-emit-mesh
  field onto this family so the pin/drift port is mechanical.
- `spec/draft-mih-scitt-agent-action-capsule-05.md` — retention-undertaking declaration and
  cross-algorithm re-anchoring format (#118); corrected the selective-disclosure I-D reference
  and stale pins (#120); cites RFC 9942 in place of the superseded merkle-tree-proofs draft
  (#128). The evidence-bundle and disclosure-envelope drafts pin AAC -05 (#127).
- `spec/evidence-result-v0.md` + `schemas/evidence-result-v0.json` — Evidence Result schema
  v0, with examples and a checker (#114).

### Added
- Go: check 9 (`provenance_mode`) in `go/verify`, with seven more provenance-mode vectors
  (#113; first tagged as `go/v0.5.1`).
- Interop: TRACE digest-agreement fixture and test (#115; `rfc8785==0.1.4` added to the
  `dev` extra for the cross-check only), and `docs/interop/aac-trace-references.md` (#97).
- Emitter (Go `go/emitter`, TypeScript `ts/src/emitter.ts`): renders an Evidence Bundle as a
  self-contained HTML report — evidence-graph drill-down, verification page,
  `presentation/v1` header, countersignature stamp — byte-equal between Go and TypeScript.
- CI: fail-closed internal-leak lint (#121, #129).

### Fixed
- Python tests read capsule vectors as UTF-8 (#109).

## 0.5.0 — 2026-09-22

Tags: `v0.5.0`, `go/v0.5.1`.

### Spec
- `spec/draft-mih-scitt-agent-action-capsule-05.md` — added `provenance_mode`,
  a MODE on the ordinary Capsule (never a distinct record type; ruled
  2026-09-22) disambiguating a contemporaneous action record from a
  backfilled import of a historical one: `mode` (`contemporaneous` default |
  `backfilled`), and — REQUIRED when backfilled — `source_ref` (typed digest
  reference), `source_asserted_at`, `import_batch`, `imported_at`. Normative
  time semantics: `timestamp`/`source_asserted_at` are always producer
  self-attestations, never log-witnessed by virtue of being carried in the
  Capsule; a backfilled record's occurrence-time claim (`time_rung`:
  `self_attested` | `witnessed`) is capped at self-attested unless a
  `references[]` entry cites a signed/witnessed source timestamp under the
  new `corroborates_source_time` citation_purpose — and even then never
  upgrades `attestation_mode`/`ledger_mode`, which stay independently
  derived. Class 1 verification gains check 9: the required-field structural
  check, the `time_rung` overclaim (gating — unlike the informational
  overclaim treatment check 7 gives `attestation_mode`/`ledger_mode`/
  `cross_party_rung`), and the `imported_at == source_asserted_at`
  laundering-shape failure (a backfilled record must not be made to look
  contemporaneous by construction). Deliberately named `provenance_mode`,
  not `provenance` — REGISTRY.md §9's pre-existing `provenance` field (the
  `-02` gate/runtime/collector dedup-rank signal) is an unrelated
  vocabulary; the two names never collide. New `chain.relation: "duplicates"`
  (REGISTRY.md §6) lets a backfilled Capsule cite the contemporaneous
  Capsule of the same logical event in this producer's own stream; a
  `duplicates`-linked pair is counted once, the contemporaneous record
  governing — never fold history retroactively (an imported record is
  appended at import position, never spliced into the chain at the position
  its `source_asserted_at` implies).
  Authored by Steven Mih (draft author of record,
  `draft-mih-scitt-agent-action-capsule`).

### Added
- **`provenance_mode` (§5.3(bis) Provenance mode, draft -05).**
  `python/agent_action_capsule/contracts.py`: `ProvenanceMode` producer-side
  carrier (`mode`, `source_ref`, `source_asserted_at`, `import_batch`,
  `imported_at`, `time_rung`), enforcing the four-companion-fields-REQUIRED-
  when-backfilled invariant and the orphaned-fields-forbidden-when-
  contemporaneous invariant at construction; `PROVENANCE_MODES`,
  `TIME_RUNGS`, `TIME_RUNG_RANK`. `python/agent_action_capsule/parse.py`:
  `Capsule.provenance_mode` / `parse_capsule` round-trip the new block.
  `python/agent_action_capsule/emit.py`: `emit(provenance_mode=...)`.
  `python/agent_action_capsule/verify.py`: new check 9 — the
  required-field structural check, `provenance_mode_source_ref_malformed`,
  the `time_rung` overclaim (`provenance_time_rung_overclaim`, rederived
  from a well-formed `references[]` entry citing
  `citation_purpose: "corroborates_source_time"`, never from the claim),
  and `provenance_time_laundering_shape` (`imported_at == source_asserted_at`
  on a backfilled record) — all gating, unlike check 7's informational
  overclaim treatment of `attestation_mode`/`ledger_mode`/`cross_party_rung`.
  `derived.provenance_mode`/`derived.provenance_time_rung` are always
  reported in `VerificationResult.assurance` when the block is present.
  `verify_store()`: `chain.relation: "duplicates"` store-level handling —
  `duplicate_collapsed` (info) records the collapse, and
  `duplicate_parent_not_contemporaneous` (info) flags a `duplicates` parent
  that is itself backfilled. `spec/REGISTRY.md`: `duplicates` added to the
  `chain.relation` registry (§6), `corroborates_source_time` added to the
  `citation_purpose` registry (§11), new §12 `provenance_mode` documenting
  the closed two-value `mode` enum and `time_rung`'s scope
  (`python/agent_action_capsule/data/REGISTRY.md` resynced to match — it had
  also drifted on an unrelated section number, §5.4.4 vs §5.5.4, fixed as a
  side effect of the resync).
  `provenance-mode-vectors/`: a new frozen-vector corpus (one positive, three
  negative, one store-level) in the same discipline as
  `disclosure-envelope-vectors/` — kept OUT of `test-vectors/` because that
  corpus is cross-language-shared with the Go reference implementation,
  which has never implemented the `-02` `domain`/`provenance` addendum
  either; `provenance_mode` joins that same Python-only surface rather than
  breaking Go conformance on a feature it does not implement.
  `evaluation-compiler`'s `demo/backfill/backfill.py` (a downstream backfill
  tool that seals historical tau2-bench transcripts — exactly the
  `mode: "backfilled"` case) now threads `mode`/`source_asserted_at`/
  `import_batch`/`imported_at` into its existing opaque, already-digest-
  committed `payload.provenance` dict, using field names that match this
  profile's `provenance_mode` block 1:1 — not yet a first-class, wire-level
  Capsule field, since `capsule-emit-go`'s `emit.Input` has no
  `ProvenanceMode` member and `capsulectl`'s request decoder rejects unknown
  fields outright; promoting these to a real `capsule.ProvenanceMode` block
  (with a genuine `source_ref` digest) is a follow-up once that Go-side
  support lands.

## 0.4.0 — 2026-09-17

Tag: `v0.4.0`.

### Reference (breaking)
- **Format-4-only canonical reference.** The Python and Go reference verifiers and
  `capsule_id` computation now accept `format_version: "4"` only; any other value is
  rejected with `unsupported_format_version`, and the legacy absent-field ("vintage")
  construction has been removed rather than left unreachable. Records in the retired
  format-2 (vintage absent-field) construction remain verifiable with the frozen reference release
  **`legacy-verify/v0.1.0`** (commit `43b349dd6e8ee5f30dac3add9261b8f84e13ba7e`, the
  pre-format-4-only `main` tip), which the `pinned-legacy-format-2-verification`
  conformance job checks out to re-verify the cited July interop record. That tag is
  the single pinned legacy artifact; do not re-tag.

## 0.3.0 — 2026-09-08 (Python library)

No tag in this repository names it.

### Python
- **draft-04 `references[]` — parity with the Go reference implementation.** The
  builder, `Capsule` model, parser, and serialization now carry `references[]`,
  preserving the tri-state **absent ≠ empty ≠ populated**. Reference validation
  mirrors `go/verify/references.go` 1:1 (entry structure; AAC/SHA-256 digest
  format; no duplicate chain-parent target; optional citation-purpose /
  log-coordinate checks). Foreign reference types / digest contexts remain open;
  unknown citation purposes are informational; coordinate checks do not verify
  inclusion proofs. Adds the `citation_purpose` registry (7th §12 registry) and
  validates against the 25 shared Go test vectors + producer-path unit tests.
  This is the version emit/CLL should pin as their AAC floor for `references[]`.

### Added
- **Python `references[]` parity with Go (draft-04 §5.5.5, {{xref}}).**
  `python/agent_action_capsule/contracts.py`: `ReferenceEntry` and
  `LogCoordinates` producer-side carriers. `python/agent_action_capsule/parse.py`:
  `Capsule.references` — a genuine tri-state (`None` omits the key; `()` emits
  `"references": []`; a populated tuple emits the entries), since absent and
  empty are the same claim but distinct bytes and therefore distinct
  `capsule_id` digests; the "MUST NOT duplicate `chain.parent_capsule_id`"
  boundary rule is enforced at `Capsule.__post_init__`.
  `python/agent_action_capsule/verify.py`: `references[]` findings (entry
  structure, the AAC/SHA-256 self-identity digest-format gate, the duplicate-
  chain-parent check, `citation_purpose` and `log_coordinates` checks) spliced
  into checks 1/6/8, mirroring `go/verify/references.go` finding-for-finding —
  foreign reference types/digest contexts stay open, unknown `citation_purpose`
  values are informational (never rejected), and `log_coordinates.inclusion_proof`
  is recorded as structural only, never independently verified.
  `python/agent_action_capsule/registries.py`: `citation_purpose` added as the
  seventh registry (§12), with the same missing-section fallback as the Go
  loader for an older `REGISTRY.md` snapshot. `python/agent_action_capsule/emit.py`:
  `emit(references=...)`. Validated against the 25 shared vectors in
  `go/verify/testdata/references.json` (`python/tests/test_references.py`),
  replaying the same store and check-order assertions as
  `go/verify/references_test.go`.

## 0.2.0 — 2026-08-28

No tag in this repository names it.

### Spec
- `spec/draft-mih-scitt-agent-action-capsule-03.md` §5.3 Assurance — added the
  cross-party assurance rung, a FOURTH, orthogonal `assurance` claim
  (`cross_party_rung`: `unilateral_fallback` < `acknowledged_receipt` <
  `full_bilateral`) plus its supporting `cross_party` evidence block
  (`initiator_ref`, `counterparty_ref`, `correlator`, `substantive`). Kept
  orthogonal to `attestation_mode` rather than folded into it (log custody and
  counterparty exchange evidence are independent facts a producer can hold in
  any combination); the draft states this reasoning inline. Same
  never-grades-up overclaim discipline as `attestation_mode` / `ledger_mode`.
- `spec/draft-mih-scitt-agent-action-capsule-03.md` §5.4 Disposition —
  extended the CLOSED `disposition.approver` enum from `{human, policy}` to
  `{human, policy, counterparty}`. Stays closed (not registry-governed); the
  pre-existing honesty invariant (`human_disposed: true` REQUIRES
  `approver: "human"`) is unaffected.

### Compat
- **Migration path (never-grades-up):** an old verifier that does not
  recognize `cross_party_rung` or the `cross_party` block simply does not see
  them — it verifies the record on the three axes it already knows and never
  errors on the unrecognized field/block, matching how it already tolerates
  any other unrecognized value. A verifier that DOES recognize the field but
  is handed a `cross_party_rung` value outside what it can independently
  derive ranks the claim below what it knows: a `full_bilateral` or
  `acknowledged_receipt` claim it cannot corroborate is treated no stronger
  than `unilateral_fallback` (the same floor an unrecognized `attestation_mode`
  value is already held to, §5.3) — nothing breaks, and no record is silently
  over-trusted.
- An old verifier encountering `disposition.approver: "counterparty"` before
  this revision would reject the Capsule outright (closed two-member enum);
  this revision is additive, not a relaxation — the enum grows from two
  members to three, still closed, so no third-party value is newly admitted.

### Docs
- `docs/telemetry-binding-profile.md`: new informational profile (AARM R8,
  `capsule-ledger`'s `ldg-otel-exporter-aarm-r8`) specifying the
  reference-never-copy rule for telemetry export, the minimum attribute set,
  and the mapping to OTLP/`gen_ai` (primary) and OCSF (secondary,
  best-effort — documents the mismatch rather than presenting a native fit).
  Not core spec: telemetry is a projection of the capsule, and this profile
  moves at OTel/OCSF's release speed so core doesn't have to.

### Added
- `python/agent_action_capsule/contracts.py`: `CrossParty` producer-side
  carrier (§5.3 Cross-party assurance evidence), `CROSS_PARTY_RUNGS`,
  `CROSS_PARTY_RUNG_RANK`; `AssuranceBlock.cross_party_rung` (OPTIONAL);
  `VALID_APPROVERS` extended to include `"counterparty"`.
- `python/agent_action_capsule/verify.py`: check 7 (`assurance_overclaim`)
  extended to `cross_party_rung` — a claimed rung above what the verifier
  independently rederives from the `cross_party` block is flagged and the
  reported `derived.cross_party_rung` is downgraded to the value the evidence
  supports.
- `python/agent_action_capsule/parse.py`: `Capsule.cross_party` /
  `parse_capsule` round-trip the new block and `assurance.cross_party_rung`.
- `vectors/capsule/`: four new conformance vectors — one per cross-party rung
  (`pos-cross-party-full-bilateral`, `pos-cross-party-acknowledged-receipt`,
  `pos-cross-party-unilateral-fallback`), and the named overclaim case
  (`neg-cross-party-overclaim`: `full_bilateral` claimed with only the
  initiator's half present) plus `pos-disposition-approver-counterparty`
  confirming the honesty invariant holds against the new approver value.

### Fixed
- Packaging: `python/pyproject.toml` now declares `license-files = ["LICENSE"]` (PEP 639) so the
  BSD-3-Clause `LICENSE` text ships inside both the wheel (`*.dist-info/licenses/LICENSE`) and the
  sdist, not just the `License-Expression` METADATA field. `python/LICENSE` is a symlink to the
  repo-root `LICENSE` (single source of truth; root `LICENSE` text unchanged). Bumped the
  `setuptools` build requirement to `>=77.0.3` (the floor with stable PEP 639 `license-files`
  support) and dropped the now-superseded `License :: OSI Approved :: BSD License` classifier.
- API: the top-level convenience function `anchor()` shadowed the `agent_action_capsule.anchor`
  submodule on attribute access (`import agent_action_capsule.anchor as x` bound the function, not
  the module, under Python's attribute-wins semantics). Renamed the canonical export to
  `anchor_capsule()`; `anchor()` remains available as a deprecated alias (emits
  `DeprecationWarning`, delegates to `anchor_capsule()`) for this release and will be removed in a
  future one, at which point the submodule shadow is fully resolved.

## 0.1.0 — 2026-07-06

Tag: `v0.1.0`.

### Added
- `history` module: `list_capsules`, `verify_chain_completeness`, `export_verifiable_bundle`, `ChainReport` — ledger-grade capsule history API
- `selective_disclosure` module: salted per-field SHA-256 commitments, `commit_fields`, `disclose_subset`, `verify_disclosure`
- `bilateral` module: four-move bilateral attestation handshake (`BilateralHandshake`), `seal_request/action/bilateral`, `BilateralState`
- `verify_pair` module: bilateral capsule pair verification

### Changed
- Registry: seeded `"confirms"` in `chain.relation` allowed values

### Spec
- `spec/draft-mih-scitt-agent-action-capsule-02.*` — compiled -02 spec artifact
