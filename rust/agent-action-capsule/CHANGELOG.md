# Changelog: agent-action-capsule (Rust)

## Unreleased

## agent-action-capsule 0.28.0 — 2027-01-01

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

- The verifier reports what a record declares about retention. `declared_retention` of the result has one entry per `references` entry that carries a well-formed `retention` object, with its position and the `declarant`, `retained_until` and `not_retained_after` the record gives; a member the draft does not name is left out. These are the record's own words: the verifier checks only that each is a string and each of the two times an RFC 3339 date-time, never that the promise is kept, and reporting them does not change the verdict. Code that builds a `verify::VerificationResult` literal must name the new field (#1219).

- A Producer Envelope with the SHA-384 content type is refused as `envelope_content_type_mismatch`, as draft -08 asks, also when its 96-hex Capsule ID is given. It was reported as `capsule_id_malformed`; such an envelope was refused before and still is (#1219).

- The registry data that ships with the package follows draft -08: no bare name is reserved for a constraint's `id`, `check_type` or `method`, the values are the producer's own (#1219); the effect mode `runtime_claimed` also covers a failure the runtime reported; and an absent `irreversibility_class` means that the class is not stated.

## agent-action-capsule 0.27.0 — 2026-12-28

**Disclosed values.** For a field a record marks `salted-pair/1`, give the verifier the whole `{"salt", "value"}` pair. A reader that shows the value (a page, a report) shows the value inside it; a reader of an earlier release shows the pair.

- A field with a committed digest under a commitment mark matches only as its `{"salt", "value"}` pair; under a mark this crate does not know it is `disclosure_unchecked`, and strict Bundle verification reads that as `INCOMPLETE` when nothing else fails, never `VALID`.

- A Bundle checkpoint that encodes a small integer in the big-number form, in a claim the verifier does not read, is refused with checkpointed-local-log 0.24 (Python), 0.19 (Rust) and 0.18 (Go and TypeScript), and passes with 0.23, 0.18 and 0.17. The refusal is the correct result. This package now requires the newer versions in all four languages. The `bundle` feature, and those that enable it, require `checkpointed-local-log` `>=0.19.0, <0.20` (was `>=0.18.0, <0.20`); `evidence-request` with `cll` requires the same from its 0.16.0, and with the `bundle` or `inference-history` feature this crate requires `evidence-request` 0.16.
- The registry data the crate ships defines the commitment marks `agent_input_commitment` and `agent_output_commitment` (§10), and says a row that cites a deprecated derivation in a definition keeps its meaning (§16).

## 0.26.0 — 2026-12-28

**What passed before and now fails.** A Capsule that one of these describes fails Class 1 from this release on, whenever it was sealed:

- `verdict_class: "errored"` with a derived `effect_mode` other than `dispatched_unconfirmed` (`verdict_effect_conflict`, check 4): an errored Capsule whose effect is `planned` or `confirmed`, for example. One that carries no `effect` member still passes, see `errored_effect_unknown` below. For an action that ran and threw, a producer writes an `effect` with an `effect_attestation` and `status` `dispatched` when the final state is not known, or `failed` when the runtime reported the failure; for one that never dispatched, `engine_failure` and no effect, or a `planned` one; for one with a confirmed result, `executed`.
- A `provenance_mode.source_asserted_at` or `imported_at` that is not an RFC 3339 date-time such as `2026-01-01T00:00:00Z` (new code `provenance_mode_time_malformed`, check 9). An offset and a fraction are allowed, and second 60 only at the end of a month in UTC. `source_asserted_at` may leave out the offset: a source that states no time zone is carried as given, none is assumed, and second 60 is then allowed at any minute. A date alone, or a space for the `T`, fails: a source that gives only a day cannot be imported as a `backfilled` record, since a producer does not make up the time.
- A claimed `time_rung: "witnessed"` with no `corroborates_source_time` reference whose `digest_alg` is SHA-256 or SHA-384 and whose `digest` is lower-case hex of that algorithm's length (`provenance_time_rung_overclaim`, check 9). One such reference is enough. A Capsule that claims no rung still passes, but without such a reference its derived `provenance_time_rung` is now `self_attested`, not `witnessed`.
- A `references` entry of type `agent-action-capsule` or `agent-action-capsule-reanchor` whose `digest` is not 64 lower-case hex digits for SHA-256 or 96 for SHA-384 (`reference_malformed`, check 1), and a `provenance_mode.source_ref` of these types likewise (`provenance_mode_source_ref_malformed`, check 9). The re-anchor type is no longer reported as unresolved.
- A Capsule that declares a `digest_alg`, which this package does not implement, over a 64-hex SHA-256 ID (`digest_alg_unsupported`, check 1). No ID is computed for it, and none can be sealed (the new `CanonicalError::UnsupportedDigestAlg`, which an exhaustive `match` must name).
- JSON text in which an object, at any depth, holds one member name twice: `decode_capsule_json` and the Evidence Bundle producer refuse it. Bundle fragments and receipts are read as before. Code that read other JSON with `decode_capsule_json` uses the new `verify::decode_json`, which keeps the last of the two, as `decode_capsule_json` did.

**Records you checked with an older version.** Two kinds of signed record read as `authored` there and are `invalid` now. Check again what you accepted: verify it with this version.

- A record that declares a `digest_alg` such as SHA-384 while its signature is over the SHA-256 ID. Accepted up to python 0.28.0, ts 0.27.0, go v0.38.0 and crate 0.25.0. Only the holder of the signing key can make one.
- A record signed under an Ed25519 key of small order, for which anyone can make a signature. Accepted up to python 0.21.0 with `scitt-cose` before 0.7.0, up to ts 0.19.0, up to go v0.28.0 and up to crate 0.17.0. In TypeScript it depended on the Node.js version you had: treat such a record as accepted. Refused since python 0.22.0, ts 0.20.0, go v0.29.0 and crate 0.18.0, whatever the `scitt-cose` package or Node.js.

A program that still uses an older version of this library accepts these records until it updates.

**Other changes.**

- The record signature check follows the record's `digest_alg` (#1221): `envelope::verify_record_signature` grades a signed record that declares one `invalid`, since this crate does not implement SHA-384 Capsules and check 1 refuses the record. A record without `digest_alg` keeps its verdict.
- An errored Capsule that carries no `effect` member passes, as before, with the new informational finding `errored_effect_unknown` (check 4): whether the effect happened is not known, and it may have happened in part. Its derived `effect_mode` is now `dispatched_unconfirmed`, not `not_applicable`, so nobody reads it as "nothing happened". `effect: null` fails.
- Checks 1, 2 and 6 follow the Capsule draft where the four verifiers differed from it (#1214). `ok` does not change; which findings a refused Capsule gets does. A malformed `capsule_id` no longer stops the recomputation: the result carries the recomputed ID, and check 2 fails (`capsule_id_mismatch`) as well as check 1. A `chain` without `relation`, or with a malformed `parent_capsule_id`, fails check 1, not check 6. Without a store, check 6 now fails only for a `references` entry that repeats the chain parent.
- An unregistered `domain` or `provenance` value gives the informational finding Python gives (`domain_unknown_value`, `provenance_unknown_value`; none for a value that starts with `x-`). Reported by @actaseal (#1201).
- Takes `checkpointed-local-log` `>=0.18.0, <0.20` (was `>=0.18.0, <0.19`). Tested with the published 0.18.0 and with the source of 0.19.0, which refuses more: an empty issuer or subject, another encoding, claims out of order. With the `bundle` or `inference-history` feature it requires `evidence-request` 0.15. `bundle::TrustedKey` is `checkpointed-local-log`'s type: a program that makes one uses the re-exported type, or the same `checkpointed-local-log` version as this crate.

Pull requests: #1215, #1216, #1218, #1221.

## 0.25.0 — 2026-12-27

- Evidence Bundles whose checkpoint is in the draft -01 claims form still pass: the signature is checked
  by `checkpointed-local-log`'s named read, and the checkpoint claim, interval coverage, per-record
  membership and a parent log witness that rests on it carry `checkpoint_earlier_form`. A composed History
  member whose anchor checkpoint is in that form reads `earlier-form` (never `verified`), keeps its join
  view, and every join derived from it carries the finding. A join whose key was read from such a
  checkpoint carries it too (#1198).
- Requires `checkpointed-local-log` `>=0.18.0, <0.19` with the `bundle` feature, which has the named read.
  The crate re-exports its types, so a program must use one version of it with them.

## 0.24.0 — 2026-12-26

- **Breaking.** `agent-action-capsule` and `evidence-request` require `checkpointed-local-log` `>=0.15.0, <0.17` (was 0.14). Both re-export its `TrustedKey`, and `agent-action-capsule` takes its backend traits, so a program must use one version of it with them. Neither crate creates a log, so what they write does not change; a log an application creates with 0.15 or later in the memory, JSONL or SQLite store gets the `mmr-profile-01` leaf unless it names `cll-02`, and a Bundle built from it names that leaf.

## 0.23.0 — 2026-12-25

**New:** Bundles over a log with the new entry hash (`mmr-profile-01`) can be read and built. A `ProofSource` of your own states the format with `leaf_format()`; without it the log is taken to have `cll-02` leaves. Strict findings gain `leaf_format_invalid`.

**Breaking:** the `bundle` feature builds with checkpointed-local-log 0.14 (from 0.13), whose types appear in its API (`bundle::TrustedKey`), and with evidence-request 0.13.

- **Breaking.** A `composed/v1` carried History is checked under `evidence-interop/3` only; an envelope naming a superseded identifier is `signature_unverified`. ([#1023](https://github.com/action-state-group/agent-action-capsule/issues/1023))

- The canonicalizer's float and unsafe-integer errors name the field's JSON path (`float at $.a.b[1]: ...`); before, the path was empty. A member name that is empty or holds `.`, `[`, `]`, a quote, a backslash or a control character is written quoted (`$["a.b"]`). The same holds in Go (`go/canonical`). ([capsule-evidence#1204](https://github.com/action-state-group/capsule-evidence/issues/1204))

- docs: `README.md` names `checkpointed-local-log` 0.14, the version the `bundle` feature depends on, as the source of `bundle::TrustedKey`.

- The crate verifies a person signature (`spec/person-signature-v0.md` §6) behind the new
  `person-signature` feature: `person_signature::verify_person_signatures` (#1108).

- **Breaking.** Rust `verify_bundle_strict` reads the `record-keys/v1` extension: an ML-DSA record signature verifies under a key the Bundle carries, `key_source` says whether the key came from the caller or the Bundle, and `record_keys` reports the entries it ignored. `RecordResult` and `StrictVerificationResult` gain a field each, so code that builds them by name needs them.

- **Breaking.** The Bundle builders add `record-keys/v1`: each of the caller's ML-DSA keys that a carried record's signature names, once, at most 16; `left_out_record_keys` (a new field of `BuildOptions` and `UnprovenOptions`) reports the rest. This changes the bundle digest of a Bundle built with ML-DSA keys.

## 0.22.0 — 2026-12-21

Tag `crates/agent-action-capsule-v0.22.0`. Everything after `crates/agent-action-capsule-v0.21.0`. Pull requests: #1045, #1047, #1065, #1074.

- **Breaking:** the `bundle` feature moves to checkpointed-local-log 0.13 (from 0.12), the version evidence-request's keyed history card check needs. A caller that passes its own CLL backend to `proof_source_from_cll` (CLL's `EntrySource` and `CheckpointStateStore`) must move to 0.13 too. So must a caller that builds `bundle::TrustedKey`, which is CLL's type, from its own CLL dependency, or it can use `bundle::TrustedKey` itself. Nothing else changes for the Bundle, and there is no wire or specification change ([#1068](https://github.com/action-state-group/agent-action-capsule/issues/1068)).

- Tests and doc comments only. The JSON decoder and the Bundle fragment reader are tested against every `vectors/json-encoding/` case: they refuse a byte order mark, UTF-16, UTF-32 and invalid UTF-8, and read the rest (#1045). The Capsule decoder and `verify` are tested together to refuse non-integer numbers and lone surrogate escapes (#1047). `BuildOptions.producer_key` is documented as the Ed25519 key the producer countersigns with, and a new test builds and strictly verifies a Bundle over ML-DSA records (#1065).

## 0.21.0 — 2026-12-18

Tag `crates/agent-action-capsule-v0.21.0`. Everything after `crates/agent-action-capsule-v0.20.0`. Pull requests: #1005, #1025, #1026.

- Rust: `agent-action-capsule` and `evidence-request` require checkpointed-local-log 0.12 (from 0.10, the version the published 0.20.0 used), so the Rust conformance job builds against checkpointed-local-log main again (#1024). The Bundle checkpoint path now reads the -04 commitment form its vectors carry. The interop profiles v0 to v2 still read CLL -01 only: `anchor_inclusion` has its own decoder and refuses concatenated peaks (#1016), and the profile test fixture now uses cll's `checkpoint_to_cose_legacy` writer. There is no wire or specification change.

- verify: the Go, Python, Rust and TypeScript verifiers report `field_not_string` (check 1) for a non-string top-level `decision_id`, as for `epoch_id`. A Capsule without the field is unchanged; one that carried a non-string `decision_id` now fails. Three `vectors/capsule/` cases cover it: a no-effect Capsule carrying it, a tampered copy (check 2) and a non-string value (check 1); the TypeScript runner now compares each finding's check and severity as well as its code (#1021).

## 0.20.0 — 2026-12-16

Tag `crates/agent-action-capsule-v0.20.0`. Everything after `crates/agent-action-capsule-v0.19.0`. Pull requests: #991, #995 (COSE alg -19).

- Go (`inferencehistory`) and Rust (`inference_history`): `inference-service-history/4` and a closed list of check kinds for the optional count members of a Standard History (#990; evidencebook `spec/inference-service-history-profile-v0.md` §4.3, §5.3, §5.4). `/4` is `/3` plus the optional member `receipt_audit_counts` (check `receipt_audit`, signed by `requesting_node`, unit `receipt_audits`): per period one cell for `passed` and one for `failed`, dimension `{"result"}` alone, no model and no total, withheld `below_floor` under the floor, labelled `self_reported` and never added to the referee count. `verdict_counts` is unchanged, so a definition that names only it keeps its digest and its count; each member names exactly its own check and signer, a definition may carry either member or both, and before `/4` a member of that name is the host's own (Rust refuses it at `definition_form`, Go leaves it unread).
- **Breaking**, Rust: `PROFILE_4`, `CheckKind`, `KINDS`, `REFEREE_VERDICT`, `RECEIPT_AUDIT` and `AUDIT_RESULTS` are new, `Counts` gains `audits`, `Definition::has_receipt_audit_counts` reads the member, `receipt_audit_counts` derives it from the results of the audits the caller counts, and `artifact_with_members` builds an artifact that carries any of the kinds. `artifact`, `artifact_with_verdicts` and their witnessed forms refuse (`capacity_exceeded`) a definition that also counts audits.
- Go: `Profile4` is new, `period_fixed` covers each kind's member, and `receipt_audits` joins the unit list.

- go, ts, python, rust, evidence-request: every COSE receipt verifier accepts alg -19 (Ed25519, RFC 9864) beside -8 (EdDSA). A -19 receipt is held to an Ed25519 key and to the same strict Ed25519 check as -8; a -8 receipt verifies as before. This covers the witness receipts (`VerifyCOSEReceipt`, `VerifyCOSEReceiptUnder`, the anchor and re-anchor paths, `verify_transparent`, the anchor client) and the OKP COSE_Key `alg` label. Producer Envelopes stay at -8 (AAC draft -07): `-19` is a receipt-only alias and an envelope carrying it is still `envelope_algorithm_mismatch`. python: the `transparent`, `anchor` and `dev` extras need scitt-cose `>=0.6.0`, the first release that verifies an Ed25519 receipt under -19. New shared vectors: `pos-witness-cll-alg-19`, `neg-witness-cll-alg-19-bad-signature` and `neg-witness-cll-alg-19-small-order-key` in `vectors/bundle/strict/`, and five `*ed25519-19*` cases in `vectors/anchor-witness-v1/`. The witness itself keeps emitting -8 until these are released (#994).

## 0.19.0 — 2026-12-15

Tag `crates/agent-action-capsule-v0.19.0`.

- **Breaking:** moves to checkpointed-local-log 0.10 (from 0.9): a caller that passes its own CLL backend to `proof_source_from_cll` must move to 0.10 too.
- Go (`inferencehistory`) and Rust (`inference_history`): `inference-service-history/3` (evidencebook `spec/inference-service-history-profile-v0.md` §4.1, §5.2, §8.2, §8.4, §8.5), `/2` plus the artifact member `witness_named`, with every rule of `/2` kept (#977). A `/3` definition's `reads` ends with `WitnessRead` and it lists no member named `witness_named`; a `/3` artifact carries `witness_named` as a boolean outside `declared`, and a `/2` or earlier artifact carrying a `witness_named` its definition does not list fails `artifact_form`.
- **Breaking**, Rust: `PROFILE_3` and `WITNESS_READ` are new, and `Counts` gains `witness_named`. `artifact_witnessed` and `artifact_with_verdicts_witnessed` build a `/3` artifact from the node's `witness_named` value at the anchor and refuse `policy_declined` where it holds none; `artifact` and `artifact_with_verdicts` on a `/3` definition do too, and an earlier revision's artifacts are unchanged. The Rust library has no envelope or receipt layer, so the receipts a reply carries beside the envelope stay with its caller.
- Bundle strict verification: a checkpoint that checkpointed-local-log refuses only for the key order of its claims now has its stated copies, and the completeness certificate's `log_id`, held to the signed claims as a verified checkpoint's are. Only a Bundle whose copies match still reads `checkpoint_claims_not_deterministic`; a copy that differs or is missing gets `checkpoint_field_mismatch:<name>` or `checkpoint_field_missing:<name>`. Needs checkpointed-local-log's `checkpoint_outcome_detail` (#978).

## 0.18.0 — 2026-12-14

Tag `crates/agent-action-capsule-v0.18.0`.

- **Breaking:** moves to checkpointed-local-log 0.9 (from 0.8): a caller that passes its own CLL backend to `proof_source_from_cll` must move to 0.9 too. The `evidence-request` dependency range is `>=0.4.0, <0.10.0` (was `<0.9.0`), so evidence-request 0.9.0 (the `p256` controller-binding key type) resolves.
- Ed25519 verification refuses a key of small order, in any encoding of the eight points, on the producer envelope and COSE key paths of the Python, Go, Rust and TypeScript libraries, and the Go evidence-request reply verifiers (`VerifySignature`, `Envelope.Verify`, `Refusal.VerifyUnder`, `CheckRefusalUnder`) now verify under strict Ed25519 as `evidence-interop/2` requires and the Python and Rust implementations already did. Before, such a key verified a forged signature over any message on those paths (agent-action-capsule#322).
- **Breaking**, strict verification (Python, Go, TypeScript and Rust): a checkpoint whose signature holds (with no key list, or under a covering key) but whose claims are not in deterministic CBOR key order, as checkpointed-local-log (Rust) 0.2.0 and earlier wrote them, now fails the strict checkpoint claim as `checkpoint_claims_not_deterministic` instead of `checkpoint_signature_malformed` (#939). The Bundle is still refused (verdict `INVALID`); the finding tells the reader it is the encoding, never tampering. With an empty key list, or a signature that does not hold, the claim is `checkpoint_signature_malformed` as before. A parent-log-witness checkpoint out of key order still reads as malformed. The TypeScript verification page says: "Not valid: the signature holds, but the checkpoint's claims are not in deterministic CBOR order, as the format requires. checkpointed-local-log (Rust) 0.2.0 and earlier wrote this order. Nothing here shows the content was changed after signing." Pins moved by hand because the code needs the new outcome: checkpointed-local-log go v0.7.0, python 0.13.0 (`bundle` extra `>=0.13.0`), ts 0.7.0 and crate 0.9.0 (both Rust crates). New shared vectors: `eddsa-claims-out-of-order-*` in `checkpoint_outcomes` of `vectors/bundle/strict/`, and `neg-earlier-checkpoint-claims-out-of-order` and `neg-parent-checkpoint-claims-out-of-order` in `vectors/bundle/parent-log-witness/`.
- **Breaking**, verification (Python, Go, TypeScript and Rust): an empty-history Bundle whose `checkpoint` is present but not an object (a string, `null` or an array) now fails graph closure with `checkpoint_authentication_invalid`, as a stated `null` `cose` already did, instead of reading as an absent checkpoint with a history of state `none` (#960). A Bundle with no `checkpoint` member is unchanged. New shared vectors: `empty-records-with-string-checkpoint`, `empty-records-with-null-checkpoint` and `empty-records-with-array-checkpoint` in `vectors/bundle/verifier-batch/`.
- **Breaking**, strict verification (Python, Go, TypeScript and Rust): a `checkpoint.cose` that is present with JSON `null` now fails the strict checkpoint claim as `checkpoint_signature_malformed`, as plain verification already read it, instead of reading as an absent signature (`withheld`, `checkpoint_signature_absent`) (#950). A Bundle with no `cose` member is unchanged. Verdicts that change: a range Bundle was already `INVALID` through its interval and membership claims and stays so with the checkpoint claim now failed; a Bundle whose `completeness.selection` the verifier does not implement was `INCOMPLETE` and is now `INVALID`; a producer selection's per-record membership over a `null` is now `withheld` (`checkpoint_unverified`), or `fail` (`completeness_certificate_invalid`) when its certificate carries a range member without a range, as over any other malformed `cose`; plain verification still reports a bad proof. New shared vectors: `checkpoint-cose-null-unknown-selection` and `checkpoint-cose-null-selected-bad-proof` in `vectors/bundle/strict/`.
- **Breaking:** plain Evidence Bundle verification (Python, Go, TypeScript and Rust) no longer passes interval coverage or per-record membership over a checkpoint with no signature (`checkpoint.cose` absent) (#910). A claim whose proofs hold is now `withheld` with `checkpoint_unverified`, as it already was in strict mode, for range and producer-selected Bundles alike. A producer selection's interval coverage now also carries `checkpoint_unverified` whenever its checkpoint was not authenticated, and it is then never verified, even when its only failure is a record not yet checkpointed.
- What still fails over such a checkpoint: a proof that does not hold. `checkpoint.cose: null` is not an absent signature but a bad one in plain verification: a range Bundle's two claims fail, and a producer selection's per-record membership fails.
- Controller Binding v0 adds the `p256` key type (agent-action-capsule#948): a P-256 key identifier is the SEC 1 compressed point as 66 lowercase hexadecimal characters starting `02` or `03`, and the key signs with ECDSA P-256 and SHA-256 over the same signed octets an `ed25519` key signs, `sig` being r || s as 128 lowercase hexadecimal characters with s at most n/2 (low-S; DER and the high-S twin do not verify). A record naming a `p256` key carries a `nonce` of at least 32 lowercase hexadecimal characters, as a `bip340` one does (§9.5). A key in another form is malformed; a key in its form that is not a curve point, and every signature defect, fail `controller_binding_signatures`. The Go, Python, TypeScript and Rust verifiers implement it (Python and TypeScript in plain integer arithmetic; Rust through `p256` 0.13 under `evidence-request`'s `controller-binding` feature), `vectors/controller-binding-v0/` gains 23 cases, every earlier case unchanged, and the provisional key type registry lists `p256`. A P-256 signature over other octets, such as a JWS signing input or a WebAuthn assertion, is not a binding signature: the key holders sign the record itself.

## 0.17.0 — 2026-12-11

Tag `crates/agent-action-capsule-v0.17.0`.

- **Breaking**: moves to checkpointed-local-log 0.8 (from 0.6). A caller that passes its own CLL backend to `proof_source_from_cll` must move to 0.8 too.
- **Breaking**, checkpoints: checkpointed-local-log 0.8 refuses more checkpoint statements than earlier releases, so a Bundle that verified before can now fail. Among them: a checkpoint whose claims are not in deterministic CBOR order, as the checkpointed-local-log crate 0.2.0 and earlier signed them; a protected header not in its shortest encoding, which was accepted when no key list was given; and an `issued_at` that is not an RFC 3339 date-time with upper-case `T` and `Z`. The full list is in the checkpointed-local-log changelog. A checkpoint with claims out of that order reads `checkpoint_signature_malformed`: **its signature holds; this is the encoding, not a sign of tampering.** A finding of its own follows checkpointed-local-log#299.
- A checkpoint of the same size as the one before it, with the same commitment and no consistency proof, now verifies; one of equal size that carries a proof is refused.
- **Breaking:** the embedded registry no longer lists `standard_history/1` to `/5` or the `adjudicated` predicate, whose definitions moved, and `key-continuous-since` no longer lists a Standard History card as a source ([#853](https://github.com/action-state-group/agent-action-capsule/issues/853)).
- Evidence Bundle verification and building take the caller's checkpoint keys (the `_with_checkpoint_keys` entry points, `bundle::TrustedKey`), so a Bundle whose log signs checkpoints with ML-DSA-65 or ML-DSA-87 can be verified ([#890](https://github.com/action-state-group/agent-action-capsule/issues/890)).
- **Verdict change**: a checkpoint no key covers was not checked, so it is no longer reported as failed: strict mode gives `INCOMPLETE` with the `checkpoint` claim withheld as `checkpoint_unverified`, and plain coverage and membership are `withheld`, as is a `parent-log-witness/v1` block whose only obstacle is such a checkpoint ([#907](https://github.com/action-state-group/agent-action-capsule/issues/907)). A viewer or other consumer must not treat anything short of `VALID` as checked.
- **Verdict change**: under such a checkpoint, a Bundle with a completeness certificate whose `log_id` and `checkpoint.log_id` are not the same string is `INVALID` with `checkpoint_field_mismatch:log_id` ([#915](https://github.com/action-state-group/agent-action-capsule/issues/915)).
- An ML-DSA record whose envelope `kid` no candidate COSE_Key matches (`envelope_key_unresolved`) now grades the new `envelope::UNCHECKED` (`"unchecked"`), a check that could not run, instead of `INVALID`, when `key_id` could name that key, as AAC -07 Key discovery requires ([#859](https://github.com/action-state-group/agent-action-capsule/issues/859)).
  - Its message says the key was not resolved, and the "tampered or forged" text is gone for both key codes ([#858](https://github.com/action-state-group/agent-action-capsule/issues/858)).
  - `envelope_key_mismatch` stays `INVALID` and says "key error".
  - Strict Bundle verification reports `producer_signature_unchecked:<capsule_id>`, and the `signatures` claim is withheld (`INCOMPLETE`), or fails with `require_signature`.
  - `build_unproven_bundle` now carries such a record instead of refusing it.

- The settlement check verifies ML-DSA legs ([#911](https://github.com/action-state-group/agent-action-capsule/issues/911)), an extension beyond AAC -06, which has Ed25519 only (the next revision of the AAC draft defines it): the new `settlement::verify_settlements_with_keys` takes candidate keys for ML-DSA-65 and ML-DSA-87 legs; `verify_settlements` and `SettlementOptions` keep their signatures.
  - The report's `keys` and the key policy name an ML-DSA key by its SHA-256 COSE Key Thumbprint (for ML-DSA-87 the policy may use the SHA-384 one).
  - An ML-DSA leg no candidate covers is now `envelope_key_unresolved` instead of `envelope_invalid`, and counts toward no payment.

- **Breaking**, check 6: an object in the store counts as a chain parent only when its content matches the `capsule_id` it carries; one that does not is the new error `chain_parent_invalid`, and a `duplicates` child of such a parent is no longer collapsed. A bare id string is accepted as asserted by the caller ([#338](https://github.com/action-state-group/agent-action-capsule/issues/338)).
- **Verdict change** (a caller gating on `INVALID` no longer stops these), Evidence Bundle strict verification: a well-formed empty-history Bundle is `INCOMPLETE`, not `INVALID`, with its record, signature, coverage and membership claims `withheld` `no_records` ([#925](https://github.com/action-state-group/agent-action-capsule/issues/925)). An empty history whose `checkpoint.cose` is `null` stays `INVALID`, and plain verification now reports it as `checkpoint_authentication_invalid` with no history.
- Per-record membership findings follow records order when two records claim one `seq` ([#399](https://github.com/action-state-group/agent-action-capsule/issues/399)).
- Inference-service history: a `period_counts` table with a total and no dimension cell is accepted under `inference-service-history/0`, as in Go and Python ([#725](https://github.com/action-state-group/agent-action-capsule/issues/725)).

## 0.16.0 — 2026-12-08

Tag `crates/agent-action-capsule-v0.16.0`.

- `bundle`: `verify_bundle_strict_with_keys` takes caller-supplied candidate COSE_Keys, so an ML-DSA-65 (-49) or ML-DSA-87 (-50) record in a strict Evidence Bundle verifies with a key the caller supplied (agent-action-capsule#809). `verify_bundle_strict` is unchanged and, having no keys, still reports such a record's signature invalid.

- `bundle`: `verify_bundle_with_keys`, `verify_composed_with_keys`, `build_evidence_bundle_with_keys` and `build_unproven_bundle_with_keys` take caller-supplied candidate keys for ML-DSA-65 (-49) and ML-DSA-87 (-50) records, and `verify_bundle_strict_with_keys` now also uses them in a `composed/v1` block. For such a record read from a store, `build_evidence_bundle_with_keys` writes `key_id` as the thumbprint its envelope's `kid` carries. A `same_key` join compares the key that verified, so the SHA-256 and SHA-384 thumbprints of one ML-DSA-87 key join, as bundle -04 states (#832). The existing entries and Ed25519 records are unchanged. ([#829](https://github.com/action-state-group/agent-action-capsule/issues/829))

- `bundle`: a `composed/v1` agreement between two members whose producer signatures verify under one public key is `redundant` (reason `same_key`), whatever `key_id` each states. ([#836](https://github.com/action-state-group/agent-action-capsule/issues/836))

- `disclosure`: the Disclosure Envelope builder and verifier and the plain disclosure policy file's entry point (agent-action-capsule#794), at parity with Go, Python and TypeScript on `vectors/disclosure-envelope/` and `vectors/disclosure-policy/`. `build` and `verify_envelope` apply DE-1 through DE-3 with the shared finding codes; `parse_policy` validates the whole policy file, and `build_from_policy` selects exactly one recipient and refuses an unknown, empty or ambiguous recipient, a malformed policy or a member the record lacks with the shared `policy_*` code and no envelope. The module is now public and no longer needs the `bundle` feature.

- `inference_history`: `inference-service-history/2` (agent-action-capsule#672). `Definition` accepts `PROFILE_2`. Under `/2`, a derived table also withholds its total as `complementary` where one model is withheld under the floor beside its partner and the bounds on the two leave one value for it. `check_artifact` refuses a published total in that shape that leaves one value or none, and a withheld `complementary` total beside one model under the floor without its partner. `/0` and `/1` derivation and checks are unchanged.

- `envelope`: the Producer Envelope verifier accepts ML-DSA-65 (-49) and ML-DSA-87 (-50) as well as EdDSA (-8), at parity with Go on `vectors/pq-mldsa/envelope/` (agent-action-capsule#808). `verify_with_keys` takes caller-supplied candidate COSE_Keys and selects the one whose RFC 9679 COSE Key Thumbprint equals `kid` (under SHA-256, or under SHA-384 when `kid` is 48 bytes, the CNSA 2.0 profile, -50 only), with the shared codes `envelope_key_unresolved` and `envelope_key_mismatch`; the envelope size bound is now 8192 bytes, so an envelope of 4097 to 8192 bytes no longer gets `envelope_too_large`. `verify` still verifies -8 as before; given a -49 or -50 envelope it reports the first failing check, `envelope_key_unresolved` when the envelope is otherwise well formed. `VerificationResult` gains `alg`. `verify_record_signature_with_keys` binds a record's `key_id` to that thumbprint for -49 and -50. New `cosekey` module (COSE_Key parsing, thumbprints), and a dependency on RustCrypto `ml-dsa` 0.1.2.

- `disclosure`: the builders refuse an envelope whose own JSON text would nest past the shared 128-level limit, check members in sorted order, and `build` and `build_from_policy` no longer overflow the stack when they refuse a too-deep input (agent-action-capsule#797, agent-action-capsule#799).

- The embedded registry adds the derivation `standard_history/5` (agent-action-capsule#682), marks `standard_history/3` and `/4` deprecated in favour of it (agent-action-capsule#708), and registers the `citation_purpose` value `checkpoint_equivocation` (agent-action-capsule#732).

## 0.15.0 — 2026-11-27

Tag `crates/agent-action-capsule-v0.15.0`. Consumer: Mesh-LLM/capsules-plugin#335 (`inference-service-history/1`).

- `bundle::composed`: Evidence Bundle -03 member keys under `controller_binding` and `same_key` (agent-action-capsule#663), at parity with Python, Go and TypeScript on `vectors/bundle/composed-key-source/`.

- Check 8 reports a well-formed `references` entry whose `type` is not `agent-action-capsule` as
  the informational finding `reference_type_unresolved` (CPB Unresolved, cause `context`; never a
  rejection), matching draft-06 and the other verifiers (#412).
- Removed: the embedded `data/cpb_provisional.json`, `registries::provisional_values`,
  `registries::ProvisionalValues`, the check-8 `registry_snapshot_unavailable` warning and the
  check-8 `known_provisional_registry_value` finding (#418).
  The embedded snapshot listed no capsule field values, so no input produced that finding.

- `verify_store` and `verify` with a store enforce the deferral binding rule of the -06 in-tree
  draft (AAC#321). A `supersedes` over an open or `expired` parent carries the parent's
  `action_id`. An `executed` closure, and any Capsule in that chain that carries an Effect Record,
  carries the `effect.type` and `request_digest` of the first Effect Record up the chain of open
  and `expired` parents. Each Capsule on that chain is found by recomputed `capsule_id`. Codes `supersedes_action_mismatch`,
  `supersedes_effect_type_mismatch`, `supersedes_request_digest_mismatch` (check 6, error) and
  `deferral_binding_not_evaluated` (check 6, info); a violating closure is never the authoritative
  supersedes. Passes the new `vectors/capsule/` store cases.

- `bundle`: the Evidence Bundle -03 `composed/v1` carried signature profiles (agent-action-capsule#676): `verify_carried_refusal` and `verify_carried_response` for `ComposedOptions`, plus one function per profile, at parity with Python, Go and TypeScript on `vectors/bundle/composed-signature-profiles/`.

- `inference_history`: `inference-service-history/1` (agent-action-capsule#616). `Definition` accepts a definition naming `PROFILE_0` or `PROFILE_1` and reports it with `profile()`. Under `/1` the derived `period_counts` and verdict tables withhold a total that pins two or more models withheld under the floor as `complementary`, even when it is under the floor too, and `check_artifact` refuses a published one, a published total short of one per withheld model or past `floor` − 1 per model where every withheld one is under the floor, a model withheld under a floor of 1, and a total withheld `complementary` beside fewer than two models under the floor. `/0` derivation and checks are unchanged.

- The embedded `data/REGISTRY.md` follows the spec registry. It gains the Evidence Bundle -03 `controller_binding` and `same_key` join bases (#663, #666) and the composed/v1 carried signature profiles (#676, #678). It gains the Evidence Layer -01 link types `amends`, `disputes` and `resolves` and §20 "Evidence Layer retention state" (#661). Its §16 gains "Deprecated derivations" (agent-action-capsule#706, #710): `history_card/1` as an asked form, and `standard_history/2`.

## 0.14.0 — 2026-11-22

Tag `crates/agent-action-capsule-v0.14.0`.

- `bundle::composed`: Evidence Bundle -03 History members and the `same_key` join basis (agent-action-capsule#537, #664), at parity with Python, Go and TypeScript on `vectors/bundle/composed-history/`. Consumer: Mesh-LLM/capsules-plugin#331.

## 0.13.0 — 2026-11-21

Tag `crates/agent-action-capsule-v0.13.0`.

- The optional `evidence-request` dependency accepts `>=0.4.0, <0.9.0`, so the workspace builds against `evidence-request` 0.8.0 (`checkpoint_range`, AAC#645).
- Registry data only, no code change: the embedded `cpb_provisional.json` is re-vendored from `scitt-payload-binding@b4af581` (#643), and the embedded `data/REGISTRY.md` gains the `standard_history/4` row (#636).
- `witness::check_card_registered` and `witness::check_card_statement` (feature `strict`): the
  `card_registered` check of `spec/standard-history-v0.md` §13 (#639) over card statements beside a
  Standard History card, passing `vectors/card-registration-v0/`.

## 0.12.0 — 2026-11-17

Tag `crates/agent-action-capsule-v0.12.0`.

- The optional `evidence-request` dependency accepts `>=0.4.0, <0.8.0`, so the workspace builds against `evidence-request` 0.7.0 (history_card/2, action-state-group/agent-action-capsule#630). No code change. The vendored `data/REGISTRY.md` gains the `history_card/2` row (§16).

## 0.11.0 — 2026-11-17

Tag `crates/agent-action-capsule-v0.11.0`.

- Breaking for consumers of the `bundle` feature (and `strict`, which turns it on): `checkpointed-local-log` moves from 0.5.0 to 0.6.0 (CLL -02: the checkpoint CWT `sub` is the bare log id; readers still accept the old `<log_id>#<mmr_size>` form; action-state-group/agent-action-capsule#611), so the CLL types in the public API are 0.6.0's. Upgrade `checkpointed-local-log` alongside this crate.
- The optional `evidence-request` dependency accepts `>=0.4.0, <0.7.0` (it was `0.4.0`), so the workspace builds against `evidence-request` 0.5.0 and 0.6.0 (first widened to `<0.6.0` in commit c46c174b, to `<0.7.0` in action-state-group/agent-action-capsule#618). No code change.
- `inference_history` derives and checks the optional `verdict_counts` member of a Standard definition (ISH §4.3, §5.3): `Definition::has_verdict_counts`, `verdict_counts`, `artifact_with_verdicts` and `VERDICT_RESULTS`, with `Counts::verdicts` and the checks `period_alignment` and `period_floor` over each result's table. `artifact` refuses a definition that carries the member. A definition without it, and its artifacts, are unchanged. `Counts` gains a field. Cross-language vectors for verdict counts follow the spec text (action-state-group/agent-action-capsule#615; spec #614).
- `inference_history::check_artifact` names the History property (`artifact_form`) in the errors it returned unnamed (action-state-group/agent-action-capsule#617).
- Registry data only, no code change: the embedded `cpb_provisional.json` is re-vendored, dropping the withdrawn `jcs-n` context and the `mesh-inference-exchange` field values it no longer needs (action-state-group/agent-action-capsule#601, #605).
- `envelope::verify_record_signature` recomputes a record's Capsule ID under `jcs` only. A record with no `canonicalization_id`, a `null` one, or the withdrawn `jcs-n` is `invalid`; before, all three were read as `jcs-n` and could be `authored`. Breaking for records signed over a `jcs-n` Capsule ID. `canonical::normalize` stays as a public helper. The shared strict-Bundle vectors change as the root changelog says. ([capsule-emit#447](https://github.com/action-state-group/capsule-emit/issues/447))

## 0.10.0 — 2026-11-06

Tag `crates/agent-action-capsule-v0.10.0`.

- New in strict Bundle verification (action-state-group/agent-action-capsule#347, #572): a `parent-log-witness/v1` extension block is checked under the caller's witness directory and reported beside the claims as `parent_witness`; only a failure changes the verdict. A Bundle without the block verifies as before. Breaking at source level: `StrictVerificationResult` gains the public field `parent_witness`, so struct literals and exhaustive patterns must change. For a Bundle with the block, that kind's entry in `base.extensions` now carries the block's status (`pass`, `withheld` or `fail`) instead of `uninterpreted`. New exports in `bundle` (feature `strict`): `verify_parent_log_witness`, `ParentWitnessResult`, `ParentWitnessExtent`, `PARENT_LOG_WITNESS_KIND`, `PARENT_WITNESS_MAX_PATH`.
- `data/REGISTRY.md` lists `standard_history/2`, which counts deals with no recorded amount (action-state-group/agent-action-capsule#569). Registry data only, no code change.
- `settlement`: `wrapped_resigned` reads a signature under the leg key with the cofactored equation, any canonical R, a key not of small order and S below L, as settlement -01 §8 rule 3 states (AAC#494, #553). Before, it used `verify_strict`, so a sealer that re-signed with its own key and an R of small or mixed order escaped the check. The `settlement` feature now depends on `curve25519-dalek` 4, the version `ed25519-dalek` 2 already builds on. Two new settlement vectors (26 cases).
- Breaking for consumers of the `bundle` feature (and `strict`, which turns it on): `checkpointed-local-log` moves from 0.4.0 to 0.5.0 (action-state-group/agent-action-capsule#594), so the CLL types in the public API are 0.5.0's (the `cll::log::EntrySource` and `CheckpointStateStore` backend that `bundle::proof_source_from_cll` takes, and `cll::checkpoint::DecodedCheckpointCose`), and a CLL 0.4.0 backend no longer compiles against it. This bump needs no code change in this crate and no wire or normative change.

## 0.9.0 — 2026-11-02

Tag `crates/agent-action-capsule-v0.9.0`.

- New `inference-history` feature and `inference_history` module (action-state-group/agent-action-capsule#558): derives and checks the Standard level of `inference-service-history/0` (`spec/inference-service-history-profile-v0.md`) under any Standard definition: `Definition::from_document` (ISH §8.3 `definition_form`), `period_counts`, `artifact` and `check_artifact` (`definition_binding`, `period_alignment`, `period_anchor`, `period_floor`, the coverage declaration, `history_card_digest`). Passes the Standard cases of `vectors/inference-service-history-v0` and `-interop-v1`. No wire or normative change; additive.

## 0.8.0 — 2026-10-31

Tag `crates/agent-action-capsule-v0.8.0`.

- Breaking for consumers of the `bundle` and `strict` features: `checkpointed-local-log` moves from 0.3.1 to 0.4.0, so the CLL types in the public API are 0.4.0's (the `cll::log::EntrySource` and `CheckpointStateStore` backend that `bundle::producer::proof_source_from_cll` takes, and `cll::checkpoint::DecodedCheckpointCose`), and a CLL 0.3.1 backend no longer compiles against it. CLL 0.4.0 also refuses Ed25519 signatures by small-order keys, which 0.3.1 accepted (checkpointed-local-log#108); `verify_bundle`, the strict path and the producer verify checkpoints through it, so a checkpoint forged that way no longer verifies. No wire or normative change (evidencebook#254 §7.4, AAC#536).

## 0.7.0 — 2026-10-31

Tag `crates/agent-action-capsule-v0.7.0`.

- Rollout gate: no producer may emit `non_record_leaves` until all four verifiers (Go, Python,
  TypeScript, Rust), `capsulectl`, the hosted verify page and Evidencebook have released the check.
  A verifier from this release reads them; a producer's flag for emitting them stays off until each
  of those has released it.
- One stated decoding rule for COSE Receipts (AAC#520): the strict receipt check decodes under the
  receipt encoding rule of `spec/interop-profile-v1.md` §6.2.2 with the crate's own strict reader,
  and verifies the inclusion proof and signature itself. Neither `coset` nor `scitt-cose-receipt` is
  on the path any more: `scitt-cose-receipt` is no longer a dependency, and `coset` only a
  dev-dependency. Changed outcomes: indefinite
  lengths, repeated keys, non-shortest arguments, floats, tags and bignums are refused, as in the other
  languages; a `kid` that is not a byte string, or a content type that is not `type/subtype`, is
  ignored like any unread label instead of refused; a receipt over 10,485,760 octets is refused. The
  reader's repeated-key check is no longer quadratic, which also bounds the anchor check on a large map.
  Passes the 25 new strict vectors and the two renamed float vectors.
- The embedded copy of `REGISTRY.md` cites the base draft's -05 section numbers (AAC#501, closes
  #497).
- Evidence Bundle -02, as the Python reference reads it. Certificate modes:
  `completeness.selection` names the certificate's mode; a producer-selected
  Bundle is no longer a failure in plain mode, and any other value withholds
  interval coverage and per-record membership with
  `bundle::CERTIFICATE_MODE_UNSUPPORTED`. Non-record leaves: a range covers
  padding leaves carried in `completeness_certificate.non_record_leaves`.
  Category coverage: `bundle::check_category_coverage`,
  `bundle::verify_bundle_with` and `CategoryInputs`; the five properties are
  `VerificationResult::category_coverage`, and in strict mode
  (`StrictOptions::category`) a `FAIL` of the form, signature or consistency
  is INVALID. Producer: the optional `ProofSource::leaf_content` (default
  `None`) with `BuildOptions::carry_non_record_leaves`. Breaking: new public struct
  fields (`VerificationResult::category_coverage`, `StrictOptions::category`,
  `BuildOptions::carry_non_record_leaves`): a struct literal needs them, or
  `..Default::default()` where the type has one.
  `bundle::SELECTION_PRODUCER_SELECTED` is now defined with feature `bundle`.
  The `category_coverage` signature verifies under strict Ed25519, the same
  check as the witness receipts (now shared with feature `bundle`).
- The strict receipt check refuses a COSE Receipt whose payload is CBOR undefined (`0xf7`)
  (AAC#519): `coset` reads it as an absent payload, so it was taken as detached. Only null
  (`0xf6`) is detached, as scitt-cose's Python verifier has it. Passes the new strict vector
  `neg-witness-cll-undefined-payload`.

## 0.6.0 — 2026-10-31

Tag `crates/agent-action-capsule-v0.6.0`.

- Witness Receipts over an anchor (feature `strict`, AAC#508):
  `witness::check_anchor_witnessed` runs `anchor_witnessed` of
  `spec/interop-profile-v1.md` §6.2.2 over `cll-witness-receipt` Receipts
  (RFC 9942, RFC9162_SHA256, leaf entry the anchor digest) under a witness
  policy, and passes `vectors/anchor-witness-v1/`.
- Breaking: `canonical::jcs` (and `json_digest`, `compute_capsule_id`) refuses a value nested more
  than 128 levels deep with the new `CanonicalError::TooDeep` instead of recursing, and
  `verify::verify` reports only `verifier_internal_error` for such a Capsule, as Go, Python and
  TypeScript now do. The decoder's limit is unchanged (128); the four implementations now share it
  and `tests/json_nesting.rs` runs the shared `vectors/json-nesting/` (AAC#498).
- Registry predicate table (AAC#496, closes #407): `REGISTRY.md` §19 lists nine predicates
  (`performed`, `acknowledged`, `settled`, `refunded`, `disputed`, `adjudicated(outcome, judge, pack)`,
  `controls-domain`, `key-continuous-since`, `answered-within-deadline`), each with its version,
  allowed sources, unit and work class, and a verifier reports a predicate the table does not list
  as `NOT_CHECKED`. The section is a table, not a registry. The Go, Python and Rust embedded copies
  of `REGISTRY.md` are updated byte for byte.
- Security, settlement: the `wrapped_resigned` check verifies a wrapped JWS
  under the leg key with dalek's `verify_strict`, not `verify`, so a
  small-order key (such as the identity key's forgery, R the identity and
  S = 0) or a small-order R no longer counts as a signature by that key, as
  in Go, Python and TypeScript. dalek's `verify` already refused a
  non-canonical R (#448).

## 0.5.0 — 2026-10-30

Tag `crates/agent-action-capsule-v0.5.0`.

- Security, strict witness receipts (feature `strict`): an EdDSA witness
  receipt now verifies only under strict Ed25519. scitt-cose-receipt 0.1.1
  verifies with dalek's `verify`, which accepts a small-order key, so a
  receipt under a directory row pinning such a key could be forged by
  anyone. The key A and the signature's R must now be canonical and not of
  small order, and S less than L, before that check; the strict vector
  `neg-witness-cll-small-order-key` pins it (#439).
- **Breaking**, strict witness receipts: `WitnessReceiptResult` gains `key_id`,
  `registration_time` and `registration_time_reason`, and `ReceiptCheck`
  gains `registration_time` and `registration_time_reason`, so a struct
  literal must add them. A passing receipt names the directory key id it
  verified under and the protected CWT `iat` its witness signed, or a
  `REASON_` constant saying why it has none, as the strict vectors pin (#392).
- Strict Bundle verification (feature `strict`): `verify_bundle_strict`'s
  `checkpoint` claim also holds the completeness certificate's `log_id`, when
  stated (a `null` counts as stated), to the signed log identifier, and
  reports `checkpoint_field_mismatch:log_id` once when it differs, whatever
  the checkpoint's own copy says. A producer-selected Bundle whose certificate
  names another log was INCOMPLETE and is now INVALID (#380, the strict
  vectors `neg-producer-selected-certificate-log-id`,
  `neg-producer-selected-both-log-ids` and
  `neg-producer-selected-certificate-log-id-null`).
- Witness receipts: a `checkpoint.witnesses` entry is malformed unless every
  member is present, `ts_url`, `entry_hash` and `receipt_b64` are non-empty
  strings, and `receipt_b64` is canonical standard base64. An entry with every
  member and a string `ts_url` that fails one of the new checks (an empty
  `ts_url`, an empty or non-string `entry_hash`, or an empty, non-string or
  non-canonical `receipt_b64`) was read as a receipt. It was withheld when no
  usable key checked it (no directory row, a row without a usable key, or a
  stub), and an empty or non-string `entry_hash` beside a rekor or scrapi
  receipt that verified passed, since only the cll binding reads it. In each
  case the Bundle stayed VALID. It now fails as
  `witness_receipt_malformed:<index>`, with or without a row (#386, the strict
  vectors `neg-witness-malformed-member-no-row`,
  `neg-witness-malformed-members` and `neg-witness-malformed-shapes`).

## 0.4.1

- `verify::verify` does bounded work on hostile numbers. The float and
  unsafe-integer walk writes a path only for a number that fails, where it
  used to build one for every member it visited. It reports at most 64
  `float_in_digest_field` and 64 `unsafe_integer_in_digest_field` findings,
  and each quotes at most 256 characters of its path, then `...`. Verdicts do
  not change, but on a record with more than 64 of either, Rust now lists
  fewer findings than the Go and Python verifiers, which list every one. A
  1 MB record holding 250,000 floats under a 500 KB key used to keep about
  125 GB of path text (250,000 paths of 500 KB each), and now verifies in a
  few times the memory of one parsed copy. `canonical::float_paths` and
  `unsafe_int_paths` still return every path, in full.

## 0.4.0

- Evidence Bundle producer (feature `strict`): `bundle::build_evidence_bundle`
  over a `ProofSource`, `proof_source_from_cll` for a CLL backend and a
  `RecordSource`, and `build_unproven_bundle`. Each Bundle is checked with
  `verify_bundle_strict` and refused when INVALID. Requires
  `checkpointed-local-log` 0.3.1.

## 0.3.0

- `settlement`: a `fee_asset_differs` finding names the leg or legs whose
  fee is in another asset (the payer leg for `routing_fee`, the payee leg
  for `receive_fee`, payer first), not always the payee leg
  (capsule-cli#233, #281).

## 0.2.1

- `settlement`: the `wrapped_resigned` check reads an SD-JWT as the
  issuer-signed JWS before the first `~`, so a re-signed SD-JWT with a
  disclosure (`JWT~disclosure~`) is reported (#280).

## 0.2.0

- Strict Evidence Bundle verification (feature `strict`):
  `bundle::verify_bundle_strict` and the `witness` module, as the Python
  reference's `verify_bundle(..., strict=True)` (#280).
  `envelope::verify_record_signature` and `canonical::normalize` are new.
- The two-party settlement verifier (feature `settlement`):
  `settlement::verify_settlements` (#280).
- `verify_bundle`, `verify_bundle_strict`, `verify_record_signature` and
  `verify_settlements` refuse a caller-built `Value` nested deeper than 128
  levels before any recursive work.

## 0.1.0

- First release. Canonicalization and `capsule_id`, Class 1 verification
  (checks 1-9, `verify_store` with concurrent-supersedes and duplicates),
  the profile registries, Producer Envelope verification, and the Evidence
  Bundle v2 verifier behind the `bundle` feature.
- Replaces the unpublished `aac-bundle` crate (`rust/bundle`). Against it:
  checks 8 and 9 and `provenance_mode` typing are new, so findings now match
  Go and Python in full; negative zero canonicalizes as `0`; float and
  unsafe-integer paths walk keys in byte order without recursion;
  `effect_attestation: null` counts as absent, as in Python and Go; capsules
  and bundle fragments decode through a strict RFC 8259 decoder that keeps an
  object holding `serde_json`'s private number token an object; and
  `checkpointed-local-log` comes from crates.io (0.3).
