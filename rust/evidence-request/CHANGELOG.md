# Changelog

## Unreleased

## evidence-request 0.16.0 — 2026-12-28

- **Breaking.** With the `cll` feature it requires `checkpointed-local-log` `>=0.19.0, <0.20` (was `>=0.18.0, <0.20`), as `agent-action-capsule` 0.27.0 does: one checkpoint could get two verdicts by installed version. The crate re-exports its `TrustedKey`, so a caller that passes this crate a `TrustedKey` of `checkpointed-local-log` 0.18 moves to 0.19 with it.

## 0.15.0 — 2026-12-28

- **Breaking.** With the `cll` feature it requires `checkpointed-local-log` `>=0.18.0, <0.20` (0.14.0 took `>=0.15.0, <0.17`). Tested with the published 0.18.0 and with the source of 0.19.0, which refuses more: an empty issuer or subject, another encoding, claims out of order. The crate re-exports its `TrustedKey`, so a program must use one version of it with both.

## 0.14.0 — 2026-12-26

- **Breaking.** `agent-action-capsule` and `evidence-request` require `checkpointed-local-log` `>=0.15.0, <0.17` (was 0.14). Both re-export its `TrustedKey`, and `agent-action-capsule` takes its backend traits, so a program must use one version of it with them. Neither crate creates a log, so what they write does not change; a log an application creates with 0.15 or later in the memory, JSONL or SQLite store gets the `mmr-profile-01` leaf unless it names `cll-02`, and a Bundle built from it names that leaf.

- `refusal::check_for_asked` and `refusal::verify_for_asked`, with `check_cbor_for_asked` and `verify_for_asked_cbor`, take the asked profile as an `Option<&str>`, so a caller can check the refusal of a request whose `profile` is the empty string, an identifier no responder implements (`evidence-interop/3` §3.3 step 4 and §6.3). The functions that take a string still read `""` as no profile ([#1175](https://github.com/action-state-group/agent-action-capsule/issues/1175)).

## 0.13.0 — 2026-12-24

**Breaking.** Reads and answers `evidence-interop/3` only, and builds with checkpointed-local-log 0.14.

- **Breaking.** `history_card/2` checks refuse a card that lists the same signed checkpoint twice, or an equal-size checkpoint that does not name the one before it, with the new finding `checkpoint_not_successor`.
- **Breaking.** A `history_card/2` whose checkpoints have the Checkpointed Local Log -01 form is now `checkpoint_invalid`.
- **Breaking.** Inclusion proofs from a log written with the old leaf (`cll-02`) fail. Such a log is not converted: its owner starts a new log with the `mmr-profile-01` leaf.
- **Breaking.** `KeyDecision::Accept` now holds the public key as a `Vec<u8>`.
- **Breaking.** `history_card::FINDINGS` has 12 entries (from 11).
- **Breaking.** The crate reads `evidence-interop/3` only. `PROFILE`, `PROFILE_ID` and `PROFILES` name it; `PROFILE_V1`, `PROFILE_V2`, `PROFILE_IDS`, `refusal_reasons`, `SIGNED_MEMBERS_V2` and `KIND_CONSISTENCY` are gone. Checkpoints are read in the Checkpointed Local Log -04 form, with their consistency proof inside, with the log's key supplied in full: `KeyDecision::Accept` now holds the public key as a `Vec<u8>`, for ML-DSA. The request parsers do not check `profile`; a responder refuses a request that names none itself. ([#1023](https://github.com/action-state-group/agent-action-capsule/issues/1023))
- **Breaking.** `check_history_card_2` and `check_history_card_2_with_keys` read checkpoints in the -04 form, the default of checkpointed-local-log, and refuse the -01 form as `checkpoint_invalid`. ([#1023](https://github.com/action-state-group/agent-action-capsule/issues/1023))
- `record_payload::verify_record_payload_reply` (feature `cll`) checks a `record_payload/1` answer from the request octets to the payload octets or a verified refusal. ([#1023](https://github.com/action-state-group/agent-action-capsule/issues/1023))
- A JSON request holding `-0` is refused `request_malformed`, as the other libraries refuse it. ([#1023](https://github.com/action-state-group/agent-action-capsule/issues/1023))
- **Breaking.** A consistency proof must have exactly the shape its two tree sizes imply (MMR -01 §8.1.1); before, one that broke this could verify. A refusal member that is not text makes the reply unreadable (`ReplyError::RefusalMember`). ([#1023](https://github.com/action-state-group/agent-action-capsule/issues/1023))
- **Breaking.** `cll-inclusion-proof` material is checked against the leaf value of MMR -01, which commits the entry's position; a proof from a log written with the leaf SHA-256(0x00 || entry) fails. ([#1023](https://github.com/action-state-group/agent-action-capsule/issues/1023))

- `request::encode_cbor` writes a request map in the CBOR binding's core deterministic encoding (`evidence-interop/2` §11.4.1), refusing a map `parse_cbor` would refuse. `Envelope::encode_with_witness_receipts` writes witness Receipts as an unsigned top-level `witness_receipts` reply member in either binding, and `envelope::witness_receipts` reads them. What is signed, and what `parse_reply` returns, are unchanged; there is no specification change ([#1095](https://github.com/action-state-group/agent-action-capsule/issues/1095)).

## 0.12.0 — 2026-12-21

Tag `crates/evidence-request-v0.12.0`. Everything after `crates/evidence-request-v0.11.0`. Pull requests: #1047, #1074.

- `cll_material::check_history_card_2_with_keys` checks a `history_card/2` (ER -03 §8.1.2) under the checkpoint keys the requester trusts for each log (`cll_material::TrustedKey`, checkpointed-local-log's type): Ed25519 (-8, -19), ML-DSA-65 (-49) or ML-DSA-87 (-50). A checkpoint verifies only under a key whose `log_id` is its CWT `iss` and whose identifier under its `alg` is its `kid`. That identifier is the raw key for Ed25519 and the RFC 9679 COSE Key Thumbprint for ML-DSA. checkpointed-local-log checks the signature (`TrustedKey::key_id` and `TrustedKey::verify_signature`), and this crate still reads the profile's -01 claim form. A checkpoint in checkpointed-local-log's current default form is `checkpoint_invalid` here; write it with `checkpoint_to_cose_legacy` or `cut_checkpoint_legacy`. A checkpoint with `crit`, of any other algorithm, or under no such key is `checkpoint_invalid`. `check_history_card_2` is unchanged and still checks EdDSA (-8) only. The `cll` feature, and `agent-action-capsule`'s `bundle` feature, now require checkpointed-local-log 0.13, the first release with that signature check. There is no wire or specification change ([#1068](https://github.com/action-state-group/agent-action-capsule/issues/1068)).

- Tests only: the profile's strict JSON reader (`strict_json`, reached as `acceptance::parse`) runs every `vectors/json-encoding/` case (#1047).

## 0.11.0 — 2026-12-18

Tag `crates/evidence-request-v0.11.0`. Everything after `crates/evidence-request-v0.10.0`. Pull requests: #1005, #1025.

- Rust: `agent-action-capsule` and `evidence-request` require checkpointed-local-log 0.12 (from 0.10, the version the published 0.10.0 used), so the Rust conformance job builds against checkpointed-local-log main again (#1024). The Bundle checkpoint path now reads the -04 commitment form its vectors carry. The interop profiles v0 to v2 still read CLL -01 only: `anchor_inclusion` has its own decoder and refuses concatenated peaks (#1016), and the profile test fixture now uses cll's `checkpoint_to_cose_legacy` writer. There is no wire or specification change.

## 0.10.0 — 2026-12-16

Tag `crates/evidence-request-v0.10.0`. Everything after `crates/evidence-request-v0.9.1`. Pull requests: #995 (COSE alg -19).

- go, ts, python, rust, evidence-request: every COSE receipt verifier accepts alg -19 (Ed25519, RFC 9864) beside -8 (EdDSA). A -19 receipt is held to an Ed25519 key and to the same strict Ed25519 check as -8; a -8 receipt verifies as before. This covers the witness receipts (`VerifyCOSEReceipt`, `VerifyCOSEReceiptUnder`, the anchor and re-anchor paths, `verify_transparent`, the anchor client) and the OKP COSE_Key `alg` label. Producer Envelopes stay at -8 (AAC draft -07): `-19` is a receipt-only alias and an envelope carrying it is still `envelope_algorithm_mismatch`. python: the `transparent`, `anchor` and `dev` extras need scitt-cose `>=0.6.0`, the first release that verifies an Ed25519 receipt under -19. New shared vectors: `pos-witness-cll-alg-19`, `neg-witness-cll-alg-19-bad-signature` and `neg-witness-cll-alg-19-small-order-key` in `vectors/bundle/strict/`, and five `*ed25519-19*` cases in `vectors/anchor-witness-v1/`. The witness itself keeps emitting -8 until these are released (#994).

## 0.9.1 — 2026-12-15

Tag `crates/evidence-request-v0.9.1`.

- The `cll` feature depends on checkpointed-local-log 0.10 (was 0.9).

## 0.9.0 — 2026-12-14

Tag `crates/evidence-request-v0.9.0`.

- `controller_binding` (feature `controller-binding`) verifies the `p256` key type of Controller Binding v0 (agent-action-capsule#948, #949): `KEY_P256`, a key identifier that is a SEC 1 compressed point of 66 lowercase hexadecimal characters starting `02` or `03`, and an ECDSA P-256 signature over SHA-256 of the same signed octets an `ed25519` key signs, `r || s` in 128 lowercase hexadecimal characters with low-S; DER and the high-S twin do not verify. A `p256` record carries a `nonce` of at least 32 lowercase hexadecimal characters, as a `bip340` one does. The feature now depends on `p256` 0.13 (`ecdsa`) as well as `k256`; a key in another form is malformed and a bad curve point or signature fails `controller_binding_signatures`.
- The `cll` feature depends on checkpointed-local-log 0.9 (was 0.8).

## 0.8.2 — 2026-12-11

Tag `crates/evidence-request-v0.8.2`.

- The `cll` feature depends on checkpointed-local-log 0.8 (was 0.6). No other change to the library.

## 0.8.1 — 2026-11-25

Tag `crates/evidence-request-v0.8.1`.

- `cll_material::check_consistency_proof` (feature `cll`) checks a `cll-consistency-proof` between two checkpoints the reader holds, requiring the proof's own sizes, and `acceptance::form_problems` (feature `acceptance`) is public: the form check `evaluate` already ran, for readers that hold a record before it is complete; `check_history_card_2` now checks each proof through `check_consistency_proof` (agent-action-capsule#692).

## 0.8.0 — 2026-11-21

Tag `crates/evidence-request-v0.8.0`.

- Breaking: `registry::SubjectForm` gains `CheckpointRange`, token `checkpoint_range` (`draft-mih-agent-evidence-request-03` §3.1, AAC#644). `request::Subject::CheckpointRange(a, b)` now reads and writes `{"checkpoint_range": [a, b]}`, its `form()` is `SubjectForm::CheckpointRange`, and `{"checkpoints": [a, b]}` is malformed. `SubjectForm::ALL` stays the six forms of -02's §3.1 table, so a manifest built from it for `evidence-interop/1`, which pins -02, names no token beyond that profile; `from_token` also knows `checkpoint_range`, and a list of the -03 forms adds `SubjectForm::CheckpointRange` to `ALL`.

## 0.7.0 — 2026-11-17

Tag `crates/evidence-request-v0.7.0`.

- `history_card/2` (`draft-mih-agent-evidence-request-03` §8.1.2, AAC#629): the new module
  `history_card` adds `positions`, `MAX_WINDOW` and `FINDINGS`, `registry` adds
  `DERIVATION_HISTORY_CARD_2`, and
  `cll_material::check_history_card_2` (feature `cll`) checks a card in Checkpointed Local Log
  form. Breaking: `request::Subject` gains the variant `CheckpointRange(a, b)` for a ranged
  `checkpoints` subject (-03 §3.1). `resolve` refuses a history card over a ranged subject with
  `no_such_subject`, and a range that ends past the anchor's checkpoint position with
  `coverage_unsatisfiable`.
- `cll_material`: a `cll-checkpoint` whose protected header or claims hold a floating-point value
  is malformed, as the Python and Go readers already treat it (profile §5.2 data model). This also
  applies to `check_anchor_inclusion`.

## 0.6.0 — 2026-11-17

Tag `crates/evidence-request-v0.6.0`.

- Breaking for consumers of the `cll` feature: `checkpointed-local-log` moves from 0.5.0 to 0.6.0 (CLL -02 checkpoint `sub`; action-state-group/agent-action-capsule#611), so the CLL types in the public API are 0.6.0's. No other API or behavior change.

## 0.5.0 — 2026-11-09

Tag `crates/evidence-request-v0.5.0`.

- `checkpointed-local-log` moves from 0.4.0 to 0.5.0 (feature `cll`). No API or behavior change from it.
- **`evidence-interop/2`** (`spec/interop-profile-v2.md`, AAC#438): `envelope::PROFILE_V2`, now in
  `envelope::PROFILES` and `acceptance::PROFILE_IDS`, with `/1`'s envelope, acceptance records,
  CLL material and ten §9.1 tokens. A refusal MAY carry `policy_digest`, signed under `/2` (v2
  §6.3, P-69): `refusal::sign_with_profile` takes the identifier the request asked for, an optional
  `detail` and an optional `policy_digest`, and refuses a `policy_digest` under any other
  identifier (`SignError::PolicyDigestProfile`) or one that is not 64 lowercase hex
  (`SignError::PolicyDigest`). `refusal::check_for_profile`, `check_cbor_for_profile`,
  `verify_for_profile` and `verify_for_profile_cbor` check a refusal under the identifier its
  request asked for: under `/2` a `policy_digest` present is signed and must be a digest; under
  `/0` and `/1` it is outside the signature; under an identifier the crate does not implement, the
  signature passes over either signing input. `refusal::signed_members`, `SIGNED_MEMBERS_V2` and
  `signing_body_for_profile` give the signing input per identifier. `sign`, `sign_with_detail`,
  `check`, `check_cbor`, `verify_for` and `verify_for_cbor` keep the A7 signing input.
  `envelope::parse_reply` keeps a refusal's `policy_digest` and refuses a byte string there.
  Breaking: `Refusal` gains the public field `policy_digest`, `SignError` two variants, and
  `envelope::PROFILES` and `acceptance::PROFILE_IDS` become `[&str; 3]`. The tests run
  `vectors/interop-profile-v2/` (envelopes, acceptance, `anchor_inclusion`, and the
  `refusal_signature` verdict of its ten refusal cases).

## 0.4.1 — 2026-10-31

Tag `crates/evidence-request-v0.4.1`.

- `checkpointed-local-log` moves from 0.3.1 to 0.4.0 (feature `cll`), so a graph that also uses CLL 0.4.0 carries one copy. No API or behavior change: `cll_material` uses only CLL's MMR hashing (`cll::mmr::Hash` is a plain `[u8; 32]` alias) and already checks checkpoint signatures with `verify_strict`, which refuses small-order keys (evidencebook#254 §7.4, AAC#536).

## 0.4.0 — 2026-10-31

Tag `crates/evidence-request-v0.4.0`.

- Breaking: `jcs::to_string` refuses a value nested more than 128 levels deep with the new
  `JcsError::TooDeep` instead of recursing. The acceptance record's contract digest now has the
  same limit (it was 64). The strict decoders' limit is unchanged (128); Go, Python and TypeScript
  now share it, and the unit tests run the shared `vectors/json-nesting/` (AAC#498).
- `request::parse_json` and `envelope::parse_reply` (JSON binding) read through the crate's strict
  decoder instead of `serde_json`, whose default limit refused the 128th level: both now read 128
  levels and refuse 129, as Go and Python do (`tests/json_nesting.rs`). Breaking for
  `request::parse_json`: a duplicate member name is now `Malformed("not well-formed JSON")`, as in
  Go and Python; before, the last duplicate won.
- **`unavailable_window`**: ER -02 §4.7 unavailable-window statements. `recognize` reads a
  statement for a responder key and the receipts held for it: a `ReasonClass` from the closed list,
  `start` <= `end`, the responder key's signature checked in the vectors' signature profile
  (`verify_strict` Ed25519 over the RFC 8785 form of the present members among `end`,
  `reason_class` and `start`; -02 §4.7 item 3 leaves the format to the deployment), and at least
  one accepted `RegistrationReceipt`. It gives the registration time, the earliest accepted
  receipt's (the first given on a tie), or why the statement is `Ignored` (`malformed`,
  `not_signed_by_responder`, `not_registered`). `display` shows a recorded absence beside the
  statements held: covered by closed-interval overlap with the waiting window, shown as `SHOWN_AS`
  with a `Label` per covering statement (class, stated period, registration time,
  `stated_afterwards`). Any other state is shown as itself. `tests/vectors.rs` reads
  `unavailable-window.json` (35 cases).
- **`controller-binding` feature: Controller Binding v0** (`controller_binding`;
  `spec/controller-binding-v0.md`), the Rust sibling of Go's `controllerbinding`. `verify` reports
  a binding record's §6.1 properties (form, signatures, window, revocation, and the credential
  through a `CredentialVerifier` the caller passes) and what it proves (§7 item 2);
  `Report::applies_to` says whether it applies to a pair (§6.2), and `pair_independence` gives the
  `issuer_independence` (§7 item 4, IP §6.7.4). An `ed25519` key verifies with `verify_strict`; a
  `bip340` (Nostr) key verifies the BIP-340 signature over its NIP-01 signing event (§4.1), with
  k256 0.13 (new optional dependency). A revocation list a using profile declared complete
  (§5.1): `Options::revocation_list` carries the declaration's JSON object as received, the
  list's octets and the evaluation time E, and `Report::revocation_list` reports the declaration
  as delivered, whether it `counts`, and a diagnostic `reason` when it does not. A malformed
  declaration does not count, and the list's entries are still received statements, so an
  applying one is still `FAIL`. With no time T, no declaration counts; `max_age` is compared in
  whole seconds. Under a declaration that counts, `controller_binding_revocation` is `PASS`.
  `parse_declaration` checks a declaration's form. Every case of
  `vectors/controller-binding-v0/` (42) gives its whole expected block.

## 0.3.0

- **`evidence-interop/1`** (`spec/interop-profile-v1.md`, ER -02): `envelope::PROFILE_V1` and
  `envelope::PROFILES`. `Envelope::verify_for_profile` accepts an envelope that names the identifier
  the request asked for (`verify_for` is it with /0), and `cll_material::check_anchor_inclusion`
  reads an envelope under either identifier; `envelope::sign_with_profile` signs under one (`sign` keeps
  `evidence-interop/0`). `envelope::refusal_reasons` gives each identifier's §9.1 tokens: /0's
  eight, /1's ten, so `capacity_exceeded` is registered under /1 only. `acceptance` checks records
  and receipts under either identifier the caller's `profiles_implemented` lists
  (`acceptance::PROFILE_IDS`). The v1 corpora run beside the v0 ones. **Breaking** for an
  exhaustive `match` on `SignError` (new `Profile`).
- `registry::Reason` gains the two -02 refusal reasons, `CapacityExceeded` (`capacity_exceeded`)
  and `RequestUnauthenticated` (`request_unauthenticated`); `Reason::ALL` has ten.
  `retention::classify_refusal` reads both as `NoBreach` inside and after `until`
  (`capacity_exceeded` is never a breach). `tests/vectors.rs` reads `refusal-02.json`. A refusal
  with either token is now `reason_registered`. **Breaking** for an exhaustive `match` on `Reason`.
- `acceptance`: §11.1.5 rule 2 is `FAIL` only for an `issued_at` later than a time held for the
  action; an equal time no longer is (the profile's change; corpus cases
  `acceptance-equal-time-H` and `acceptance-after-action-by-a-second-I`).
- **`acceptance` feature: the interop profile's acceptance records** (`acceptance`;
  `spec/interop-profile-v0.md` §11.1), a port of the profile's Python verifier.
  `acceptance::evaluate` reports each candidate's and each receipt's §11.1.7 properties and the
  §11.1.8 finding, for a transaction or a session, with the execution-record reader supplied by
  the caller (`read_fixture_execution_record` reads the §11.5 fixture format). `sign`,
  `record_digest` and `parse` build and read records and receipts. `parse` is a strict decoder of
  its own (not serde_json's, whose `arbitrary_precision` feature reads the member
  `$serde_json::private::Number` as a number): it refuses duplicate member names, numbers other
  than digits from 0 to 2^53 − 1, unpaired surrogates and nesting deeper than 128, so both
  parties compute the same record digest. `TrustPolicy::from_pin` reads a vectors-form
  `trust_policy` pin. Statuses and findings are the result; `method` and `detail` texts are
  informative.
  Every `acceptance-*` case in `vectors/interop-profile-v0/` gives its expected report, and
  session-scoped cases frozen from the Python verifier give its report. No new dependency.
- `status::Status`: the §7.1 statuses, now shared by `cll_material` (still re-exported there as
  `cll_material::Status`) and `acceptance`, with `Status::as_str`.
- `time::parse_rfc3339` reads any RFC 3339 time (offsets, lower-case `t`/`z`, a leap second), to
  the microsecond, as the profile's verifier does; ASCII digits only, year 0001 or later.
- `refusal::sign_with_detail` signs a refusal with the optional `detail` (profile P-6), carried
  outside the signed members as in the Go signer; `Refusal` gains `detail: Option<String>`, which
  `to_json` and `to_cbor` emit when present. `sign` is unchanged, and the signature is the same with
  or without a detail.

## 0.2.0

- **The artifact response is the interop profile's envelope** (`envelope`;
  `spec/interop-profile-v0.md` §6.2, `evidence-interop/0`), as in the Go and
  Python implementations. `envelope::sign` builds and signs it, refusing an
  envelope the profile does not allow. `Envelope::encode` writes the reply in
  either binding: RFC 8785 JSON with byte strings as unpadded base64url, or
  core deterministic CBOR. `envelope::parse_reply` reads a reply as carried.
  `Envelope::verify_for` accepts one as a responder's answer to a request.
  Tests re-sign the profile corpus's envelopes byte for byte, and the
  cross-language interlock builds identical envelopes in Python, Go and Rust.
- **`cll` feature: checking Checkpointed Local Log material**
  (`cll_material::check_anchor_inclusion`, profile §6.2.1 steps 1 to 14),
  against `checkpointed-local-log` 0.3.1. Every envelope reply in
  `vectors/interop-profile-v0/` gets the `anchor_inclusion` status the corpus
  states.
  `cll_material::encode_inclusion_proof` and `encode_consistency_proof` write
  the two proof kinds from paths a log computed, as the Go package's encoders
  do.
- `envelope::parse_reply` refuses a byte string inside a signed member or a
  refusal (never reading it as its base64url text), and a present empty
  `verification`, which would sign differently from its absence.
- **Breaking: the `answer` feature and module are removed.** Building an
  artifact from a log is the responder's business: the Checkpointed Local Log
  builder moves to the `evidencebook` crate (agent-action-capsule#270).
  `answer::verify` checked the crate's own pre-profile envelope, which no
  other implementation signs; use `Envelope::verify_for` and
  `check_anchor_inclusion`. No feature is on by default.
- `request::subject_from_value` and `request::derivation_from_text` read a
  subject and a derivation as an envelope repeats them.

## 0.1.0

- **Renamed and moved.** The crate is now `evidence-request` (lib
  `evidence_request`), developed in
  [agent-action-capsule](https://github.com/action-state-group/agent-action-capsule)
  next to draft-mih-agent-evidence-request-00 and its vectors. It was
  `capsule-emit-evidence-request` (lib `capsule_emit_evidence_request`) in
  capsule-emit through 0.0.4; those releases stay published. The API is the
  same as 0.0.4: replace `capsule_emit_evidence_request` with
  `evidence_request` in `use` paths.
- **Features.** `answer` (default) enables the `answer` and `receipt` modules
  and the checkpointed-local-log dependency; `receipt` enables `receipt`
  alone. With `default-features = false` the crate is the protocol core
  (registry, request parsing and digest, resolution, refusals, outcomes,
  invariance, retention) and does not depend on checkpointed-local-log, so a
  crate on a different checkpointed-local-log line can use it.

## 0.0.4

- **`request::parse_cbor` accepts only core deterministic CBOR** (RFC 8949
  §4.2.1, as §10 requires of the stream binding's frames), checked on the
  bytes as received and at every depth, including inside members the crate
  ignores. A request is `request_malformed` when it has a duplicate map key,
  map keys out of the bytewise order of their encodings (JCS order is not
  that order: a shorter key comes first), a non-text map key, an argument not
  in its shortest form, an indefinite length, a tag, a floating-point value,
  a byte string, a simple value other than `false`/`true`/`null`, or an
  integer outside 0 to 2^53 - 1 (`evidence-interop/0` §5.2). A request then
  has one CBOR encoding, so one digest wherever it is carried as CBOR. Breaking for a
  caller that sent non-deterministic CBOR: it was accepted before.
  `parse_json` is unchanged.

## 0.0.3

- Receipt verification tries every structurally valid inclusion proof, independent
  of unprotected proof order. Impossible tree/index/path shapes and trailing CBOR
  return `ReceiptError::Malformed` from both `check_form` and verification with
  a key, and `VerifyError::ReceiptMalformed` at the answer boundary.

- **`answer::verify` checks the witness receipts an answer carries** (§4.1,
  §8.1). Every receipt on the anchor and on a `checkpoints` or
  `history_card/1` list must be bound to the checkpoint it is carried on (its
  entry hash is `SHA-256(checkpoint digest)`) and must be a COSE receipt with
  an RFC 9162 inclusion proof; otherwise `VerifyError::ReceiptMalformed` or
  `VerifyError::ReceiptBinding`. `verify` takes the requester's witness trust
  policy, `witness_key(ts_url) -> Option<VerifyingKey>`: under a key, the
  receipt's proof and signature must cover that checkpoint's entry. Each
  receipt is reported in `VerifiedAnswer::receipts` as `Verified`, `NoKey`
  (bound and well formed, not authenticated) or `Stub`; only `Verified`
  counts as independent witnessing, and how many are required stays the
  requester's policy. Breaking: `verify` has a new last argument.
- **A fixed exchange-half pin has a stable anchor** (§5 fixed-pin
  invariance). An `exchange` subject pinned by the requester's own half is
  answered under the earliest checkpoint covering every checkpointed record
  that cites the half, no longer the latest, so growth that adds no citing
  record leaves the artifact unchanged. A new citing record, once a
  checkpoint covers it, advances the anchor, and the artifact lists the
  records it covers. `verify` enforces it: the anchor's own signed
  `prev_size` must not already cover the last served record
  (`VerifyError::CoverageUnmet`).
- **The refusal's CBOR binding is deterministic** (RFC 8949 §4.2.1, as §10
  requires): map keys in the bytewise order of their encodings (`sig`,
  `key_id`, `reason`, `issued_at`, `request_digest`), pinned by an exact
  wire-byte test.
- New dependencies: `coset` 0.4 and `base64` 0.22 (both already in the tree
  through `checkpointed-local-log`). `receipt` is the Ed25519 subset of the
  RFC 9162 receipt verifier in action-state-group/scitt-cose.

## 0.0.2

- `answer`: build the artifact response over a checkpointed local log
  (`checkpointed-local-log`) and verify it offline. The artifact is
  deterministic RFC 8785 JSON of (subject, anchor, derivation); the
  verification material carries the anchor checkpoint and inclusion, range
  or consistency proofs; the envelope binds the request digest, the anchor
  and the artifact digest under the responder's key.
- `answer::MAX_RECORDS` caps an answer's records or checkpoints; `verify`
  refuses a larger answer before parsing it, and `build` takes a limit
  (`BuildError::OverLimit`, answered as `policy_declined`).
- Checkpoint lists (`checkpoints`, `history_card/1`) must start at the
  stream's first checkpoint.
- New dependency: `checkpointed-local-log` 0.2.0.

## 0.0.1

- `request`, `digest`, `resolve`, `refusal` (`sign`, `verify_for`,
  `check`), `outcome`, `invariance`, `retention` for
  draft-mih-agent-evidence-request-00, tested against the draft's
  conformance vectors.
