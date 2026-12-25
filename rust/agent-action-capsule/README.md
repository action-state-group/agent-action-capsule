# agent-action-capsule (Rust)

Reference verification for the Agent Action Capsule, the Rust sibling of the
Python reference and the Go and TypeScript implementations in
[action-state-group/agent-action-capsule](https://github.com/action-state-group/agent-action-capsule).
It is checked against the same conformance vectors, and CI verifies Python-,
Go-, TypeScript- and Rust-sealed capsules in every implementation.

| Module | What it does | Go package |
|---|---|---|
| `canonical` | RFC 8785 JCS, JSON-DIGEST and `capsule_id` | `go/canonical` |
| `registries` | the profile registries, from an embedded `spec/REGISTRY.md` | `go/registries` |
| `verify` | Class 1 verification (checks 1-9) and the store checks | `go/verify` |
| `envelope` | Producer Envelope (COSE_Sign1 over the Capsule ID) under EdDSA, ML-DSA-65 or ML-DSA-87, a record's producer signature | `go/envelope` |
| `cosekey` | COSE_Key public keys and RFC 9679 thumbprints | `go/cosekey` |
| `bundle` (feature `bundle`) | Evidence Bundle v2 codec and verifier; `verify_bundle_strict` and the producer `build_evidence_bundle` with feature `strict` | `go/bundle` |
| `witness` (feature `strict`) | witness receipts (`cll`, `rekor`, `scrapi`) in `checkpoint.witnesses` | Python `witness` |
| `inference_history` (feature `inference-history`) | the Standard level of inference-service history: `period_counts`, the artifact, and the checks over one, under `inference-service-history/0`, `/1` or `/2` (the company copy of `inference-service-history-profile-v0.md`) | none yet |
| `person_signature` (feature `person-signature`) | a person's WebAuthn signature over the digest of a record another party signed (`spec/person-signature-v0.md` §6) | none yet |
| `settlement` (feature `settlement`) | two-party settlement records (`draft-mih-agent-settlement-records-01`) | Python `settlement` |

```rust
use agent_action_capsule::verify::{decode_capsule_json, verify};

let capsule = decode_capsule_json(bytes)?;
let result = verify(&capsule, None);
if result.ok {
    println!("{}", result.capsule_id.unwrap_or_default());
}
```

Decode capsules with `decode_capsule_json`, a strict RFC 8259 decoder.
Numbers are kept as written (`serde_json`'s `arbitrary_precision` feature), so
a float or an out-of-range integer is reported by check 1 instead of being
rounded away. `serde_json::from_slice` is not a substitute: with that feature
it turns an object holding `serde_json`'s private number token into a number,
which changes the Capsule ID. Cargo unifies features, so
`arbitrary_precision` applies to every `serde_json` user in a build that
depends on this crate.

The `person-signature` feature adds `person_signature::verify_person_signatures`,
the check of `spec/person-signature-v0.md` §6, and `p256`. The caller supplies
the person keys, relying party id and origins from its own enrolment; none is
read from the signature. A `PASS` shows that whoever could use the person key
signed the record's digest there. It does not show that this was the person,
that they read the record, or when they signed (§7).

```rust
use agent_action_capsule::person_signature::{verify_person_signatures, Status};

let report = verify_person_signatures(person_signatures_json, &inputs)?;
let person_signature_passed = report.status == Status::Pass;
```

The `bundle` feature adds `checkpointed-local-log`, which also carries an HTTP
witness client; record verification does not need it.

The `strict` feature (which includes `bundle`) adds
`bundle::verify_bundle_strict`, the checks a verifier needs before it tells a
person that a Bundle is VALID: each record's producer signature, the
checkpoint read only from its signed COSE form, producer-selected Bundles, the
`disclosures` overlay as one claim, and the witness receipts in
`checkpoint.witnesses` under a witness directory the caller supplies (none is
trusted by default). Its result carries a `VALID`, `INCOMPLETE` or `INVALID`
verdict; the plain `verify_bundle` is unchanged. It adds
`p256`. `vectors/bundle/strict/README.md`
describes every rule.

A record signed with ML-DSA (-49, -50) names its key only by thumbprint:
`bundle::verify_bundle_strict_with_keys(&bundle, &options, &keys)` takes the
candidate public keys from the caller, as do `bundle::verify_bundle_with_keys`
and `bundle::verify_composed_with_keys` (for a `composed/v1` block) and the
producers `bundle::build_evidence_bundle_with_keys` and
`bundle::build_unproven_bundle_with_keys`. The record's `key_id` is then the hex of
the key's RFC 9679 COSE Key Thumbprint (SHA-256, or SHA-384 for -50), not of the key itself as for Ed25519. Such a record
verifies with a key the caller supplied, or one the Bundle carries, which does
not show that the key belongs to any named signer. A Bundle may carry the keys in
a `record-keys/v1` extension, which the strict reading uses:
`records[].key_source` says whether a record's key came from the caller or the
Bundle, and `record_keys` reports the entries it did not use. A carried key takes
part in no join and no trust decision.
The builders write the block from the keys they are given: each ML-DSA key a
carried record's signature names, at most 16, the rest reported to
`left_out_record_keys` or on standard error.

A log that signs checkpoints with ML-DSA-65 or ML-DSA-87 needs its key too:
`bundle::verify_bundle_with_checkpoint_keys`,
`verify_bundle_strict_with_checkpoint_keys`,
`verify_composed_with_checkpoint_keys`,
`verify_parent_log_witness_with_checkpoint_keys` and
`build_evidence_bundle_with_checkpoint_keys` take `bundle::TrustedKey` values
(re-exported from checkpointed-local-log), each trusted for one log. A checkpoint then
verifies only under a key trusted for its log, an empty list included, never
under the key its `kid` names; the other entry points accept an Ed25519
checkpoint as before. A carried History's anchor checkpoint stays Ed25519.

```rust
use agent_action_capsule::bundle::{verify_bundle_strict, StrictOptions};

let result = verify_bundle_strict(&bundle, &StrictOptions {
    require_signature: true,
    witness_directory: Some(&directory),
    ..Default::default()
});
println!("{}", result.verdict());
```

With `strict`, `bundle::build_evidence_bundle(&source, &options)` builds a
Bundle from a `ProofSource`: the log's signed COSE checkpoint, its leaves,
records by Capsule ID, and inclusion and range proofs, in the Bundle's own
wire shape. It holds no key, and it checks the result with
`verify_bundle_strict` before returning it, refusing anything that verifier
calls INVALID; the `BuildError` message names the refusal.
`proof_source_from_cll(&backend, records)` makes a `ProofSource` from a CLL
backend (`EntrySource` and `CheckpointStateStore`) and a `RecordSource`, whose
`get_record` returns `Ok(None)` only for a record it does not hold.

- `BuildOptions::new(root, Interval::From(n))` carries every record from seq
  `n` to the checkpoint tip, and none below it, with a range proof: the Bundle
  can read VALID. `Interval::From(1)` is the whole log.
- `BuildOptions::new(root, Interval::ProducerSelected)` carries only the
  chosen records, each with its own inclusion proof, and states
  `completeness.selection: "producer-selected"`: it reads INCOMPLETE.

The interval is an argument of `BuildOptions::new` and `BuildOptions` has no
`Default`, so a caller never hands over the whole log by omission. A range
over a leaf that is not a record, a carried record below `n` and a record past
the checkpoint are refused by name. A missing citation or an unsigned record
is stated, not refused, and reads INCOMPLETE. `build_unproven_bundle(&records,
&UnprovenOptions::new(root))` is the form with no log proof, for Capsules
that belong to no log. It reads no log and calls nothing in CLL, but it is
also behind `strict`: its self-check is `verify_bundle_strict`, and `strict`
includes `bundle`, which depends on `checkpointed-local-log`.

```rust
use agent_action_capsule::bundle::{
    build_evidence_bundle, proof_source_from_cll, BuildOptions, Interval,
};

let source = proof_source_from_cll(&backend, records)?;
let bundle = build_evidence_bundle(&source, &BuildOptions::new(root, Interval::From(1)))?;
```

The `settlement` feature adds `settlement::verify_settlements`, which derives
payment and delivery states from both parties' leg records. It also verifies
legs signed with ML-DSA, an extension beyond
`draft-mih-scitt-agent-action-capsule-06`, which has Ed25519 only; the next
revision of the AAC draft defines it. Such a leg names its key only by
thumbprint, so pass the signers' public keys to
`settlement::verify_settlements_with_keys`. The report and the key policy name
such a key by its hex SHA-256 COSE Key Thumbprint; for an ML-DSA-87 key the
policy also accepts the SHA-384 one. A leg no key covers is
`envelope_key_unresolved`, and counts toward no payment.

The `inference-history` feature adds `inference_history`: `Definition::from_document`
checks a Standard definition, `period_counts` and `artifact` derive a History at a
period-boundary anchor, and `check_artifact` checks one against the card it
embeds (the card's checkpoints, signatures and receipts are the caller's).

`disclosure` builds and verifies Disclosure Envelopes (`build`, `verify_envelope`)
and builds one from the plain disclosure policy file (`build_from_policy`,
`docs/disclosure-policy.md`).

Not yet in Rust: the emitter and presentation layers.

## Development

From `rust/`:

```sh
cargo fmt --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-features
```

The tests read `../../vectors/`, `../../provenance-mode-vectors/` and
`../../spec/REGISTRY.md`. `data/REGISTRY.md` is a byte copy of
`spec/REGISTRY.md`; the `drift` test fails until a changed source is copied
over.

Licensed under BSD-3-Clause.
