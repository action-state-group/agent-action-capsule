//! Reference verification for the Agent Action Capsule
//! (`draft-mih-scitt-agent-action-capsule`): the Rust sibling of the Python
//! reference and the Go and TypeScript implementations in
//! [action-state-group/agent-action-capsule], checked against the same
//! conformance vectors.
//!
//! | Module | Draft | Go package |
//! |---|---|---|
//! | [`canonical`] | JCS, JSON-DIGEST and `capsule_id` (§2, §5.1) | `go/canonical` |
//! | [`registries`] | profile registries (§12) | `go/registries` |
//! | [`verify`] | Class 1 verification, checks 1-9 and the store checks (§6) | `go/verify` |
//! | [`envelope`] | Producer Envelope: EdDSA, ML-DSA-65, ML-DSA-87 | `go/envelope` |
//! | [`cosekey`] | COSE_Key public keys and RFC 9679 thumbprints | `go/cosekey` |
//! | `bundle` (feature `bundle`) | Evidence Bundle v2; strict verification with feature `strict` | `go/bundle` |
//! | `witness` (feature `strict`) | witness receipts in `checkpoint.witnesses` | (Python `witness`) |
//! | `inference_history` (feature `inference-history`) | inference-service history, Standard level (the company copy of `inference-service-history-profile-v0.md`) | none yet |
//! | `person_signature` (feature `person-signature`) | verification of a person signature (`spec/person-signature-v0.md` §6) | none yet |
//! | `settlement` (feature `settlement`) | two-party settlement records (`draft-mih-agent-settlement-records-01`) | (Python `settlement`) |
//!
//! Decode capsules with [`verify::decode_capsule_json`], not `serde_json`'s
//! own decoder: it keeps each number's source text (`arbitrary_precision`)
//! without `serde_json`'s private number token turning an object into a
//! number.
//!
//! [action-state-group/agent-action-capsule]: https://github.com/action-state-group/agent-action-capsule

pub mod canonical;
pub mod cosekey;
pub mod disclosure;
pub mod envelope;
#[cfg(feature = "inference-history")]
pub mod inference_history;
mod json;
#[cfg(feature = "person-signature")]
pub mod person_signature;
mod references;
pub mod registries;
pub mod verify;

#[cfg(feature = "bundle")]
pub mod bundle;
#[cfg(feature = "bundle")]
mod ed25519_strict;
#[cfg(feature = "settlement")]
pub mod settlement;
#[cfg(feature = "strict")]
pub mod witness;
