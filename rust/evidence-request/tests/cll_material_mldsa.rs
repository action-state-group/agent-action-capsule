// SPDX-License-Identifier: Apache-2.0
//! `cll_material::check_history_card_2_with_keys`: history cards whose
//! checkpoints are signed with Ed25519 (-8, -19), ML-DSA-65 (-49) or
//! ML-DSA-87 (-50), checked under trusted keys per log. The cards are built
//! with checkpointed-local-log's own writer and signers, and again with
//! the profile's form re-signed without a content type.

use ciborium::Value as C;
use cll::checkpoint::{
    cut_checkpoint, CheckpointSigner, MlDsaAlgorithm, MlDsaSigner, ALG_ED25519, ALG_EDDSA,
    ALG_ML_DSA_65, ALG_ML_DSA_87,
};
use cll::mmr::{add_leaf, node_count, MemoryNodeStore, NodeReader};
use cll::profile01::leaf_value;
use ed25519_dalek::SigningKey;
use evidence_request::cll_material::{
    check_history_card_2, check_history_card_2_with_keys, TrustedKey,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

const LOG: &str = "https://log.example/a";
const AT: &str = "2026-12-21T00:00:00Z";
const INVALID: Option<&str> = Some("checkpoint_invalid");

/// An Ed25519 signer writing `alg` (-8 or -19).
struct Ed25519(SigningKey, i64);

impl CheckpointSigner for Ed25519 {
    fn sign(
        &self,
        message: &[u8],
    ) -> Result<cll::checkpoint::Signature, cll::checkpoint::SignerError> {
        self.0.sign(message)
    }
    fn key_id(&self) -> String {
        self.0.key_id()
    }
    fn algorithm(&self) -> i64 {
        self.1
    }
}

fn ed25519(seed: u8, alg: i64) -> Box<dyn CheckpointSigner> {
    Box::new(Ed25519(SigningKey::from_bytes(&[seed; 32]), alg))
}

fn ml_dsa(algorithm: MlDsaAlgorithm, seed: u8) -> Box<dyn CheckpointSigner> {
    Box::new(MlDsaSigner::from_seed(algorithm, &[seed; 32]).unwrap())
}

/// One signer per algorithm the keyed check accepts, all from seed 7.
fn signers() -> Vec<Box<dyn CheckpointSigner>> {
    vec![
        ed25519(7, ALG_EDDSA),
        ed25519(7, ALG_ED25519),
        ml_dsa(MlDsaAlgorithm::MlDsa65, 7),
        ml_dsa(MlDsaAlgorithm::MlDsa87, 7),
    ]
}

fn trusted(signer: &dyn CheckpointSigner, log: &str) -> TrustedKey {
    TrustedKey {
        log_id: log.into(),
        public_key: signer.public_key(),
    }
}

/// A first checkpoint (prev_size 0) over three entries, as
/// checkpointed-local-log's writer signs it (with its content type).
fn written_checkpoint(signer: &dyn CheckpointSigner) -> Vec<u8> {
    let mut nodes = MemoryNodeStore::default();
    for i in 0..3u8 {
        let leaf = leaf_value(nodes.size(), &[], &[i; 32]).unwrap();
        add_leaf(&mut nodes, leaf).unwrap();
    }
    cut_checkpoint(&nodes, node_count(3), 0, LOG, AT, signer)
        .unwrap()
        .statement
        .unwrap()
}

fn encode(value: &C) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(value, &mut out).unwrap();
    out
}

fn sig_structure(protected: &[u8], payload: &[u8]) -> Vec<u8> {
    encode(&C::Array(vec![
        C::Text("Signature1".into()),
        C::Bytes(protected.to_vec()),
        C::Bytes(Vec::new()),
        C::Bytes(payload.to_vec()),
    ]))
}

/// `statement` with its protected header changed by `edit` and signed again
/// by `signer`: a correctly signed statement whatever the header says.
fn resigned(
    statement: &[u8],
    signer: &dyn CheckpointSigner,
    edit: impl FnOnce(&mut Vec<(C, C)>),
) -> Vec<u8> {
    let C::Tag(18, body) = ciborium::from_reader::<C, _>(statement).unwrap() else {
        panic!("not a COSE_Sign1");
    };
    let C::Array(parts) = *body else {
        panic!("not an array")
    };
    let (C::Bytes(protected), C::Bytes(payload)) = (&parts[0], &parts[2]) else {
        panic!("not the COSE_Sign1 types");
    };
    let C::Map(mut header) = ciborium::from_reader::<C, _>(protected.as_slice()).unwrap() else {
        panic!("protected header is not a map");
    };
    edit(&mut header);
    let protected = encode(&C::Map(header));
    let signature = signer.sign(&sig_structure(&protected, payload)).unwrap().0;
    encode(&C::Tag(
        18,
        Box::new(C::Array(vec![
            C::Bytes(protected),
            C::Map(Vec::new()),
            C::Bytes(payload.clone()),
            C::Bytes(signature),
        ])),
    ))
}

fn label(n: i64) -> C {
    C::Integer(n.into())
}

/// Set header parameter `n` to `value`, adding it when absent.
fn set(header: &mut Vec<(C, C)>, n: i64, value: C) {
    match header.iter_mut().find(|(k, _)| *k == label(n)) {
        Some(entry) => entry.1 = value,
        None => header.push((label(n), value)),
    }
}

/// The profile's form: the protected header without content type (label 3).
fn profile_form(statement: &[u8], signer: &dyn CheckpointSigner) -> Vec<u8> {
    resigned(statement, signer, |h| h.retain(|(k, _)| *k != label(3)))
}

/// A one-entry card holding `checkpoint`, and its anchor.
fn card(checkpoint: &[u8]) -> (Value, String) {
    (
        json!({
            "window": 1,
            "history": [{
                "position": 0,
                "checkpoint": hex::encode(checkpoint),
                "receipts": [],
                "consistency_from_previous": null,
            }],
        }),
        hex::encode(Sha256::digest(checkpoint)),
    )
}

fn keyed(checkpoint: &[u8], keys: &[TrustedKey]) -> Option<&'static str> {
    let (card, anchor) = card(checkpoint);
    check_history_card_2_with_keys(&card, &anchor, keys)
}

#[test]
fn each_algorithm_verifies_in_both_forms() {
    for signer in signers() {
        let alg = signer.algorithm();
        let written = written_checkpoint(signer.as_ref());
        let profile = profile_form(&written, signer.as_ref());
        // A key for another log, listed first, changes nothing.
        let keys = [
            trusted(signer.as_ref(), "https://log.example/other"),
            trusted(signer.as_ref(), LOG),
        ];
        assert_eq!(keyed(&written, &keys), None, "alg {alg}, writer form");
        assert_eq!(keyed(&profile, &keys), None, "alg {alg}, profile form");
    }
}

#[test]
fn the_unkeyed_check_keeps_to_eddsa() {
    for signer in signers() {
        let alg = signer.algorithm();
        let (card, anchor) = card(&written_checkpoint(signer.as_ref()));
        let log_keys = [hex::encode(signer.public_key())];
        let want = if alg == ALG_EDDSA { None } else { INVALID };
        assert_eq!(
            check_history_card_2(&card, &anchor, &log_keys),
            want,
            "alg {alg}"
        );
    }
}

#[test]
fn another_key_of_the_same_algorithm_does_not_verify() {
    let others = [
        ed25519(8, ALG_EDDSA),
        ed25519(8, ALG_ED25519),
        ml_dsa(MlDsaAlgorithm::MlDsa65, 8),
        ml_dsa(MlDsaAlgorithm::MlDsa87, 8),
    ];
    for (signer, other) in signers().iter().zip(&others) {
        let checkpoint = written_checkpoint(signer.as_ref());
        let alg = signer.algorithm();
        assert_eq!(
            keyed(&checkpoint, &[trusted(other.as_ref(), LOG)]),
            INVALID,
            "alg {alg}"
        );
    }
}

#[test]
fn a_key_trusted_only_for_another_log_does_not_verify() {
    for signer in signers() {
        let checkpoint = written_checkpoint(signer.as_ref());
        let alg = signer.algorithm();
        let keys = [trusted(signer.as_ref(), "https://log.example/other")];
        assert_eq!(keyed(&checkpoint, &keys), INVALID, "alg {alg}");
    }
}

#[test]
fn no_key_trusts_nothing() {
    for signer in signers() {
        let checkpoint = written_checkpoint(signer.as_ref());
        assert_eq!(
            keyed(&checkpoint, &[]),
            INVALID,
            "alg {}",
            signer.algorithm()
        );
    }
}

#[test]
fn a_kid_that_is_not_the_signing_keys_does_not_verify() {
    for signer in signers() {
        let alg = signer.algorithm();
        let mine = trusted(signer.as_ref(), LOG);
        let theirs_signer = match alg {
            ALG_ML_DSA_65 => ml_dsa(MlDsaAlgorithm::MlDsa65, 9),
            ALG_ML_DSA_87 => ml_dsa(MlDsaAlgorithm::MlDsa87, 9),
            _ => ed25519(9, alg),
        };
        let theirs = trusted(theirs_signer.as_ref(), LOG);
        let written = written_checkpoint(signer.as_ref());
        // Signed by this key, naming another trusted key.
        let named_other = resigned(&written, signer.as_ref(), |h| {
            set(h, 4, C::Bytes(theirs.key_id(alg).unwrap()))
        });
        assert_eq!(
            keyed(&named_other, &[mine.clone(), theirs.clone()]),
            INVALID,
            "alg {alg}: another key's kid"
        );
        // Signed by this key, naming it by SHA-256 of its raw bytes: not the
        // raw key an Ed25519 kid is, nor the COSE Key Thumbprint an ML-DSA
        // kid is.
        let other_form = Sha256::digest(&mine.public_key).to_vec();
        assert_ne!(Some(&other_form), mine.key_id(alg).as_ref(), "alg {alg}");
        let wrong_form = resigned(&written, signer.as_ref(), |h| {
            set(h, 4, C::Bytes(other_form))
        });
        assert_eq!(
            keyed(&wrong_form, &[mine]),
            INVALID,
            "alg {alg}: the other kid form"
        );
    }
}

#[test]
fn an_ml_dsa_65_signature_under_the_ml_dsa_87_alg_does_not_verify() {
    let signer65 = ml_dsa(MlDsaAlgorithm::MlDsa65, 7);
    let key87 = trusted(ml_dsa(MlDsaAlgorithm::MlDsa87, 7).as_ref(), LOG);
    let statement = resigned(
        &written_checkpoint(signer65.as_ref()),
        signer65.as_ref(),
        |h| {
            set(h, 1, label(ALG_ML_DSA_87));
            set(h, 4, C::Bytes(key87.key_id(ALG_ML_DSA_87).unwrap()));
        },
    );
    assert_eq!(keyed(&statement, &[key87]), INVALID);
}

#[test]
fn crit_is_refused_even_when_signed() {
    for signer in signers() {
        let written = written_checkpoint(signer.as_ref());
        let statement = resigned(&written, signer.as_ref(), |h| {
            set(h, 2, C::Array(vec![label(1)]))
        });
        let keys = [trusted(signer.as_ref(), LOG)];
        assert_eq!(
            keyed(&statement, &keys),
            INVALID,
            "alg {}",
            signer.algorithm()
        );
    }
}

#[test]
fn an_unknown_alg_is_refused_even_when_signed() {
    // ES256 (-7) in the header, signed correctly by an Ed25519 key whose raw
    // key is the kid.
    let signer = ed25519(7, ALG_EDDSA);
    let statement = resigned(&written_checkpoint(signer.as_ref()), signer.as_ref(), |h| {
        set(h, 1, label(-7))
    });
    assert_eq!(keyed(&statement, &[trusted(signer.as_ref(), LOG)]), INVALID);
}

#[test]
fn a_changed_signature_does_not_verify() {
    for signer in signers() {
        let mut checkpoint = written_checkpoint(signer.as_ref());
        let last = checkpoint.len() - 1;
        checkpoint[last] ^= 1;
        let keys = [trusted(signer.as_ref(), LOG)];
        assert_eq!(
            keyed(&checkpoint, &keys),
            INVALID,
            "alg {}",
            signer.algorithm()
        );
    }
}

/// Every card of `history-card-2.json` gives the same finding under its
/// Ed25519 log keys, trusted for each log its checkpoints name, as under the
/// unkeyed check.
#[test]
fn the_corpus_reads_the_same_keyed() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors/evidence-request/history-card-2.json");
    let corpus: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let log_keys: Vec<String> = corpus["log_keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k.as_str().unwrap().to_string())
        .collect();
    let cases = corpus["cases"].as_array().unwrap();
    let mut logs: Vec<String> = cases
        .iter()
        .filter_map(|case| case["card"]["history"].as_array())
        .flatten()
        .filter_map(|entry| issuer(entry["checkpoint"].as_str()?))
        .collect();
    logs.sort();
    logs.dedup();
    assert!(!logs.is_empty());
    let keys: Vec<TrustedKey> = logs
        .iter()
        .flat_map(|log| {
            log_keys.iter().map(move |key| TrustedKey {
                log_id: log.clone(),
                public_key: hex::decode(key).unwrap(),
            })
        })
        .collect();
    for case in cases {
        let id = case["id"].as_str().unwrap();
        let anchor = case["anchor"].as_str().unwrap();
        assert_eq!(
            check_history_card_2_with_keys(&case["card"], anchor, &keys),
            check_history_card_2(&case["card"], anchor, &log_keys),
            "{id}"
        );
    }
}

/// The CWT `iss` of a hex checkpoint, when it reads as one.
fn issuer(checkpoint: &str) -> Option<String> {
    let bytes = hex::decode(checkpoint).ok()?;
    let C::Tag(18, body) = ciborium::from_reader::<C, _>(bytes.as_slice()).ok()? else {
        return None;
    };
    let C::Array(parts) = *body else { return None };
    let C::Bytes(protected) = parts.first()? else {
        return None;
    };
    let header: C = ciborium::from_reader(protected.as_slice()).ok()?;
    let claims = header
        .as_map()?
        .iter()
        .find(|(k, _)| *k == label(15))?
        .1
        .as_map()?;
    claims
        .iter()
        .find(|(k, _)| *k == label(1))?
        .1
        .as_text()
        .map(str::to_string)
}
