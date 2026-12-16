//! Byte-identical derivatives of the donated scitt-cose conformance corpus.
use base64::{engine::general_purpose::STANDARD, Engine as _};
use ed25519_dalek::VerifyingKey;
use evidence_request::receipt::{self, ReceiptError};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

fn vector_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/scitt-proof-array")
}
fn verify_pinned_checksums() {
    let dir = vector_dir();
    let sums = std::fs::read_to_string(dir.join("SHA256SUMS")).unwrap();
    let mut checked = 0;
    for line in sums.lines() {
        let (want, name) = line.split_once("  ").unwrap();
        let bytes = std::fs::read(dir.join(name)).unwrap();
        assert_eq!(
            hex::encode(Sha256::digest(bytes)),
            want,
            "{name}: pinned checksum mismatch"
        );
        checked += 1;
    }
    assert_eq!(checked, 7, "all donated consumer files must be pinned");
}
fn vector(case: &str, file: &str) -> Vec<u8> {
    verify_pinned_checksums();
    std::fs::read(vector_dir().join(case).join(file)).unwrap()
}
#[test]
fn donated_files_match_pinned_checksums() {
    verify_pinned_checksums();
}
fn inputs(case: &str) -> (Vec<u8>, VerifyingKey) {
    let expected: serde_json::Value =
        serde_json::from_slice(&vector(case, "expected.json")).unwrap();
    let leaf = hex::decode(expected["leaf_entry"].as_str().unwrap()).unwrap();
    let pem = String::from_utf8(vector(case, "log-key.pub")).unwrap();
    let der = STANDARD
        .decode(
            pem.lines()
                .filter(|l| !l.starts_with("-----"))
                .collect::<String>(),
        )
        .unwrap();
    assert_eq!(
        &der[..12],
        &[0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00]
    );
    (
        leaf,
        VerifyingKey::from_bytes(der[12..].try_into().unwrap()).unwrap(),
    )
}
#[test]
fn donated_target_proof_at_index_one_and_swapped_pair_verify() {
    let case = "valid-eddsa-multi-proof";
    let (leaf, key) = inputs(case);
    for filename in ["receipt.cose", "receipt-reordered.cose"] {
        let bytes = vector(case, filename);
        assert_eq!(receipt::check_form(&bytes), Ok(()));
        assert_eq!(receipt::verify(&bytes, &leaf, &key), Ok(()), "{filename}");
    }
}
#[test]
fn donated_zero_tree_check_form_returns_malformed() {
    let bytes = vector("fail-zero-size-proof", "receipt.cose");
    assert!(matches!(
        receipt::check_form(&bytes),
        Err(ReceiptError::Malformed(_))
    ));
}
#[test]
fn donated_zero_tree_verify_with_key_returns_malformed() {
    let case = "fail-zero-size-proof";
    let (leaf, key) = inputs(case);
    let bytes = vector(case, "receipt.cose");
    assert!(matches!(
        receipt::verify(&bytes, &leaf, &key),
        Err(ReceiptError::Malformed(_))
    ));
}

/// A one-leaf receipt for `leaf` whose protected `alg` is the integer `alg`,
/// signed by `sign` over the RFC 9162 root.
fn one_leaf_receipt(alg: i64, leaf: &[u8], sign: impl Fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
    use coset::{
        cbor::Value, CoseSign1Builder, HeaderBuilder, RegisteredLabelWithPrivate,
        TaggedCborSerializable,
    };
    let mut proof = Vec::new();
    coset::cbor::ser::into_writer(
        &Value::Array(vec![
            Value::Integer(1.into()),
            Value::Integer(0.into()),
            Value::Array(vec![]),
        ]),
        &mut proof,
    )
    .unwrap();
    let mut protected = HeaderBuilder::new()
        .value(395, Value::Integer(1.into()))
        .build();
    protected.alg = Some(RegisteredLabelWithPrivate::PrivateUse(alg));
    let unprotected = HeaderBuilder::new()
        .value(
            396,
            Value::Map(vec![(
                Value::Integer((-1).into()),
                Value::Array(vec![Value::Bytes(proof)]),
            )]),
        )
        .build();
    let root = Sha256::digest([&[0u8][..], leaf].concat());
    CoseSign1Builder::new()
        .protected(protected)
        .unprotected(unprotected)
        .create_detached_signature(&root, &[], |tbs| sign(tbs))
        .build()
        .to_tagged_vec()
        .unwrap()
}

/// Alg -19 (Ed25519, RFC 9864) verifies beside -8 under the same strict check;
/// a malformed -19 receipt, and an unrelated alg, are refused.
#[test]
fn alg_19_verifies_beside_eddsa_and_is_held_to_the_strict_check() {
    use ed25519_dalek::Signer as _;
    let leaf = b"leaf entry";
    let signing = ed25519_dalek::SigningKey::from_bytes(&[6; 32]);
    let key = signing.verifying_key();
    for alg in [-8, -19] {
        let good = one_leaf_receipt(alg, leaf, |tbs| signing.sign(tbs).to_bytes().to_vec());
        assert_eq!(receipt::check_form(&good), Ok(()), "alg {alg}");
        assert_eq!(receipt::verify(&good, leaf, &key), Ok(()), "alg {alg}");
        assert_eq!(
            receipt::verify(&good, b"other leaf", &key),
            Err(ReceiptError::NotForThisLeaf),
            "alg {alg}"
        );
        let flipped = one_leaf_receipt(alg, leaf, |tbs| {
            let mut signature = signing.sign(tbs).to_bytes().to_vec();
            signature[0] ^= 1;
            signature
        });
        assert_eq!(
            receipt::verify(&flipped, leaf, &key),
            Err(ReceiptError::NotForThisLeaf),
            "alg {alg}"
        );
        // A small-order key and forged signature (R the identity, S = 0)
        // satisfy the cofactorless equation but not the strict one.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let forged = one_leaf_receipt(alg, leaf, |_| [identity, [0u8; 32]].concat());
        let weak = VerifyingKey::from_bytes(&identity).unwrap();
        assert!(receipt::verify(&forged, leaf, &weak).is_err(), "alg {alg}");
    }
    let es256 = one_leaf_receipt(-7, leaf, |_| vec![0; 64]);
    assert!(matches!(
        receipt::check_form(&es256),
        Err(ReceiptError::Malformed(_))
    ));
}
