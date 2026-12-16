// SPDX-License-Identifier: BSD-3-Clause
//! Runs the shared `vectors/producer-envelope/` corpus, as
//! `go/envelope/vectors_test.go` does.

use agent_action_capsule::envelope::verify;
use serde_json::Value;
use std::path::PathBuf;

#[test]
fn producer_envelope_corpus() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/producer-envelope");
    let read_json = |path: PathBuf| -> Value {
        serde_json::from_slice(&std::fs::read(&path).expect("read")).expect("json")
    };
    let manifest = read_json(root.join("vectors.json"));
    let cases = manifest["cases"].as_array().expect("cases");
    assert_eq!(manifest["count"].as_u64(), Some(cases.len() as u64));
    for case in cases {
        let dir = root.join(case["name"].as_str().expect("name"));
        let capsule_id = std::fs::read_to_string(dir.join("capsule_id.txt")).expect("capsule_id");
        let envelope = std::fs::read(dir.join("envelope.cose")).expect("envelope");
        let expected = read_json(dir.join("expected.json"));

        let result = verify(capsule_id.trim(), &envelope);
        let codes: Vec<&str> = result.findings.iter().map(|f| f.code.as_str()).collect();
        let want: Vec<&str> = expected["finding_codes"]
            .as_array()
            .expect("finding_codes")
            .iter()
            .map(|c| c.as_str().expect("code"))
            .collect();
        assert_eq!(result.ok, expected["ok"].as_bool().expect("ok"), "{dir:?}");
        assert_eq!(codes, want, "{dir:?}");
        let key = expected["public_key_hex"].as_str().unwrap_or("");
        assert_eq!(hex::encode(&result.public_key), key, "{dir:?}");
    }
}

/// #322: a key of small order verifies a forged signature over any message
/// under the cofactorless equation (R = the identity, S = 0 under the identity
/// key), so a producer envelope under one is refused, whatever its encoding.
#[test]
fn producer_envelope_refuses_small_order_key() {
    use agent_action_capsule::cosekey::{self, Key};
    use coset::{iana, CoseSign1Builder, HeaderBuilder, TaggedCborSerializable};

    let mut identity = vec![1u8];
    identity.extend([0u8; 31]);
    let mut p_plus_1 = vec![0xeeu8];
    p_plus_1.extend([0xffu8; 30]);
    p_plus_1.push(0x7f);
    let mut order_2 = p_plus_1.clone();
    order_2[0] = 0xec;
    let mut forged_signature = identity.clone();
    forged_signature.extend([0u8; 32]);
    let payload: Vec<u8> = (32u8..64).collect();

    for (name, key) in [
        ("identity", identity),
        ("identity y = p + 1", p_plus_1),
        ("order 2", order_2),
        ("order 4", vec![0u8; 32]),
    ] {
        let k = Key {
            kty: cosekey::KTY_OKP,
            alg: cosekey::ALG_EDDSA,
            crv: cosekey::CRV_ED25519,
            public: key.clone(),
        };
        assert!(
            !cosekey::verify(&k, cosekey::ALG_EDDSA, b"any message", &forged_signature),
            "{name}"
        );

        let envelope = CoseSign1Builder::new()
            .protected(
                HeaderBuilder::new()
                    .algorithm(iana::Algorithm::EdDSA)
                    .content_type(agent_action_capsule::envelope::CONTENT_TYPE.to_string())
                    .key_id(key)
                    .build(),
            )
            .payload(payload.clone())
            .signature(forged_signature.clone())
            .build()
            .to_tagged_vec()
            .expect("encode");
        let result = verify(&hex::encode(&payload), &envelope);
        assert!(!result.ok, "{name}");
        let codes: Vec<&str> = result.findings.iter().map(|f| f.code.as_str()).collect();
        assert_eq!(codes, ["envelope_signature_invalid"], "{name}");
    }
}

/// Alg -19 (Ed25519, RFC 9864) is a receipt alg, not a Producer Envelope alg
/// (AAC draft -07): an envelope carrying it is refused though its signature
/// is valid. The same -19 verifies under an OKP key in `cosekey::verify`.
#[test]
fn alg_19_is_a_receipt_alg_not_an_envelope_alg() {
    use agent_action_capsule::cosekey::{self, Key};
    use coset::{
        CoseSign1Builder, HeaderBuilder, RegisteredLabelWithPrivate, TaggedCborSerializable,
    };
    use ed25519_dalek::Signer as _;

    let signing = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    let public = signing.verifying_key().to_bytes().to_vec();
    let payload: Vec<u8> = (32u8..64).collect();
    let mut protected = HeaderBuilder::new()
        .content_type(agent_action_capsule::envelope::CONTENT_TYPE.to_string())
        .key_id(public.clone())
        .build();
    protected.alg = Some(RegisteredLabelWithPrivate::PrivateUse(-19));
    let envelope = CoseSign1Builder::new()
        .protected(protected)
        .payload(payload.clone())
        .create_signature(&[], |tbs| signing.sign(tbs).to_bytes().to_vec())
        .build()
        .to_tagged_vec()
        .expect("encode");
    let result = verify(&hex::encode(&payload), &envelope);
    assert!(!result.ok);
    let codes: Vec<&str> = result.findings.iter().map(|f| f.code.as_str()).collect();
    assert_eq!(codes, ["envelope_algorithm_mismatch"]);

    let key = Key {
        kty: cosekey::KTY_OKP,
        alg: 0,
        crv: cosekey::CRV_ED25519,
        public,
    };
    let signature = signing.sign(b"message").to_bytes();
    for alg in [cosekey::ALG_EDDSA, cosekey::ALG_ED25519] {
        assert!(
            cosekey::verify(&key, alg, b"message", &signature),
            "alg {alg}"
        );
        assert!(
            !cosekey::verify(&key, alg, b"other", &signature),
            "alg {alg}"
        );
        assert!(
            !cosekey::verify(&key, alg, b"message", &signature[..63]),
            "alg {alg}"
        );
    }
}
