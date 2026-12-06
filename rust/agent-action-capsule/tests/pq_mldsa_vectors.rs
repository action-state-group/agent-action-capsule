// SPDX-License-Identifier: BSD-3-Clause
//! Runs `vectors/pq-mldsa/envelope/`, as `go/envelope/pq_vectors_test.go`
//! does, and checks the record-level entry point under ML-DSA.

use agent_action_capsule::cosekey::{self, Key, ThumbprintHash};
use agent_action_capsule::envelope::{
    verify, verify_record_signature, verify_record_signature_with_keys, verify_with_keys, AUTHORED,
    CONTENT_TYPE, INVALID,
};
use ml_dsa::{MlDsa65, MlDsa87, Seed, SigningKey};
use serde_json::{json, Map, Value};
use std::path::PathBuf;

fn corpus() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors/pq-mldsa/envelope/vectors.json");
    serde_json::from_slice(&std::fs::read(path).expect("read")).expect("json")
}

fn keys_of(case: &Value) -> Vec<Key> {
    case["keys"]
        .as_array()
        .expect("keys")
        .iter()
        .map(|k| cosekey::parse(&hex::decode(k.as_str().expect("hex")).expect("hex")).expect("key"))
        .collect()
}

#[test]
fn pq_envelope_corpus() {
    let corpus = corpus();
    let cases = corpus["cases"].as_array().expect("cases");
    assert_eq!(corpus["count"].as_u64(), Some(cases.len() as u64));
    assert_eq!(cases.len(), 11);
    for case in cases {
        let name = case["name"].as_str().expect("name");
        let envelope = hex::decode(case["envelope"].as_str().expect("envelope")).expect("hex");
        let result = verify_with_keys(
            case["capsule_id"].as_str().expect("capsule_id"),
            &envelope,
            &keys_of(case),
        );
        let expected = &case["expected"];
        assert_eq!(result.ok, expected["ok"].as_bool().expect("ok"), "{name}");
        let codes: Vec<&str> = result.findings.iter().map(|f| f.code.as_str()).collect();
        let want: Vec<&str> = expected["finding_codes"]
            .as_array()
            .expect("codes")
            .iter()
            .map(|c| c.as_str().expect("code"))
            .collect();
        assert_eq!(codes, want, "{name}");
        if result.ok {
            assert_eq!(Some(result.alg), expected["alg"].as_i64(), "{name}");
            assert_eq!(
                hex::encode(&result.public_key),
                expected["public_key_hex"].as_str().expect("key"),
                "{name}"
            );
        } else {
            assert!(result.public_key.is_empty(), "{name}");
            assert_eq!(result.alg, 0, "{name}");
        }
    }
}

/// `verify`, which has no candidate keys, still verifies -8 and reports an
/// ML-DSA envelope as unresolved rather than invalid.
#[test]
fn verify_without_keys_leaves_mldsa_unresolved() {
    let corpus = corpus();
    for case in corpus["cases"].as_array().expect("cases") {
        let envelope = hex::decode(case["envelope"].as_str().expect("envelope")).expect("hex");
        let capsule_id = case["capsule_id"].as_str().expect("capsule_id");
        match case["name"].as_str().expect("name") {
            "mldsa65-valid" | "mldsa87-cnsa-valid" => {
                let result = verify(capsule_id, &envelope);
                assert_eq!(result.findings.len(), 1);
                assert_eq!(result.findings[0].code, "envelope_key_unresolved");
            }
            "ed25519-valid-with-keys" => assert!(verify(capsule_id, &envelope).ok),
            _ => {}
        }
    }
}

/// A key's non-shortest but definite-length encoding names the same key, as
/// in Go's decoder: kty written `18 01` selects the same candidate.
#[test]
fn equivalent_key_encoding_selects_the_same_candidate() {
    let corpus = corpus();
    let case = &corpus["cases"][0];
    let raw = hex::decode(case["keys"][0].as_str().expect("key")).expect("hex");
    // a3 01 07 ...: rewrite the kty entry `01 07` as `01 18 07`.
    assert_eq!(&raw[..3], &[0xa3, 0x01, 0x07]);
    let mut longer = vec![0xa3, 0x01, 0x18, 0x07];
    longer.extend_from_slice(&raw[3..]);
    assert_eq!(
        cosekey::parse(&longer).expect("parse"),
        cosekey::parse(&raw).expect("parse")
    );
    let envelope = hex::decode(case["envelope"].as_str().expect("envelope")).expect("hex");
    let result = verify_with_keys(
        case["capsule_id"].as_str().expect("capsule_id"),
        &envelope,
        &[cosekey::parse(&longer).expect("parse")],
    );
    assert!(result.ok, "{:?}", result.findings);
}

#[test]
fn cosekey_parse_refuses_bad_keys() {
    let corpus = corpus();
    let raw = hex::decode(corpus["cases"][0]["keys"][0].as_str().expect("key")).expect("hex");
    assert!(cosekey::parse(&[]).is_err());
    assert!(cosekey::parse(&raw[..raw.len() - 1]).is_err());
    assert!(cosekey::parse(&[0xa0]).is_err());
    assert!(cosekey::parse(&[0x80]).is_err());
    // Private material: an OKP key with d, an AKP key with priv.
    let mut okp = vec![0xa4, 0x01, 0x01, 0x20, 0x06, 0x21, 0x58, 0x20];
    okp.extend_from_slice(&[7; 32]);
    okp.extend_from_slice(&[0x23, 0x58, 0x20]);
    okp.extend_from_slice(&[9; 32]);
    assert!(cosekey::parse(&okp).unwrap_err().contains("private"));
    let mut akp = vec![0xa4, 0x01, 0x07, 0x03, 0x38, 0x30, 0x21, 0x40];
    akp.extend_from_slice(&[0x20, 0x40]);
    assert!(cosekey::parse(&akp).is_err());
}

// ---- the record entry point under ML-DSA --------------------------------------

/// A CBOR head in its shortest form.
fn head(out: &mut Vec<u8>, major: u8, n: usize) {
    let m = major << 5;
    match n {
        0..=23 => out.push(m | n as u8),
        24..=0xff => out.extend_from_slice(&[m | 24, n as u8]),
        _ => out.extend_from_slice(&[m | 25, (n >> 8) as u8, n as u8]),
    }
}

fn bytes(out: &mut Vec<u8>, b: &[u8]) {
    head(out, 2, b.len());
    out.extend_from_slice(b);
}

fn sig_structure(protected: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x84, 0x6a];
    out.extend_from_slice(b"Signature1");
    bytes(&mut out, protected);
    out.push(0x40);
    bytes(&mut out, payload);
    out
}

type Signer = Box<dyn Fn(&[u8]) -> Vec<u8>>;

/// A Producer Envelope for `capsule_id` under an ML-DSA key from `seed`,
/// returning the envelope, the key and the thumbprint used as kid.
fn mldsa_envelope(
    alg: i64,
    seed: u8,
    kid_hash: ThumbprintHash,
    capsule_id: &str,
) -> (Vec<u8>, Key, Vec<u8>) {
    let seed = Seed::from([seed; 32]);
    let (public, sign): (Vec<u8>, Signer) = if alg == cosekey::ALG_MLDSA65 {
        let sk = SigningKey::<MlDsa65>::from_seed(&seed);
        let public = ml_dsa::signature::Keypair::verifying_key(&sk)
            .encode()
            .to_vec();
        (
            public,
            Box::new(move |m| {
                sk.expanded_key()
                    .sign_deterministic(m, &[])
                    .expect("sign")
                    .encode()
                    .to_vec()
            }),
        )
    } else {
        let sk = SigningKey::<MlDsa87>::from_seed(&seed);
        let public = ml_dsa::signature::Keypair::verifying_key(&sk)
            .encode()
            .to_vec();
        (
            public,
            Box::new(move |m| {
                sk.expanded_key()
                    .sign_deterministic(m, &[])
                    .expect("sign")
                    .encode()
                    .to_vec()
            }),
        )
    };
    let key = Key {
        kty: cosekey::KTY_AKP,
        alg,
        crv: 0,
        public,
    };
    let kid = cosekey::thumbprint(&key, kid_hash).expect("thumbprint");
    // {1: alg, 3: content type, 4: kid}
    let mut protected = vec![0xa3, 0x01, 0x38, (-1 - alg) as u8, 0x03];
    head(&mut protected, 3, CONTENT_TYPE.len());
    protected.extend_from_slice(CONTENT_TYPE.as_bytes());
    protected.push(0x04);
    bytes(&mut protected, &kid);
    let payload = hex::decode(capsule_id).expect("hex");
    let signature = sign(&sig_structure(&protected, &payload));
    let mut envelope = vec![0xd2, 0x84];
    bytes(&mut envelope, &protected);
    envelope.push(0xa0);
    bytes(&mut envelope, &payload);
    bytes(&mut envelope, &signature);
    (envelope, key, kid)
}

fn record_with(envelope: &[u8], key_id: &[u8]) -> Value {
    let mut record = Map::new();
    record.insert("canonicalization_id".into(), json!("jcs"));
    record.insert("action".into(), json!("example"));
    let capsule_id = {
        let mut copy = record.clone();
        copy.remove("capsule_id");
        agent_action_capsule::canonical::json_digest(&Value::Object(copy)).expect("digest")
    };
    record.insert("capsule_id".into(), json!(capsule_id));
    record.insert("signature".into(), json!(hex::encode(envelope)));
    record.insert("key_id".into(), json!(hex::encode(key_id)));
    Value::Object(record)
}

fn record_capsule_id() -> String {
    let record = json!({"canonicalization_id": "jcs", "action": "example"});
    agent_action_capsule::canonical::json_digest(&record).expect("digest")
}

#[test]
fn a_real_mldsa_record_is_authored_when_key_id_is_the_thumbprint() {
    let capsule_id = record_capsule_id();
    for (alg, seed, hash, key_id_hash) in [
        (
            cosekey::ALG_MLDSA65,
            1,
            ThumbprintHash::Sha256,
            ThumbprintHash::Sha256,
        ),
        (
            cosekey::ALG_MLDSA87,
            2,
            ThumbprintHash::Sha256,
            ThumbprintHash::Sha256,
        ),
        // The CNSA 2.0 profile: a 48-byte SHA-384 kid and key_id.
        (
            cosekey::ALG_MLDSA87,
            3,
            ThumbprintHash::Sha384,
            ThumbprintHash::Sha384,
        ),
        // kid and key_id may use different hashes of the same key (-50).
        (
            cosekey::ALG_MLDSA87,
            4,
            ThumbprintHash::Sha256,
            ThumbprintHash::Sha384,
        ),
    ] {
        let (envelope, key, _) = mldsa_envelope(alg, seed, hash, &capsule_id);
        let key_id = cosekey::thumbprint(&key, key_id_hash).expect("thumbprint");
        let record = record_with(&envelope, &key_id);
        let candidates = [key.clone()];
        assert_eq!(
            verify_record_signature_with_keys(&record, &candidates),
            (AUTHORED, vec![]),
            "alg {alg} kid {hash:?} key_id {key_id_hash:?}"
        );
        // No candidates: the existing entry point cannot resolve the key.
        assert_eq!(verify_record_signature(&record).0, INVALID);
        // A key_id that is not the thumbprint: the raw AKP key, another key's
        // thumbprint, a truncation.
        let (_, other, _) = mldsa_envelope(alg, seed + 10, hash, &capsule_id);
        for bad in [
            key.public.clone(),
            cosekey::thumbprint(&other, ThumbprintHash::Sha256).expect("thumbprint"),
            key_id[..31].to_vec(),
        ] {
            let record = record_with(&envelope, &bad);
            assert_eq!(
                verify_record_signature_with_keys(&record, &candidates).0,
                INVALID,
                "alg {alg}"
            );
        }
    }
}

#[test]
fn a_sha384_key_id_is_refused_for_mldsa65() {
    let capsule_id = record_capsule_id();
    let (envelope, key, _) =
        mldsa_envelope(cosekey::ALG_MLDSA65, 5, ThumbprintHash::Sha256, &capsule_id);
    let key_id = cosekey::thumbprint(&key, ThumbprintHash::Sha384).expect("thumbprint");
    let record = record_with(&envelope, &key_id);
    assert_eq!(
        verify_record_signature_with_keys(&record, &[key]).0,
        INVALID
    );
}

#[test]
fn a_tampered_mldsa_record_is_invalid() {
    let capsule_id = record_capsule_id();
    let (envelope, key, kid) =
        mldsa_envelope(cosekey::ALG_MLDSA65, 6, ThumbprintHash::Sha256, &capsule_id);
    let mut record = record_with(&envelope, &kid);
    record["action"] = json!("tampered");
    assert_eq!(
        verify_record_signature_with_keys(&record, &[key]).0,
        INVALID
    );
}

/// A well-sized ML-DSA signature whose hint encoding is not valid: the
/// fixed-length decode fails and is reported as an invalid signature.
#[test]
fn an_undecodable_mldsa_signature_is_invalid() {
    let capsule_id = record_capsule_id();
    let (mut envelope, key, _) =
        mldsa_envelope(cosekey::ALG_MLDSA65, 7, ThumbprintHash::Sha256, &capsule_id);
    // The hint block ends the signature: set its last byte (the count of the
    // last polynomial) above the maximum number of hints.
    let last = envelope.len() - 1;
    envelope[last] = 0xff;
    let result = verify_with_keys(&capsule_id, &envelope, &[key]);
    assert!(!result.ok);
    assert_eq!(result.findings[0].code, "envelope_signature_invalid");
}

/// RFC 9964 Appendix A.2 gives each example key's kid as its SHA-256 COSE
/// Key Thumbprint: an oracle for `thumbprint` independent of this code.
#[test]
fn thumbprints_match_the_rfc_9964_examples() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../go/cosekey/testdata/rfc9964-a2-keys.json");
    let file: Value = serde_json::from_slice(&std::fs::read(path).expect("read")).expect("json");
    let keys = file["keys"].as_array().expect("keys");
    assert_eq!(keys.len(), 2);
    for example in keys {
        let alg = example["alg"].as_i64().expect("alg");
        let key = Key {
            kty: cosekey::KTY_AKP,
            alg,
            crv: 0,
            public: hex::decode(example["pub"].as_str().expect("pub")).expect("hex"),
        };
        let thumbprint = cosekey::thumbprint(&key, ThumbprintHash::Sha256).expect("thumbprint");
        assert_eq!(
            hex::encode(thumbprint),
            example["kid"].as_str().expect("kid"),
            "alg {alg}"
        );
    }
}

/// A COSE_Key may carry an optional field the profile does not read, tagged:
/// Go's decoder keeps it and uses kty, alg and pub, so Rust selects the same
/// candidate. An invalid two-byte simple value is refused by both.
#[test]
fn key_with_extra_fields_parses_as_go_does() {
    let corpus = corpus();
    let raw = hex::decode(corpus["cases"][0]["keys"][0].as_str().expect("key")).expect("hex");
    assert_eq!(raw[0], 0xa3);
    // a4 ..., extra entry {5: 6(0)} appended: key 05, tag 6 around 0.
    let mut tagged = raw.clone();
    tagged[0] = 0xa4;
    tagged.extend_from_slice(&[0x05, 0xc6, 0x00]);
    assert_eq!(
        cosekey::parse(&tagged).expect("parse"),
        cosekey::parse(&raw).expect("parse")
    );
    let mut bad_simple = raw.clone();
    bad_simple[0] = 0xa4;
    bad_simple.extend_from_slice(&[0x05, 0xf8, 0x10]);
    assert!(cosekey::parse(&bad_simple).is_err());
}

/// 8192 bytes are read; 8193 are too large. A wrong signature length is
/// reported before an unresolved key, as in Go.
#[test]
fn size_bound_and_check_order() {
    let corpus = corpus();
    let case = &corpus["cases"][0];
    let capsule_id = case["capsule_id"].as_str().expect("capsule_id");
    let envelope = hex::decode(case["envelope"].as_str().expect("envelope")).expect("hex");
    let at_bound = vec![0u8; 8192];
    assert_eq!(
        verify(capsule_id, &at_bound).findings[0].code,
        "envelope_malformed"
    );
    let over = vec![0u8; 8193];
    assert_eq!(
        verify(capsule_id, &over).findings[0].code,
        "envelope_too_large"
    );
    // The signature is the final byte string, head `59 0c ed` (3309 bytes):
    // rebuild it one byte short with a matching head.
    let mut short = envelope[..envelope.len() - 3312].to_vec();
    short.extend_from_slice(&[0x59, 0x0c, 0xec]);
    short.extend_from_slice(&envelope[envelope.len() - 3309..envelope.len() - 1]);
    let result = verify_with_keys(capsule_id, &short, &[]);
    assert_eq!(result.findings[0].code, "envelope_signature_invalid");
}

/// Go's cosekey decoder, probed on these inputs: tags around the key or a
/// field are read through; four levels of arrays and maps are the most; an
/// unsigned integer past int64 is refused.
#[test]
fn key_reading_limits_match_go() {
    let corpus = corpus();
    let raw = hex::decode(corpus["cases"][0]["keys"][0].as_str().expect("key")).expect("hex");
    let want = cosekey::parse(&raw).expect("parse");
    let with = |extra: &[u8]| {
        let mut key = raw.clone();
        key[0] = 0xa4;
        key.extend_from_slice(extra);
        cosekey::parse(&key)
    };
    let mut tagged_key = vec![0xc6];
    tagged_key.extend_from_slice(&raw);
    assert_eq!(cosekey::parse(&tagged_key).expect("tagged key"), want);
    assert_eq!(
        with(&[0x05, 0x81, 0x81, 0x81, 0x00]).expect("3 arrays"),
        want
    );
    assert!(with(&[0x05, 0x81, 0x81, 0x81, 0x81, 0x00]).is_err());
    let big = [0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    assert!(with(&[&[0x05][..], &big[..]].concat()).is_err());
    assert!(with(&[&big[..], &[0x00][..]].concat()).is_err());
    assert_eq!(with(&[0x05, 0xc6, 0xc6, 0xc6, 0x00]).expect("tags"), want);
}
