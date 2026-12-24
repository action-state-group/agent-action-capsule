//! The person signature vectors (`vectors/person-signature-v0/`) through the
//! public API, then the behaviour the corpus does not cover.

use agent_action_capsule::person_signature::{
    verify_person_signatures, ExcludedKey, InputError, PublicKey, Reason, Report, Status,
    VerifierInputs,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use p256::ecdsa::signature::Signer as _;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn corpus() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vectors/person-signature-v0/vectors.json"
    );
    serde_json::from_slice(&std::fs::read(path).expect("vectors")).expect("JSON")
}

fn case(id: &str) -> Value {
    corpus()["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .find(|c| c["id"] == id)
        .unwrap_or_else(|| panic!("no case {id}"))
        .clone()
}

fn text(value: &Value) -> String {
    value.as_str().expect("text").to_owned()
}

fn texts(value: &Value) -> Vec<String> {
    value.as_array().expect("array").iter().map(text).collect()
}

fn b64(value: &Value) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(text(value)).expect("base64url")
}

fn public_key(value: &Value) -> PublicKey {
    PublicKey {
        alg: value["alg"].as_i64().expect("alg"),
        spki: b64(&value["spki"]),
    }
}

fn inputs(case: &Value) -> VerifierInputs {
    let inputs = &case["inputs"];
    VerifierInputs {
        target_record_digest: text(&inputs["target_record_digest"]),
        person_keys: inputs["person_keys"]
            .as_array()
            .expect("person_keys")
            .iter()
            .map(public_key)
            .collect(),
        excluded_keys: inputs["excluded_keys"]
            .as_array()
            .expect("excluded_keys")
            .iter()
            .map(|key| match key.as_str() {
                Some(raw) => ExcludedKey::Ed25519(
                    hex::decode(raw).expect("hex").try_into().expect("32 bytes"),
                ),
                None => ExcludedKey::Key(public_key(key)),
            })
            .collect(),
        relying_party_id: text(&inputs["relying_party_id"]),
        allowed_origins: texts(&inputs["allowed_origins"]),
        allowed_top_origins: texts(&inputs["allowed_top_origins"]),
        user_verification_required: inputs["user_verification_required"]
            .as_bool()
            .expect("bool"),
    }
}

/// The case's `person_signatures` as the text a carrier holds.
fn carried(case: &Value) -> Option<String> {
    case.get("person_signatures_json")
        .map(text)
        .or_else(|| case.get("person_signatures").map(Value::to_string))
}

fn run(case: &Value, inputs: &VerifierInputs) -> Report {
    verify_person_signatures(carried(case).as_deref().map(str::as_bytes), inputs)
        .expect("inputs are well formed")
}

/// The report in the shape of a case's `expected` block.
fn as_expected(report: &Report) -> Value {
    let signatures: Vec<Value> = report
        .signatures
        .iter()
        .map(|s| {
            let mut out = json!({
                "index": s.index,
                "status": s.status.as_str(),
                "reason": s.reason.map(Reason::as_str),
            });
            if let Some(f) = s.flags {
                out["flags"] = json!({"up": f.up, "uv": f.uv, "be": f.be, "bs": f.bs});
                out["sign_count"] = json!(s.sign_count);
            }
            if let Some(method) = s.method {
                out["method"] = json!(method);
            }
            out
        })
        .collect();
    json!({"signatures": signatures, "person_signature": report.status.as_str()})
}

#[test]
fn every_vector_gets_its_expected_result() {
    let corpus = corpus();
    let cases = corpus["cases"].as_array().expect("cases");
    assert_eq!(cases.len() as u64, corpus["count"].as_u64().expect("count"));
    for case in cases {
        let mut expected = case["expected"].clone();
        expected.as_object_mut().expect("object").remove("fails");
        assert_eq!(
            as_expected(&run(case, &inputs(case))),
            expected,
            "{}",
            case["id"]
        );
    }
}

#[test]
fn a_report_names_the_key_type_algorithm_and_accepted_key() {
    for (id, alg) in [("valid-es256", -7), ("valid-ed25519", -8)] {
        let case = case(id);
        let inputs = inputs(&case);
        assert_eq!(inputs.person_keys.len(), 2);
        let signature = &run(&case, &inputs).signatures[0];
        assert_eq!(signature.key_type.as_deref(), Some("webauthn"));
        assert_eq!(signature.alg, Some(alg));
        let accepted = inputs.person_keys.iter().find(|k| k.alg == alg);
        assert_eq!(signature.person_key.as_ref(), accepted);
    }
    let case = case("bad-signature");
    assert_eq!(run(&case, &inputs(&case)).signatures[0].person_key, None);
}

#[test]
fn another_policy_does_not_accept_the_signature() {
    let case = case("valid-es256");
    let mut other = inputs(&case);
    other.relying_party_id = "other.example".into();
    other.allowed_origins = vec!["https://other.example".into()];
    assert_eq!(run(&case, &other).status, Status::Fail);
}

/// Only -7 and -8 are verified: -19, which the crate's COSE code reads as
/// Ed25519, is not.
#[test]
fn an_ed25519_alg_identifier_is_not_checked() {
    let mut case = case("valid-ed25519");
    case["person_signatures"][0]["key"]["alg"] = json!(-19);
    let report = run(&case, &inputs(&case));
    assert_eq!(report.status, Status::NotChecked);
    assert_eq!(
        report.signatures[0].reason,
        Some(Reason::UnsupportedAlgorithm)
    );
}

/// Only `true`, or a `topOrigin`, makes a ceremony cross-origin (PS §6.2).
/// The client data is changed after signing, so a signature that gets past
/// step 5 fails at step 7.
#[test]
fn only_a_true_cross_origin_is_cross_origin() {
    let case = case("valid-es256");
    for (cross_origin, reason) in [
        (json!(true), Reason::CrossOrigin),
        (json!(false), Reason::BadSignature),
        (json!(null), Reason::BadSignature),
        (json!("true"), Reason::BadSignature),
    ] {
        let mut case = case.clone();
        let proof = &mut case["person_signatures"][0]["proof"];
        let mut data: Value =
            serde_json::from_slice(&b64(&proof["client_data_json"])).expect("JSON");
        data["crossOrigin"] = cross_origin.clone();
        // An ignored member, so that the octets change in every row.
        data["x"] = json!(1);
        proof["client_data_json"] = json!(URL_SAFE_NO_PAD.encode(data.to_string()));
        let report = run(&case, &inputs(&case));
        assert_eq!(report.signatures[0].reason, Some(reason), "{cross_origin}");
    }
}

#[test]
fn a_repeated_member_spoils_only_its_own_signature() {
    let case = case("valid-es256");
    let valid = case["person_signatures"][0].to_string();
    let repeated = valid.replacen('{', r#"{"key_type":"webauthn","#, 1);
    for (array, statuses) in [
        (
            format!("[{repeated},{valid}]"),
            [Status::Fail, Status::Pass],
        ),
        (
            format!("[{valid},{repeated}]"),
            [Status::Pass, Status::Fail],
        ),
    ] {
        let report =
            verify_person_signatures(Some(array.as_bytes()), &inputs(&case)).expect("verifies");
        assert_eq!(report.status, Status::Pass);
        assert_eq!(
            report
                .signatures
                .iter()
                .map(|s| (s.index, s.status))
                .collect::<Vec<_>>(),
            vec![(0, statuses[0]), (1, statuses[1])]
        );
    }
}

#[test]
fn elements_that_name_no_record_are_ignored() {
    let case = case("valid-es256");
    let valid = case["person_signatures"][0].to_string();
    let array = format!(r#"[1,null,"x",[],{{}},{{"record_digest":7}},{valid}]"#);
    let report =
        verify_person_signatures(Some(array.as_bytes()), &inputs(&case)).expect("verifies");
    assert_eq!(report.status, Status::Pass);
    assert_eq!(report.signatures.len(), 1);
    assert_eq!(report.signatures[0].index, 6);
}

/// ECDSA's other valid `s` is accepted: WebAuthn authenticators do not
/// normalize it.
#[test]
fn both_es256_s_values_verify() {
    let case = case("valid-es256");
    let proof = &case["person_signatures"][0]["proof"];
    let seed = Sha256::digest(b"person-signature-v0 vectors: the person's ES256 credential");
    // The seed is below n - 1, so the scalar is seed + 1.
    let mut scalar: [u8; 32] = seed.into();
    for byte in scalar.iter_mut().rev() {
        let (next, carry) = byte.overflowing_add(1);
        *byte = next;
        if !carry {
            break;
        }
    }
    let key = p256::ecdsa::SigningKey::from_slice(&scalar).expect("scalar");
    let mut message = b64(&proof["authenticator_data"]);
    message.extend_from_slice(&Sha256::digest(b64(&proof["client_data_json"])));
    let signature: p256::ecdsa::Signature = key.sign(&message);
    let (r, s) = signature.split_scalars();
    let other = p256::ecdsa::Signature::from_scalars(r.to_bytes(), (-*s).to_bytes()).expect("s");
    for signature in [signature, other] {
        let mut case = case.clone();
        case["person_signatures"][0]["proof"]["signature"] =
            json!(URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes()));
        assert_eq!(run(&case, &inputs(&case)).status, Status::Pass);
    }
}

/// A key of small order verifies a forged signature over any message (#322),
/// even when a using profile enrolled it.
#[test]
fn a_small_order_ed25519_person_key_does_not_pass() {
    let mut case = case("valid-ed25519");
    // The identity point: R = identity and S = 0 satisfy the equation.
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let mut spki = hex::decode("302a300506032b6570032100").expect("hex");
    spki.extend_from_slice(&identity);
    let mut forged = identity.to_vec();
    forged.extend_from_slice(&[0; 32]);
    case["person_signatures"][0]["key"]["spki"] = json!(URL_SAFE_NO_PAD.encode(&spki));
    case["person_signatures"][0]["proof"]["signature"] = json!(URL_SAFE_NO_PAD.encode(&forged));
    let mut inputs = inputs(&case);
    inputs.person_keys = vec![PublicKey { alg: -8, spki }];
    let report = run(&case, &inputs);
    assert_eq!(report.signatures[0].reason, Some(Reason::BadSignature));
}

#[test]
fn inputs_that_cannot_be_compared_are_refused() {
    let case = case("valid-es256");
    let good = inputs(&case);
    let carried = carried(&case).expect("signatures");
    let refused = |inputs: &VerifierInputs| {
        verify_person_signatures(Some(carried.as_bytes()), inputs).expect_err("refused")
    };

    for digest in ["", "AB", &good.target_record_digest.to_uppercase()] {
        let mut inputs = good.clone();
        inputs.target_record_digest = digest.into();
        assert_eq!(refused(&inputs), InputError::TargetRecordDigest);
    }
    // A P-256 key under -8, and a truncated one under -7: a key that matched
    // nothing would pass step 4 when it is an excluded key.
    let es256 = good.person_keys[0].clone();
    for bad in [
        PublicKey {
            alg: -8,
            spki: es256.spki.clone(),
        },
        PublicKey {
            alg: -7,
            spki: es256.spki[..60].to_vec(),
        },
    ] {
        let mut inputs = good.clone();
        inputs.person_keys.push(bad.clone());
        assert_eq!(refused(&inputs), InputError::PersonKey(2));
        let mut inputs = good.clone();
        inputs.excluded_keys = vec![ExcludedKey::Key(bad)];
        assert_eq!(refused(&inputs), InputError::ExcludedKey(0));
    }
    for text in ["", "{}", "[1,]", "[] x", "[\"\\ud800\"]"] {
        let error = verify_person_signatures(Some(text.as_bytes()), &good).expect_err(text);
        assert!(matches!(error, InputError::PersonSignatures(_)), "{text}");
    }
    let empty = verify_person_signatures(Some(b" [ ] "), &good).expect("empty array");
    assert_eq!(empty.status, Status::NotPresent);
}
