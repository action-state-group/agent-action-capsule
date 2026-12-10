//! Caller-trusted checkpoint keys. The ML-DSA Bundles are
//! `go/bundle/testdata/checkpoint_keys.json`, written by the Go tests: CLL's
//! Rust release verifies ML-DSA but does not sign it.
#![cfg(feature = "strict")]

use agent_action_capsule::bundle::{
    verify_bundle_strict, verify_bundle_strict_with_checkpoint_keys,
    verify_bundle_with_checkpoint_keys, verify_composed_with_checkpoint_keys,
    verify_composed_with_keys, verify_parent_log_witness,
    verify_parent_log_witness_with_checkpoint_keys, BundleOptions, StrictOptions, TrustedKey,
};
use serde_json::{json, Value};

fn fixtures() -> Vec<Value> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../go/bundle/testdata/checkpoint_keys.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).expect("fixture")).expect("JSON")
}

fn key(fixture: &Value, log_id: &str, member: &str) -> TrustedKey {
    TrustedKey {
        log_id: log_id.to_string(),
        public_key: hex::decode(fixture[member].as_str().unwrap()).unwrap(),
    }
}

#[test]
fn an_ml_dsa_checkpoint_needs_its_trusted_key() {
    let fixtures = fixtures();
    assert_eq!(fixtures.len(), 2);
    let options = StrictOptions::default();
    let bundle_options = BundleOptions::default();
    for fixture in &fixtures {
        let name = fixture["name"].as_str().unwrap();
        let log_id = fixture["log_id"].as_str().unwrap();
        let bundle = &fixture["bundle"];
        let trusted = [key(fixture, log_id, "public_key")];

        let strict = verify_bundle_strict_with_checkpoint_keys(bundle, &options, &[], &trusted);
        assert_eq!(strict.verdict(), "VALID", "{name}");
        let plain = verify_bundle_with_checkpoint_keys(bundle, &bundle_options, &[], &trusted);
        assert_eq!(plain.per_record_membership.status, "pass", "{name}");
        assert!(plain.per_record_membership.findings.is_empty(), "{name}");

        assert_eq!(
            verify_bundle_strict(bundle, &options).verdict(),
            "INVALID",
            "{name}"
        );
        for wrong in [
            vec![],
            vec![key(fixture, log_id, "other_key")],
            vec![key(fixture, "another-log", "public_key")],
        ] {
            let strict = verify_bundle_strict_with_checkpoint_keys(bundle, &options, &[], &wrong);
            assert_eq!(strict.verdict(), "INVALID", "{name} {}", wrong.len());
            let plain = verify_bundle_with_checkpoint_keys(bundle, &bundle_options, &[], &wrong);
            assert_eq!(
                plain.per_record_membership.findings,
                ["checkpoint_authentication_invalid"],
                "{name}"
            );
        }
    }
}

#[test]
fn checkpoint_keys_reach_the_parent_witness_checkpoints() {
    for fixture in &fixtures() {
        let log_id = fixture["log_id"].as_str().unwrap();
        let trusted = [key(fixture, log_id, "public_key")];
        let strict = verify_bundle_strict_with_checkpoint_keys(
            &fixture["bundle"],
            &StrictOptions::default(),
            &[],
            &trusted,
        );
        let signed = strict.signed_checkpoint.expect("a signed checkpoint");
        let cose = fixture["bundle"]["checkpoint"]["cose"].clone();
        let octets = base64_url(cose.as_str().unwrap());
        let block = json!({
            "log_id": signed.log_id, "size": signed.mmr_size, "salt": "s", "index": 0,
            "path": [], "parent": {"checkpoint": {"cose": cose}},
        });
        let anchor = Some((&signed, octets.as_slice()));
        assert_eq!(
            verify_parent_log_witness(&block, anchor, None).findings,
            ["parent_witness_parent_checkpoint_signature_invalid"]
        );
        assert_eq!(
            verify_parent_log_witness_with_checkpoint_keys(&block, anchor, None, &trusted).findings,
            ["parent_witness_parent_log_id_mismatch"]
        );
    }
}

#[test]
fn checkpoint_keys_reach_composed_members() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vectors/bundle/composed/vectors.json"
    );
    let vectors: Value =
        serde_json::from_str(&std::fs::read_to_string(path).expect("vectors")).expect("JSON");
    let mut members = 0;
    for case in vectors["cases"].as_array().unwrap() {
        let block = &case["container"]["extensions"]["composed/v1"];
        let options = BundleOptions::default();
        let before = verify_composed_with_keys(block, &options, &[]);
        let after = verify_composed_with_checkpoint_keys(block, &options, &[], &[]);
        for (index, member) in before.members.iter().enumerate() {
            let Some(bundle) = &member.bundle else {
                continue;
            };
            let claim = &bundle.per_record_membership;
            if claim.status != "pass" || !claim.findings.is_empty() {
                continue;
            }
            members += 1;
            let refused = after.members[index].bundle.as_ref().unwrap();
            assert_eq!(refused.per_record_membership.status, "fail");
        }
    }
    assert!(members > 0, "no composed vector has a signed member");
}

fn base64_url(text: &str) -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text)
        .unwrap()
}
