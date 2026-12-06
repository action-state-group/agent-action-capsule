// SPDX-License-Identifier: BSD-3-Clause
//! Runs every case of the shared `vectors/disclosure-policy/` corpus through
//! `build_from_policy`, as `go/disclosure/policy_test.go` does.

use agent_action_capsule::disclosure::{build_from_policy, verify_envelope};
use agent_action_capsule::verify::decode_capsule_json;
use serde_json::Value;
use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/disclosure-policy")
}

fn read(path: PathBuf) -> Value {
    decode_capsule_json(&std::fs::read(&path).expect("read")).expect("json")
}

/// `depth` nested arrays around `null`, built without recursion.
fn nested(depth: usize) -> Value {
    let mut value = Value::Null;
    for _ in 0..depth {
        value = Value::Array(vec![value]);
    }
    value
}

#[test]
fn disclosure_policy_corpus() {
    let manifest = read(root().join("vectors.json"));
    let cases = manifest["cases"].as_array().expect("cases");
    assert_eq!(manifest["count"].as_u64(), Some(cases.len() as u64));
    for case in cases {
        let name = case["name"].as_str().expect("name");
        let dir = root().join(name);
        let input = read(dir.join("input.json"));
        let expected = read(dir.join("expected.json"));
        let mut record = input["record"].as_object().expect("record").clone();
        // A synthetic case's text would itself nest past the limit, so the
        // member's preimage is built here.
        if let Some(synthetic) = input["synthetic_nesting"].as_object() {
            for (member, depth) in synthetic {
                record.insert(member.clone(), nested(depth.as_u64().unwrap() as usize));
            }
        }
        let record = &record;
        let policy = input["policy"].as_str().expect("policy");
        let recipient = input["recipient"].as_str().expect("recipient");

        let got = build_from_policy(input["capsule"].clone(), record, policy, recipient);
        if !expected["ok"].as_bool().unwrap() {
            let err = got.expect_err(name);
            assert_eq!(err.code, expected["error_code"].as_str().unwrap(), "{name}");
            // The refusal text starts with the code, as in the other languages.
            assert!(err.to_string().starts_with(err.code), "{name}");
            continue;
        }
        let envelope = got.unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(envelope["capsule"], input["capsule"], "{name}");
        let disclosures = envelope["disclosures"].as_object().expect("disclosures");
        let mut members: Vec<&str> = disclosures.keys().map(String::as_str).collect();
        members.sort();
        let want: Vec<&str> = expected["members"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m.as_str().unwrap())
            .collect();
        assert_eq!(members, want, "{name}");
        for member in &members {
            assert_eq!(disclosures[*member], record[*member], "{name}");
        }
        let verified = verify_envelope(&envelope);
        assert!(verified.ok(), "{name}");
        assert_eq!(verified.disclosures_checked(), members.len(), "{name}");
    }
}

/// Two recipients, one Capsule: each output holds only that recipient's
/// fields, and the record is not modified.
#[test]
fn two_recipients_are_isolated() {
    let input = read(root().join("pos-two-recipients-customer/input.json"));
    let record = input["record"].as_object().unwrap().clone();
    let policy = input["policy"].as_str().unwrap();
    let keys = |recipient: &str| -> Vec<String> {
        let envelope =
            build_from_policy(input["capsule"].clone(), &record, policy, recipient).unwrap();
        let mut keys: Vec<String> = envelope["disclosures"]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        keys.sort();
        keys
    };
    assert_eq!(keys("customer"), ["agent_output"]);
    assert_eq!(keys("auditor"), ["agent_input", "agent_output"]);
    assert_eq!(&Value::Object(record), &input["record"]);
}
