// SPDX-License-Identifier: BSD-3-Clause
//! Runs the shared `vectors/disclosure-envelope/` corpus as
//! `go/disclosure/vectors_test.go` does: every case through `verify_envelope`,
//! and every case whose envelope holds an object Capsule through `build`.

use agent_action_capsule::disclosure::{build, verify_envelope};
use agent_action_capsule::verify::decode_capsule_json;
use serde_json::Value;
use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/disclosure-envelope")
}

fn read(path: PathBuf) -> Value {
    decode_capsule_json(&std::fs::read(&path).expect("read")).expect("json")
}

fn cases() -> Vec<String> {
    let manifest = read(root().join("vectors.json"));
    let cases = manifest["cases"].as_array().expect("cases");
    assert_eq!(manifest["count"].as_u64(), Some(cases.len() as u64));
    cases
        .iter()
        .map(|c| c["name"].as_str().expect("name").to_string())
        .collect()
}

#[test]
fn verify_envelope_runs_every_case() {
    for name in cases() {
        let dir = root().join(&name);
        let input = read(dir.join("input.json"));
        let expected = read(dir.join("expected.json"));
        let actual = verify_envelope(&input["envelope"]);

        assert_eq!(actual.ok(), expected["ok"].as_bool().unwrap(), "{name}");
        assert_eq!(
            actual.capsule_result.ok,
            expected["capsule"]["ok"].as_bool().unwrap(),
            "{name}"
        );
        let derived: std::collections::BTreeMap<String, String> = expected["capsule"]["derived"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
            .collect();
        assert_eq!(actual.capsule_result.assurance, derived, "{name}");
        assert_eq!(
            actual.capsule_result.capsule_id.as_deref(),
            expected["capsule"]["capsule_id_recomputed"].as_str(),
            "{name}"
        );
        let codes: Vec<&str> = actual
            .capsule_result
            .findings
            .iter()
            .map(|f| f.code.as_str())
            .collect();
        let want: Vec<&str> = expected["capsule"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["code"].as_str().unwrap())
            .collect();
        assert_eq!(codes, want, "{name}");
        assert_eq!(
            actual.disclosures_checked() as u64,
            expected["disclosures_checked"].as_u64().unwrap(),
            "{name}"
        );
        assert_eq!(
            actual.disclosures_matched() as u64,
            expected["disclosures_matched"].as_u64().unwrap(),
            "{name}"
        );
        let findings: Vec<(&str, &str)> = actual
            .disclosure_findings
            .iter()
            .map(|f| (f.member.as_str(), f.code))
            .collect();
        let want: Vec<(&str, &str)> = expected["disclosure_findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| (f["member"].as_str().unwrap(), f["code"].as_str().unwrap()))
            .collect();
        assert_eq!(findings, want, "{name}");
    }
}

/// The builder reproduces every case with an object Capsule: it succeeds
/// exactly when every expected finding is a match, and otherwise refuses
/// with the first non-match finding's code and member. The one case without
/// a `capsule` member is verifier-only (the builder takes a Capsule, not an
/// envelope).
#[test]
fn build_reproduces_every_object_capsule_case() {
    let mut built = 0;
    let mut refused = 0;
    for name in cases() {
        let dir = root().join(&name);
        let input = read(dir.join("input.json"));
        let expected = read(dir.join("expected.json"));
        let Some(capsule) = input["envelope"]["capsule"]
            .as_object()
            .map(|_| input["envelope"]["capsule"].clone())
        else {
            assert_eq!(name, "neg-disclosure-envelope-capsule-missing");
            continue;
        };
        let disclosures = input["envelope"]["disclosures"]
            .as_object()
            .unwrap()
            .clone();
        let first_bad = expected["disclosure_findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["code"] != "disclosure_match");
        match (build(capsule.clone(), disclosures.clone()), first_bad) {
            (Ok(envelope), None) => {
                built += 1;
                assert_eq!(envelope["capsule"], capsule, "{name}");
                assert_eq!(
                    envelope["disclosures"],
                    Value::Object(disclosures),
                    "{name}"
                );
                assert_eq!(envelope.as_object().unwrap().len(), 2, "{name}");
                assert!(verify_envelope(&envelope).ok(), "{name}");
            }
            (Err(err), Some(bad)) => {
                refused += 1;
                assert_eq!(err.code, bad["code"].as_str().unwrap(), "{name}");
                assert_eq!(err.detail, bad["member"].as_str().unwrap(), "{name}");
                assert_eq!(
                    err.to_string(),
                    format!("{}: {}", err.code, err.detail),
                    "{name}"
                );
            }
            (got, want) => panic!("{name}: build gave {got:?}, expected finding {want:?}"),
        }
    }
    assert_eq!((built, refused), (3, 5));
}
