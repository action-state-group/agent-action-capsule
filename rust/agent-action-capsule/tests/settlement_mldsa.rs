// SPDX-License-Identifier: BSD-3-Clause
//! `settlement::verify_settlements_with_keys` over ML-DSA legs: every case of
//! `python/tests/testdata/settlement-mldsa-cases.json`, which Go, Python and
//! TypeScript run too.

use agent_action_capsule::cosekey;
use agent_action_capsule::settlement::{
    verify_settlements, verify_settlements_with_keys, SettlementOptions, SettlementReport,
};
use agent_action_capsule::verify::decode_capsule_json;
use serde_json::{json, Value};
use std::collections::BTreeMap;

fn cases() -> Vec<Value> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../python/tests/testdata/settlement-mldsa-cases.json"
    );
    let file = decode_capsule_json(&std::fs::read(path).expect(path)).expect("valid JSON");
    file["cases"].as_array().unwrap().clone()
}

fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect()
}

fn options(case: &Value) -> SettlementOptions {
    SettlementOptions {
        key_policy: case["key_policy"].as_object().map(|policy| {
            policy
                .iter()
                .map(|(role, keys)| (role.clone(), strings(keys)))
                .collect::<BTreeMap<_, _>>()
        }),
        ..Default::default()
    }
}

/// The report in the cases' form: Capsule IDs replaced by labels.
fn observed(case: &Value, report: &SettlementReport) -> Value {
    let label = |id: &str| case["labels"][id].as_str().unwrap().to_string();
    let failures: Vec<Value> = report
        .failures
        .iter()
        .map(|f| {
            let records: Vec<String> = f
                .records
                .iter()
                .map(|c| label(c.as_deref().unwrap()))
                .collect();
            json!({"records": records, "code": f.code})
        })
        .collect();
    let settlements: Vec<Value> = report
        .settlements
        .iter()
        .map(|s| {
            let mut s = s.to_json();
            let map = s.as_object_mut().unwrap();
            map.remove("iso20022");
            let terms = label(map["terms"].as_str().unwrap());
            map.insert("terms".into(), json!(terms));
            s
        })
        .collect();
    let mut keys: Vec<String> = report
        .keys
        .iter()
        .map(|(rid, key)| {
            // The record id is "<capsule_id>:<key>"; callers look it up whole.
            let (cid, suffix) = rid.split_once(':').unwrap();
            assert_eq!(suffix, key);
            format!("{}:{suffix}", label(cid))
        })
        .collect();
    keys.sort();
    json!({
        "conforming": report.conforming,
        "failures": failures,
        "settlements": settlements,
        "keys": keys,
    })
}

#[test]
fn every_mldsa_case_matches_its_expect() {
    let list = cases();
    assert!(!list.is_empty());
    let mut failures = Vec::new();
    for case in &list {
        let candidates: Vec<cosekey::Key> = strings(&case["keys"])
            .iter()
            .map(|k| cosekey::parse(&hex::decode(k).unwrap()).unwrap())
            .collect();
        let capsules = case["capsules"].as_array().unwrap();
        let report = verify_settlements_with_keys(capsules, &options(case), &candidates);
        let got = observed(case, &report);
        if got != case["expect"] {
            failures.push(format!(
                "{}:\n  got  {got}\n  want {}",
                case["id"], case["expect"]
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// `verify_settlements` takes no candidate keys, so an ML-DSA leg is not
/// checked and nothing is paid.
#[test]
fn verify_settlements_leaves_mldsa_legs_unresolved() {
    let list = cases();
    let case = list.iter().find(|c| c["id"] == "mldsa65-agreed").unwrap();
    let report = verify_settlements(case["capsules"].as_array().unwrap(), &options(case));
    let codes: Vec<&str> = report.failures.iter().map(|f| f.code.as_str()).collect();
    assert_eq!(codes, ["envelope_key_unresolved"; 3]);
    assert!(report.settlements.is_empty() && report.keys.is_empty());
}
