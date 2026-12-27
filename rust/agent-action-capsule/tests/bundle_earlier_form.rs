// SPDX-License-Identifier: BSD-3-Clause
//! The shared cases (`vectors/bundle/verifier-batch/vectors.json`) for a
//! checkpoint in the draft -01 claims form: it still passes, and what rests on
//! it is labelled.

use agent_action_capsule::bundle::{
    verify_bundle, verify_bundle_strict, ClaimResult, StrictOptions,
};
use agent_action_capsule::verify::decode_capsule_json;
use serde_json::{json, Value};

fn cases(name: &str) -> Vec<Value> {
    let path = format!(
        "{}/../../vectors/bundle/verifier-batch/vectors.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let data = std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let file = decode_capsule_json(&data).expect("valid JSON");
    let cases = file["earlier_form_checkpoint"][name]
        .as_array()
        .expect(name)
        .clone();
    assert!(!cases.is_empty(), "{name}");
    cases
}

fn claim(claim: &ClaimResult) -> Value {
    json!({"status": claim.status, "findings": claim.findings})
}

#[test]
fn a_draft_01_checkpoint_still_passes_and_is_labelled() {
    for case in cases("range") {
        let expect = &case["expect"];
        let plain = verify_bundle(&case["bundle"]);
        assert_eq!(claim(&plain.interval_coverage), expect["interval_coverage"]);
        assert_eq!(
            claim(&plain.per_record_membership),
            expect["per_record_membership"]
        );
        let strict = verify_bundle_strict(&case["bundle"], &StrictOptions::default());
        assert_eq!(
            claim(strict.claim("checkpoint").expect("checkpoint")),
            expect["strict_checkpoint"]
        );
        assert_ne!(strict.verdict(), "INVALID");
    }
}

#[test]
fn a_draft_01_history_anchor_keeps_the_join_view_and_is_labelled() {
    for case in cases("history") {
        let result = verify_bundle(&case["bundle"]);
        let composed = result
            .extensions
            .iter()
            .find(|e| e.kind == "composed/v1")
            .and_then(|e| e.composed.as_ref())
            .expect("composed");
        let expect = &case["expect"];
        assert_eq!(composed.status, expect["status"].as_str().unwrap());
        let anchors: Vec<&str> = composed
            .members
            .iter()
            .filter_map(|m| m.history.as_ref())
            .map(|h| h.anchor_checkpoint.as_str())
            .collect();
        assert_eq!(json!(anchors), expect["anchor_checkpoint"]);
        let joins: Vec<Value> = composed
            .joins
            .iter()
            .map(|j| json!([j.result, j.findings]))
            .collect();
        assert_eq!(json!(joins), expect["joins"]);
    }
}
