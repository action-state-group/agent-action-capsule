// SPDX-License-Identifier: BSD-3-Clause
//! The shared cases (`vectors/bundle/verifier-batch/vectors.json`) for a
//! checkpoint in the draft -01 claims form: it still passes, and what rests on
//! it is labelled.
#![cfg(feature = "strict")]

use agent_action_capsule::bundle::{
    verify_bundle, verify_bundle_strict, verify_bundle_with_options, BundleOptions, ClaimResult,
    ComposedOptions, StrictOptions,
};
use agent_action_capsule::verify::decode_capsule_json;
use serde_json::{json, Value};

fn cases(kind: &str) -> Vec<Value> {
    let path = format!(
        "{}/../../vectors/bundle/verifier-batch/vectors.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let data = std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let file = decode_capsule_json(&data).expect("valid JSON");
    let cases: Vec<Value> = file["earlier_form_checkpoint"]
        .as_array()
        .expect("earlier_form_checkpoint")
        .iter()
        .filter(|c| c["kind"] == kind)
        .cloned()
        .collect();
    assert!(!cases.is_empty(), "{kind}");
    cases
}

fn claim(status: &str, findings: &[String]) -> Value {
    json!({"status": status, "findings": findings})
}

fn of(claim_result: &ClaimResult) -> Value {
    claim(&claim_result.status, &claim_result.findings)
}

#[test]
fn a_draft_01_checkpoint_still_passes_and_is_labelled() {
    for case in cases("range") {
        let expect = &case["expect"];
        let plain = verify_bundle(&case["bundle"]);
        assert_eq!(of(&plain.interval_coverage), expect["interval_coverage"]);
        assert_eq!(
            of(&plain.per_record_membership),
            expect["per_record_membership"]
        );
        let strict = verify_bundle_strict(&case["bundle"], &StrictOptions::default());
        assert_eq!(
            of(strict.claim("checkpoint").expect("checkpoint")),
            expect["strict_checkpoint"]
        );
        assert_eq!(
            of(strict.witnesses.as_ref().expect("witnesses")),
            expect["strict_witnesses"]
        );
    }
}

#[test]
fn a_draft_01_checkpoint_is_labelled_on_an_empty_history_and_a_parent_log() {
    for case in cases("empty").into_iter().chain(cases("parent")) {
        let expect = &case["expect"];
        let strict = verify_bundle_strict(&case["bundle"], &StrictOptions::default());
        assert_eq!(
            of(strict.claim("checkpoint").expect("checkpoint")),
            expect["strict_checkpoint"]
        );
        if case["kind"] == "parent" {
            let witness = strict.parent_witness.as_ref().expect("parent witness");
            assert_eq!(
                claim(&witness.status, &witness.findings),
                expect["parent_witness"]
            );
        }
    }
}

#[test]
fn joins_resting_on_a_draft_01_checkpoint_are_labelled() {
    for case in cases("composed") {
        let list = |name: &str| case[name].as_array().map_or(&[][..], Vec::as_slice);
        let options = BundleOptions {
            composed: ComposedOptions {
                controller_bindings: list("controller_bindings"),
                binding_revocations: list("binding_revocations"),
                ..ComposedOptions::default()
            },
            ..BundleOptions::default()
        };
        let result = verify_bundle_with_options(&case["bundle"], &options);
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
        assert_eq!(
            json!(anchors),
            expect["anchor_checkpoint"],
            "{}",
            case["id"]
        );
        let joins: Vec<Value> = composed
            .joins
            .iter()
            .map(|j| json!([j.result, j.findings]))
            .collect();
        assert_eq!(json!(joins), expect["joins"], "{}", case["id"]);
    }
}

// Exactly the verdict of the current-form twin, which the shared case pins.
#[test]
fn a_draft_01_checkpoint_gives_its_current_form_verdict() {
    for kind in ["range", "empty", "parent", "composed"] {
        for case in cases(kind) {
            let strict = verify_bundle_strict(&case["bundle"], &StrictOptions::default());
            assert_eq!(
                strict.verdict(),
                case["expect"]["verdict"].as_str().expect("verdict"),
                "{}",
                case["id"]
            );
        }
    }
}
