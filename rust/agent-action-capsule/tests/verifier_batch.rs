// SPDX-License-Identifier: BSD-3-Clause
//! Cases shared with the Go, Python and TypeScript tests
//! (`vectors/bundle/verifier-batch/vectors.json`), the type of
//! `provenance_mode`, and the strict reading of an unsigned producer
//! selection.

use agent_action_capsule::canonical::compute_capsule_id;
use agent_action_capsule::verify::{decode_capsule_json, verify, verify_store, VerificationResult};
use serde_json::{json, Value};

fn read(path: &str) -> Value {
    let path = format!("{}/../../{path}", env!("CARGO_MANIFEST_DIR"));
    let data = std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    decode_capsule_json(&data).expect("valid JSON")
}

fn section(name: &str) -> Vec<Value> {
    let cases = read("vectors/bundle/verifier-batch/vectors.json")[name]
        .as_array()
        .unwrap_or_else(|| panic!("{name}"))
        .clone();
    assert!(!cases.is_empty(), "{name}");
    cases
}

fn case<'a>(cases: &'a [Value], id: &str) -> &'a Value {
    cases
        .iter()
        .find(|c| c["id"] == json!(id))
        .unwrap_or_else(|| panic!("{id}"))
}

// ---- Check 6 validates the chain parent (issue 338) -------------------------

fn codes(result: &VerificationResult) -> Vec<&str> {
    result.findings.iter().map(|f| f.code.as_str()).collect()
}

fn check_6_errors(result: &VerificationResult) -> Vec<&str> {
    result
        .findings
        .iter()
        .filter(|f| f.check == Some(6) && f.severity == "error")
        .map(|f| f.code.as_str())
        .collect()
}

#[test]
fn chain_parent_cases() {
    for case in section("chain_parent") {
        let id = &case["id"];
        let expected: Vec<&str> = case["expect"].as_str().into_iter().collect();
        let store = case["store"].as_array().expect("store");
        let result = verify(&case["child"], Some(store));
        assert_eq!(check_6_errors(&result), expected, "{id}");

        let mut ledger = store.clone();
        ledger.push(case["child"].clone());
        let results = verify_store(&ledger);
        let last = results.last().expect("results");
        assert_eq!(check_6_errors(last), expected, "{id} through verify_store");
    }
}

#[test]
fn a_bare_id_beside_an_altered_copy_is_the_callers_assertion() {
    let cases = section("chain_parent");
    let case = case(&cases, "parent-altered");
    let mut store = case["store"].as_array().expect("store").clone();
    store.push(case["child"]["chain"]["parent_capsule_id"].clone());
    let result = verify(&case["child"], Some(&store));
    assert!(check_6_errors(&result).is_empty());
}

fn sealed(mut capsule: Value) -> Value {
    let id = compute_capsule_id(capsule.as_object().expect("object")).expect("capsule_id");
    capsule["capsule_id"] = json!(id);
    capsule
}

/// The valid parent and child of the shared `parent-valid` case.
fn parent_and_child() -> (Value, Value) {
    let cases = section("chain_parent");
    let case = case(&cases, "parent-valid");
    (case["store"][0].clone(), case["child"].clone())
}

fn chained(parent_id: &Value, relation: &str, timestamp: &str) -> Value {
    let (_, mut child) = parent_and_child();
    child["chain"] = json!({"parent_capsule_id": parent_id, "relation": relation});
    child["timestamp"] = json!(timestamp);
    sealed(child)
}

/// A copy changed after sealing: it carries an id its content does not give.
fn altered_parent() -> Value {
    let (mut parent, _) = parent_and_child();
    parent["operator"] = json!("OTHER-CO");
    parent
}

#[test]
fn a_store_entry_nested_too_deeply_is_not_the_parent() {
    let (mut parent, child) = parent_and_child();
    let mut deep = json!(0);
    for _ in 0..200 {
        deep = json!([deep]);
    }
    parent["deep"] = deep;
    let result = verify(&child, Some(&[parent]));
    assert_eq!(check_6_errors(&result), ["chain_parent_invalid"]);
}

#[test]
fn an_altered_parent_binds_nothing() {
    let parent = altered_parent();
    let mut child = chained(&parent["capsule_id"], "supersedes", "2026-06-14T00:00:00Z");
    child["action_id"] = json!("another");
    let result = verify(&sealed(child), Some(&[parent]));
    let codes = codes(&result);
    assert!(codes.contains(&"chain_parent_invalid"));
    assert!(!codes.contains(&"supersedes_action_mismatch"));
    assert!(!codes.contains(&"deferral_binding_not_evaluated"));
}

#[test]
fn an_invalid_parent_orders_no_supersedes() {
    let parent = altered_parent();
    let id = parent["capsule_id"].clone();
    let ledger = [
        parent,
        chained(&id, "supersedes", "2026-06-14T00:00:00Z"),
        chained(&id, "supersedes", "2026-06-15T00:00:00Z"),
    ];
    let results = verify_store(&ledger);
    for result in &results[1..] {
        assert_eq!(check_6_errors(result), ["chain_parent_invalid"]);
    }
    assert!(!results
        .iter()
        .any(|r| codes(r).contains(&"concurrent_supersedes")));
}

#[test]
fn the_duplicates_pass_reads_only_the_copy_that_recomputes() {
    let (real, _) = parent_and_child();
    let mut forged = real.clone();
    forged["provenance_mode"] = json!({"mode": "backfilled"});
    let child = chained(&real["capsule_id"], "duplicates", "2026-06-14T00:00:00Z");
    // The forged copy comes after the real one, where a lookup by carried id
    // alone would find it.
    let results = verify_store(&[real, forged, child]);
    let codes = codes(results.last().expect("results"));
    assert!(codes.contains(&"duplicate_collapsed"));
    assert!(!codes.contains(&"duplicate_parent_not_contemporaneous"));
}

#[test]
fn a_duplicate_of_an_invalid_parent_is_not_collapsed() {
    let parent = altered_parent();
    let child = chained(&parent["capsule_id"], "duplicates", "2026-06-14T00:00:00Z");
    let results = verify_store(&[parent, child]);
    let codes = codes(results.last().expect("results"));
    assert!(codes.contains(&"chain_parent_invalid"));
    assert!(!codes.contains(&"duplicate_collapsed"));
}

#[test]
fn a_duplicate_of_a_missing_parent_is_still_collapsed() {
    let child = chained(&json!("2".repeat(64)), "duplicates", "2026-06-14T00:00:00Z");
    let results = verify_store(&[child]);
    let codes = codes(&results[0]);
    assert!(codes.contains(&"chain_parent_missing"));
    assert!(codes.contains(&"duplicate_collapsed"));
}

// ---- provenance_mode is an object (issue 219) -------------------------------

fn with_provenance_mode(value: Value) -> Value {
    let (mut capsule, _) = parent_and_child();
    capsule["provenance_mode"] = value;
    sealed(capsule)
}

#[test]
fn a_provenance_mode_that_is_not_an_object_is_refused() {
    for value in [
        json!("backfilled"),
        json!(["backfilled"]),
        json!(null),
        json!(7),
    ] {
        let result = verify(&with_provenance_mode(value.clone()), None);
        assert!(!result.ok, "{value}");
        let found: Vec<_> = result
            .findings
            .iter()
            .filter(|f| f.severity == "error")
            .map(|f| (f.code.as_str(), f.detail.as_str(), f.check))
            .collect();
        assert_eq!(
            found,
            [(
                "block_not_object",
                "provenance_mode MUST be a JSON object when present",
                Some(1)
            )],
            "{value}"
        );
    }
}

#[test]
fn a_well_formed_backfilled_block_verifies() {
    let capsule = with_provenance_mode(json!({
        "mode": "backfilled",
        "source_ref": {"type": "agent-action-capsule", "digest_alg": "SHA-256", "digest": "a".repeat(64)},
        "source_asserted_at": "2026-01-01T00:00:00Z",
        "import_batch": "batch-1",
        "imported_at": "2026-06-13T00:00:00Z",
    }));
    let result = verify(&capsule, None);
    assert!(result.ok, "{:?}", result.findings);
    assert_eq!(result.assurance["provenance_mode"], "backfilled");
}

// ---- A repeated seq (issue 399) ---------------------------------------------

#[cfg(feature = "bundle")]
mod membership {
    use super::*;
    use agent_action_capsule::bundle::verify_bundle;

    #[test]
    fn a_repeated_seq_is_assigned_in_records_order() {
        for case in section("repeated_seq") {
            let membership = verify_bundle(&case["bundle"]).per_record_membership;
            assert_eq!(
                json!({"status": membership.status, "findings": membership.findings}),
                case["expect_per_record_membership"],
                "{}",
                case["id"]
            );
        }
    }

    #[test]
    fn a_rejected_copy_does_not_give_its_record_an_earlier_place() {
        let mut bundle = section("repeated_seq")[0]["bundle"].clone();
        let records = bundle["records"].as_array().expect("records").clone();
        let [a, b, c] = &records[..] else {
            panic!("three records");
        };
        // [a copy of A that does not verify, B, A, C], A and B both stating
        // seq 1: A takes its place where it is first accepted, after B.
        let mut altered = a.clone();
        altered["action_id"] = json!("altered");
        bundle["records"] = json!([altered, b, a, c]);
        let id = |r: &Value| r["capsule_id"].as_str().expect("capsule_id").to_string();
        assert_eq!(
            verify_bundle(&bundle).per_record_membership.findings,
            [
                format!("membership_proof_invalid:{}", id(b)),
                "membership_seq_duplicate:1".to_string(),
                "membership_record_missing:2".to_string(),
                format!("membership_record_unbound:{}", id(a)),
            ]
        );
    }

    #[test]
    fn an_empty_history_with_a_null_checkpoint_cose_is_malformed() {
        let cases = section("empty_history_strict");
        let mut bundle = case(&cases, "empty-history")["bundle"].clone();
        bundle["checkpoint"] = json!({ "cose": null });
        let result = verify_bundle(&bundle);
        assert_eq!(result.graph_closure.status, "fail");
        assert_eq!(
            result.graph_closure.findings,
            ["checkpoint_authentication_invalid"]
        );
        assert!(result.history.is_none());
    }

    #[test]
    fn memberships_naming_no_record_are_reported_sorted_after_the_records() {
        let mut bundle = section("repeated_seq")[0]["bundle"].clone();
        let members = &mut bundle["completeness_certificate"]["memberships"];
        members["f".repeat(64)] = json!({});
        members["0".repeat(64)] = json!({});
        let findings = verify_bundle(&bundle).per_record_membership.findings;
        assert_eq!(
            findings[..3],
            [
                "membership_seq_duplicate:1".to_string(),
                format!("membership_record_unknown:{}", "0".repeat(64)),
                format!("membership_record_unknown:{}", "f".repeat(64)),
            ]
        );
    }
}

// ---- Strict readings (issues 925, 367) --------------------------------------

#[cfg(feature = "strict")]
mod strict {
    use super::*;
    use agent_action_capsule::bundle::{
        verify_bundle_strict, StrictOptions, StrictVerificationResult,
    };

    fn strict(bundle: &Value, require_signature: bool) -> StrictVerificationResult {
        verify_bundle_strict(
            bundle,
            &StrictOptions {
                require_signature,
                ..StrictOptions::default()
            },
        )
    }

    #[test]
    fn empty_history_cases() {
        for case in section("empty_history_strict") {
            let id = &case["id"];
            let expect = &case["expect"];
            let result = strict(&case["bundle"], case["require_signature"] == json!(true));
            assert_eq!(json!(result.verdict()), expect["verdict"], "{id}");
            let history = result.base.history.as_ref();
            assert_eq!(
                json!(history.map(|h| h.state.as_str())),
                expect["history_state"],
                "{id}"
            );
            assert_eq!(
                json!(history.and_then(|h| h.since.clone())),
                expect["since"],
                "{id}"
            );
            if let Some(want) = expect.get("plain_graph_closure_findings") {
                assert_eq!(result.base.graph_closure.status, "fail", "{id}");
                assert_eq!(json!(result.base.graph_closure.findings), *want, "{id}");
                assert!(history.is_none(), "{id}");
            }
            let Some(claims) = expect.get("claims").and_then(Value::as_object) else {
                continue;
            };
            // The shared claims leave out the checkpoint, which these Bundles
            // lack.
            let checkpoint = result.claim("checkpoint").expect("checkpoint");
            assert_eq!(checkpoint.findings, ["checkpoint_signature_absent"], "{id}");
            assert_eq!(result.claims.len(), claims.len() + 1, "{id}");
            for (name, want) in claims {
                let claim = result.claim(name).unwrap_or_else(|| panic!("{id}: {name}"));
                assert_eq!(
                    &json!({"status": claim.status, "findings": claim.findings}),
                    want,
                    "{id}: {name}"
                );
            }
        }
    }

    #[test]
    fn an_empty_history_with_a_broken_checkpoint_signature_is_still_invalid() {
        let cases = section("empty_history_strict");
        let mut bundle = case(&cases, "empty-history")["bundle"].clone();
        bundle["checkpoint"] = json!({"cose": "AAAA"});
        let result = strict(&bundle, false);
        assert_eq!(
            result.claim("checkpoint").expect("checkpoint").status,
            "fail"
        );
        assert_eq!(result.verdict(), "INVALID");
        assert_eq!(result.base.history.expect("history").since, None);
    }

    #[test]
    fn a_repeated_seq_is_still_refused() {
        for case in section("repeated_seq") {
            assert_eq!(strict(&case["bundle"], false).verdict(), "INVALID");
        }
    }

    fn unsigned_selection() -> Value {
        let vectors = read("vectors/bundle/strict/vectors.json");
        let cases = vectors["cases"].as_array().expect("cases");
        let mut bundle = case(cases, "incomplete-producer-selected")["bundle"].clone();
        bundle["checkpoint"]
            .as_object_mut()
            .expect("checkpoint")
            .remove("cose");
        bundle
    }

    #[test]
    fn an_unsigned_selection_is_incomplete() {
        let result = strict(&unsigned_selection(), false);
        assert_eq!(
            result.claim("checkpoint").expect("checkpoint").findings,
            ["checkpoint_signature_absent"]
        );
        assert_eq!(
            result
                .claim("per_record_membership")
                .expect("claim")
                .findings,
            ["checkpoint_unverified"]
        );
        assert_eq!(result.verdict(), "INCOMPLETE");
    }

    #[test]
    fn an_unsigned_selection_with_a_broken_proof_is_invalid() {
        let mut bundle = unsigned_selection();
        let id = bundle["records"][0]["capsule_id"]
            .as_str()
            .expect("capsule_id")
            .to_string();
        let proof = &mut bundle["completeness_certificate"]["memberships"][&id]["inclusion_proof"];
        let name = ["witness", "peaks_left", "peaks_right"]
            .into_iter()
            .find(|n| proof[*n].as_array().is_some_and(|a| !a.is_empty()))
            .expect("a proof node");
        proof[name][0] = json!("0".repeat(64));
        let result = strict(&bundle, false);
        let membership = result.claim("per_record_membership").expect("claim");
        assert_eq!(membership.status, "fail");
        assert!(membership
            .findings
            .contains(&format!("membership_proof_invalid:{id}")));
        assert_eq!(result.verdict(), "INVALID");
    }
}
