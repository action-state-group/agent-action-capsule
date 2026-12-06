// SPDX-License-Identifier: BSD-3-Clause
//! The envelope limits: the envelope's own JSON text nests at most 128 levels,
//! a long integer in a policy file does not reorder the refusals, and a refused
//! too-deep input is never dropped recursively inside the library.

use agent_action_capsule::canonical::json_digest;
use agent_action_capsule::disclosure::{build, build_from_policy};
use agent_action_capsule::verify::decode_capsule_json;
use serde_json::{Map, Value};
use std::path::PathBuf;

const POLICY: &str = r#"{"format_version":"1","recipients":{"a":{"disclose":["agent_input"]}}}"#;

/// Takes `value` apart one level at a time (its own `Drop` recurses).
fn dismantle(value: Value) {
    let mut stack = vec![value];
    while let Some(value) = stack.pop() {
        match value {
            Value::Array(items) => stack.extend(items),
            Value::Object(members) => stack.extend(members.into_iter().map(|(_, v)| v)),
            _ => {}
        }
    }
}

fn nested(depth: usize) -> Value {
    let mut value = Value::Null;
    for _ in 0..depth {
        value = Value::Array(vec![value]);
    }
    value
}

/// The vector Capsule with only the given commitments.
fn capsule(digests: &[(&str, &Value)]) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors/disclosure-policy/pos-two-recipients-auditor/input.json");
    let mut input = decode_capsule_json(&std::fs::read(path).unwrap()).unwrap();
    let compute = input["capsule"]["model_attestation"]["compute_attestation"]
        .as_object_mut()
        .unwrap();
    compute.remove("agent_input_digest");
    compute.remove("agent_output_digest");
    for (key, value) in digests {
        compute.insert(key.to_string(), Value::String(json_digest(value).unwrap()));
    }
    input["capsule"].take()
}

fn deeper_capsule(depth: usize) -> Value {
    let mut capsule = capsule(&[("agent_input_digest", &Value::Null)]);
    capsule["extra"] = nested(depth - 1);
    capsule
}

fn record(member: &str, value: Value) -> Map<String, Value> {
    let mut map = Map::new();
    map.insert(member.to_string(), value);
    map
}

#[test]
fn accepted_boundary_envelope_is_read_back_by_the_strict_reader() {
    let preimage = nested(126);
    let capsule = capsule(&[("agent_input_digest", &preimage)]);
    let envelope = build(capsule.clone(), record("agent_input", preimage.clone())).unwrap();
    let text = serde_json::to_string(&envelope).unwrap();
    assert_eq!(decode_capsule_json(text.as_bytes()).unwrap(), envelope);
    let via_policy =
        build_from_policy(capsule, &record("agent_input", preimage), POLICY, "a").unwrap();
    let text = serde_json::to_string(&via_policy).unwrap();
    assert_eq!(decode_capsule_json(text.as_bytes()).unwrap(), via_policy);
}

#[test]
fn one_level_deeper_is_refused() {
    let preimage = nested(127);
    let capsule = capsule(&[("agent_input_digest", &preimage)]);
    let err = build(capsule.clone(), record("agent_input", preimage.clone())).unwrap_err();
    assert_eq!(err.to_string(), "disclosure_mismatch: agent_input");
    let err = build_from_policy(
        capsule.clone(),
        &record("agent_input", preimage.clone()),
        POLICY,
        "a",
    )
    .unwrap_err();
    assert_eq!(err.to_string(), "disclosure_mismatch: agent_input");
    let envelope =
        serde_json::json!({"capsule": capsule, "disclosures": {"agent_input": preimage}});
    let text = serde_json::to_string(&envelope).unwrap();
    assert!(decode_capsule_json(text.as_bytes()).is_err());
}

#[test]
fn capsule_depth_boundary_is_127() {
    let envelope = build(deeper_capsule(127), Map::new()).unwrap();
    let text = serde_json::to_string(&envelope).unwrap();
    assert_eq!(decode_capsule_json(text.as_bytes()).unwrap(), envelope);
    for disclosures in [Map::new(), record("agent_input", Value::Null)] {
        let err = build(deeper_capsule(128), disclosures).unwrap_err();
        assert_eq!(err.to_string(), "disclosure_mismatch: capsule");
    }
}

#[test]
fn first_refusal_is_in_sorted_order_and_the_capsule_last() {
    let deep = nested(127);
    let capsule_in = capsule(&[("agent_input_digest", &deep)]);
    let mut both = record("agent_output", Value::Null);
    both.insert("agent_input".to_string(), deep);
    let err = build(capsule_in, both).unwrap_err();
    assert_eq!(err.to_string(), "disclosure_mismatch: agent_input");
    let policy =
        r#"{"format_version":"1","recipients":{"a":{"disclose":["agent_input","agent_output"]}}}"#;
    let mut record_both = record("agent_input", Value::Null);
    record_both.insert("agent_output".to_string(), Value::Null);
    let err = build_from_policy(deeper_capsule(128), &record_both, policy, "a").unwrap_err();
    assert_eq!(
        err.to_string(),
        "disclosure_no_committed_digest: agent_output"
    );
}

#[test]
fn long_integer_in_a_policy_does_not_reorder_the_refusals() {
    let digits = "9".repeat(4301);
    let first = format!(
        r#"{{"format_version":"1","recipients":{{"a":{{"disclose":["secret"]}},"b":{{"disclose":[{digits}]}}}}}}"#
    );
    let capsule = capsule(&[]);
    let err = build_from_policy(capsule.clone(), &Map::new(), &first, "a").unwrap_err();
    assert_eq!(err.to_string(), "disclosure_ineligible_field: secret");
    let alone =
        format!(r#"{{"format_version":"1","recipients":{{"a":{{"disclose":[{digits}]}}}}}}"#);
    let err = build_from_policy(capsule, &Map::new(), &alone, "a").unwrap_err();
    assert_eq!(err.code, "policy_malformed");
}

/// Runs `f` on a thread with a small stack. Dropping a value this deep by
/// recursion needs far more than that, so an overflow aborts the test process.
fn on_small_stack(f: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(f)
        .unwrap()
        .join()
        .unwrap();
}

const DEEP: usize = 200_000;

#[test]
fn a_refused_too_deep_input_is_not_dropped_recursively_by_build() {
    // Cloning a Value recurses as well, so every deep value is built afresh.
    let base = capsule(&[("agent_input_digest", &Value::Null)]);
    on_small_stack(move || {
        let deep_capsule = || {
            let mut capsule = base.clone();
            capsule["extra"] = nested(DEEP);
            capsule
        };
        // Capsule past the limit, no members.
        let err = build(deep_capsule(), Map::new()).unwrap_err();
        assert_eq!(err.to_string(), "disclosure_mismatch: capsule");
        // Ineligible member: an earlier exit than the depth refusal.
        let err = build(deep_capsule(), record("secret", nested(DEEP))).unwrap_err();
        assert_eq!(err.to_string(), "disclosure_ineligible_field: secret");
        // Committed digest missing.
        let err = build(deep_capsule(), record("agent_output", nested(DEEP))).unwrap_err();
        assert_eq!(
            err.to_string(),
            "disclosure_no_committed_digest: agent_output"
        );
        // Too-deep preimage whose digest the Capsule does not commit to.
        let err = build(base.clone(), record("agent_input", nested(DEEP))).unwrap_err();
        assert_eq!(err.to_string(), "disclosure_mismatch: agent_input");
    });
}

#[test]
fn a_refused_too_deep_capsule_is_not_dropped_recursively_by_build_from_policy() {
    let base = capsule(&[("agent_input_digest", &Value::Null)]);
    on_small_stack(move || {
        let deep = || {
            let mut deep_capsule = base.clone();
            deep_capsule["extra"] = nested(DEEP);
            deep_capsule
        };
        let rec = record("agent_input", Value::Null);
        // The depth refusal.
        let err = build_from_policy(deep(), &rec, POLICY, "a").unwrap_err();
        assert_eq!(err.to_string(), "disclosure_mismatch: capsule");
        // Each exit before it.
        let err = build_from_policy(deep(), &rec, "not json", "a").unwrap_err();
        assert_eq!(err.code, "policy_malformed");
        let err = build_from_policy(deep(), &rec, POLICY, "").unwrap_err();
        assert_eq!(err.code, "policy_recipient_required");
        let err = build_from_policy(deep(), &rec, POLICY, "nobody").unwrap_err();
        assert_eq!(err.code, "policy_unknown_recipient");
        let err = build_from_policy(deep(), &Map::new(), POLICY, "a").unwrap_err();
        assert_eq!(err.code, "policy_member_not_in_record");
    });
}

#[test]
fn a_too_deep_borrowed_record_member_is_refused_without_being_copied() {
    // The record is the caller's: the library must not clone a preimage before
    // its digest matched (cloning a Value recurses once per level).
    let base = capsule(&[("agent_input_digest", &Value::Null)]);
    let rec = record("agent_input", nested(DEEP));
    let rec = std::sync::Arc::new(rec);
    let held = rec.clone();
    on_small_stack(move || {
        let err = build_from_policy(base, &held, POLICY, "a").unwrap_err();
        assert_eq!(err.to_string(), "disclosure_mismatch: agent_input");
    });
    // Taken apart by the test, which owns the value.
    let rec = std::sync::Arc::try_unwrap(rec).unwrap();
    for (_, value) in rec {
        dismantle(value);
    }
}
