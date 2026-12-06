// SPDX-License-Identifier: BSD-3-Clause
//! Behavior of the Disclosure Envelope builder and policy entry point that
//! `vectors/disclosure-*/` do not pin, read from Go's `go/disclosure/` and
//! Python's `disclosure_policy.py` / `disclosure_envelope.py` (PR 796).

use agent_action_capsule::disclosure::{
    build, build_from_policy, parse_policy, verify_envelope, DisclosureError, MATCH,
};
use agent_action_capsule::verify::decode_capsule_json;
use serde_json::{json, Map, Value};
use std::path::PathBuf;

/// A Class-1-valid Capsule committing to `agent_input` and `agent_output`,
/// and the record holding their preimages.
fn fixture() -> (Value, Map<String, Value>) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors/disclosure-policy/pos-two-recipients-auditor/input.json");
    let input = decode_capsule_json(&std::fs::read(path).unwrap()).unwrap();
    (
        input["capsule"].clone(),
        input["record"].as_object().unwrap().clone(),
    )
}

fn policy(recipients: Value) -> String {
    json!({"format_version": "1", "recipients": recipients}).to_string()
}

fn code(result: Result<Value, DisclosureError>) -> (&'static str, String) {
    let err = result.expect_err("a refusal");
    (err.code, err.detail)
}

fn both() -> String {
    policy(json!({"a": {"disclose": ["agent_output", "agent_input"]}}))
}

#[test]
fn policy_errors_win_over_an_empty_recipient() {
    let (capsule, record) = fixture();
    let got = build_from_policy(capsule.clone(), &record, "{", "");
    assert_eq!(code(got).0, "policy_malformed");
    let got = build_from_policy(capsule, &record, &both(), "");
    assert_eq!(code(got).0, "policy_recipient_required");
}

#[test]
fn recipient_match_is_exact() {
    let (capsule, record) = fixture();
    let text = policy(json!({"auditor": {"disclose": []}}));
    for name in ["Auditor", " auditor", "auditor ", "auditor\u{0}", "audítor"] {
        let got = build_from_policy(capsule.clone(), &record, &text, name);
        assert_eq!(code(got), ("policy_unknown_recipient", name.to_string()));
    }
    assert!(build_from_policy(capsule, &record, &text, "auditor").is_ok());
}

#[test]
fn malformed_policy_shapes() {
    let nested = format!(
        r#"{{"format_version":"1","recipients":{}{}}}"#,
        "[".repeat(200),
        "]".repeat(200)
    );
    let bad = [
        nested,
        "\u{feff}{\"format_version\":\"1\",\"recipients\":{\"a\":{\"disclose\":[]}}}".to_string(),
        policy(json!({"a": {"disclose": [1]}})),
        policy(json!({"a": {"disclose": "agent_output"}})),
        policy(json!({"a": {"disclose": null}})),
        policy(json!({"a": ["agent_output"]})),
        policy(json!({"a": {"disclose": [], "extra": 1}})),
        policy(json!({"a": {}})),
        policy(json!({})),
        policy(json!(["a"])),
        policy(json!({"a": {"disclose": ["agent_output", "agent_output"]}})),
        json!({"format_version": 1, "recipients": {"a": {"disclose": []}}}).to_string(),
        json!({"format_version": "2", "recipients": {"a": {"disclose": []}}}).to_string(),
        json!({"format_version": "1"}).to_string(),
        r#"{"format_version":"1","recipients":{"a":{"disclose":[]}}} {}"#.to_string(),
        r#"{"format_version":"1","recipients":{"a":{"disclose":[],"disclose":[]}}}"#.to_string(),
        "".to_string(),
    ];
    for text in bad {
        let err = parse_policy(&text).expect_err(&text);
        assert_eq!(err.code, "policy_malformed", "{text}");
    }
}

/// An empty recipient id anywhere in the policy refuses the whole policy,
/// even when the call names another, valid recipient.
#[test]
fn empty_recipient_key_refuses_the_whole_policy() {
    let (capsule, record) = fixture();
    let text = policy(json!({"": {"disclose": []}, "a": {"disclose": []}}));
    let got = build_from_policy(capsule, &record, &text, "a");
    assert_eq!(code(got).0, "policy_malformed");
}

/// The whole policy is validated before the recipient is selected, and within
/// one recipient a repeated member is reported before an ineligible one.
#[test]
fn whole_policy_is_validated_first() {
    let (capsule, record) = fixture();
    let other = policy(json!({
        "a": {"disclose": []},
        "b": {"disclose": ["not_a_member"]}
    }));
    let got = build_from_policy(capsule.clone(), &record, &other, "a");
    assert_eq!(
        code(got),
        ("disclosure_ineligible_field", "not_a_member".into())
    );

    let both_faults = policy(json!({"a": {"disclose": ["nope", "nope"]}}));
    assert_eq!(
        parse_policy(&both_faults).unwrap_err().code,
        "policy_malformed"
    );
}

#[test]
fn parse_policy_keeps_the_list_order_and_sorts_recipients() {
    let text = policy(json!({
        "z": {"disclose": ["agent_output", "agent_input"]},
        "a": {"disclose": []}
    }));
    let parsed = parse_policy(&text).unwrap();
    assert_eq!(parsed.keys().collect::<Vec<_>>(), ["a", "z"]);
    assert_eq!(parsed["z"], ["agent_output", "agent_input"]);
}

/// Refusal order: every selected member's presence in the record (sorted)
/// comes before any member's commitment or digest check.
#[test]
fn missing_member_is_reported_before_a_digest_mismatch() {
    let (capsule, mut record) = fixture();
    record.insert("agent_input".into(), json!("tampered"));
    record.remove("agent_output");
    let got = build_from_policy(capsule.clone(), &record, &both(), "a");
    assert_eq!(
        code(got),
        ("policy_member_not_in_record", "agent_output".into())
    );

    // With both present, the first failing member in sorted order is reported.
    record.insert("agent_output".into(), json!("tampered too"));
    let got = build_from_policy(capsule, &record, &both(), "a");
    assert_eq!(code(got), ("disclosure_mismatch", "agent_input".into()));
}

/// The builder and Class-1 verification are independent: a Capsule with a
/// correct commitment but a wrong `capsule_id` builds and is kept verbatim;
/// verification then reports the disclosure as matching while the overall
/// result fails.
#[test]
fn build_is_independent_of_class_one() {
    let (mut capsule, record) = fixture();
    capsule["capsule_id"] = json!("0".repeat(64));
    let disclosures = record.clone();
    let envelope = build(capsule.clone(), disclosures).expect("builds");
    assert_eq!(envelope["capsule"], capsule);
    let result = verify_envelope(&envelope);
    assert!(!result.capsule_result.ok);
    assert!(!result.ok());
    assert_eq!(result.disclosures_checked(), 2);
    assert_eq!(result.disclosures_matched(), 2);
    assert!(result.disclosure_findings.iter().all(|f| f.code == MATCH));
}

#[test]
fn verify_envelope_without_a_disclosures_object_has_no_findings() {
    let (capsule, _) = fixture();
    for envelope in [
        json!({"capsule": capsule}),
        json!({"capsule": capsule, "disclosures": null}),
        json!({"capsule": capsule, "disclosures": ["agent_input"]}),
    ] {
        let result = verify_envelope(&envelope);
        assert!(result.capsule_result.ok);
        assert!(result.disclosure_findings.is_empty());
        assert!(result.ok());
    }
    assert!(!verify_envelope(&json!("not an object")).ok());
    assert!(!verify_envelope(&Value::Null).ok());
}

#[test]
fn undigestable_preimages_are_a_mismatch() {
    let (capsule, _) = fixture();
    let decode = |text: &str| decode_capsule_json(text.as_bytes()).unwrap();
    let mut deep = Value::Null;
    for _ in 0..200 {
        deep = Value::Array(vec![deep]);
    }
    for preimage in [decode("1.5"), decode("9007199254740993"), deep] {
        let mut disclosures = Map::new();
        disclosures.insert("agent_input".into(), preimage);
        let got = build(capsule.clone(), disclosures);
        assert_eq!(code(got), ("disclosure_mismatch", "agent_input".into()));
    }
}

#[test]
fn non_object_capsule_and_uppercase_commitment() {
    let (capsule, record) = fixture();
    let one = |m: &str| {
        let mut d = Map::new();
        d.insert(m.to_string(), record[m].clone());
        d
    };
    let got = build(Value::Null, one("agent_input"));
    assert_eq!(
        code(got),
        ("disclosure_no_committed_digest", "agent_input".into())
    );
    // No members to check: the same as Python, the envelope is built.
    assert!(build(Value::Null, Map::new()).is_ok());

    let mut upper = capsule;
    let path = &mut upper["model_attestation"]["compute_attestation"]["agent_input_digest"];
    *path = json!(path.as_str().unwrap().to_uppercase());
    let got = build(upper, one("agent_input"));
    assert_eq!(
        code(got),
        ("disclosure_no_committed_digest", "agent_input".into())
    );
}

#[test]
fn ineligible_member_is_refused() {
    let (capsule, _) = fixture();
    let mut d = Map::new();
    d.insert("unknown".into(), json!(1));
    assert_eq!(
        code(build(capsule, d)),
        ("disclosure_ineligible_field", "unknown".into())
    );
}

/// Nothing deeper than the decoder accepts is copied: a too-deep Capsule with
/// no disclosures is refused without recursion (its envelope's text could not be
/// read back at the 128-level limit), and the refusal drops it iteratively.
#[test]
fn too_deep_capsule_is_refused_without_copying() {
    let mut deep = Value::Null;
    for _ in 0..300 {
        let mut m = Map::new();
        m.insert("a".into(), deep);
        deep = Value::Object(m);
    }
    let err = build(deep, Map::new()).expect_err("refused");
    assert_eq!(code(Err(err)), ("disclosure_mismatch", "capsule".into()));
}

/// Only the members the policy lists are copied, and the inputs are not
/// changed.
#[test]
fn unlisted_members_are_withheld_and_inputs_unchanged() {
    let (capsule, record) = fixture();
    let (capsule_before, record_before) = (capsule.clone(), record.clone());
    let text = policy(json!({"c": {"disclose": ["agent_output"]}}));
    let envelope = build_from_policy(capsule.clone(), &record, &text, "c").unwrap();
    let disclosed = envelope["disclosures"].as_object().unwrap();
    assert_eq!(disclosed.keys().collect::<Vec<_>>(), ["agent_output"]);
    assert_eq!(capsule, capsule_before);
    assert_eq!(record, record_before);
    assert_eq!(envelope["capsule"], capsule_before);
}

/// `build` checks members in sorted order whatever order the map holds them
/// (`serde_json/preserve_order` keeps insertion order, and scripts/check.sh
/// runs with it), so the first refusal is the same in every build.
#[test]
fn build_refuses_the_first_member_in_sorted_order() {
    let (capsule, _) = fixture();
    let mut disclosures = Map::new();
    disclosures.insert("unknown".into(), json!(1));
    disclosures.insert("agent_input".into(), json!("tampered"));
    let got = build(capsule, disclosures);
    assert_eq!(code(got), ("disclosure_mismatch", "agent_input".into()));
}
