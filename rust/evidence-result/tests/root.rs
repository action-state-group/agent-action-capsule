// SPDX-License-Identifier: BSD-3-Clause

//! go/evidenceresult/root_test.go, over `vectors/result-root/cases.json`.

mod support;

use std::collections::BTreeSet;

use agent_action_capsule::bundle::{verify_bundle, VerificationResult};
use agent_action_capsule::verify::decode_capsule_json;
use evidence_result::{
    carries_result, root_of, Carrier, NotResult, NotResultReason, RootError, RootErrorKind,
    RECORD_HEADER_MEMBER,
};
use serde_json::{json, Map, Value};

struct Case {
    name: String,
    bundle: Value,
    expect: Value,
    /// A claim of the carried Result fails.
    uncheckable: bool,
}

fn cases() -> Vec<Case> {
    let raw =
        std::fs::read(support::repository("vectors/result-root/cases.json")).expect("the vectors");
    let file = decode_capsule_json(&raw).expect("decodes");
    let cases: Vec<Case> = file["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .map(|c| Case {
            name: c["name"].as_str().expect("a name").to_string(),
            bundle: c["bundle"].clone(),
            expect: c["expect"].clone(),
            uncheckable: c.get("verified").is_some(),
        })
        .collect();
    assert!(!cases.is_empty());
    cases
}

fn verified(value: &Value) -> VerificationResult {
    verify_bundle(value)
}

/// The gate's answer for one bundle in the vectors' wire shape.
fn decide(value: &Value) -> Value {
    let result = verified(value);
    let carries = carries_result(value, &result);
    let refusal = match root_of(value, &result) {
        Ok(root) => {
            return json!({"carries": carries, "root": {
                "capsule_id": root.capsule_id,
                "member": root.member,
                "form": root.form.as_str(),
                "document": root.document,
            }})
        }
        Err(refusal) => refusal,
    };
    let mut error = Map::new();
    error.insert("kind".into(), json!(refusal.kind.as_str()));
    if !refusal.capsule_id.is_empty() {
        error.insert("capsule_id".into(), json!(refusal.capsule_id));
    }
    if let Some(n) = &refusal.not_result {
        let mut reason = Map::new();
        reason.insert("reason".into(), json!(n.reason.as_str()));
        for (key, value) in [
            ("header_member", &n.header_member),
            ("record_type", &n.record_type),
            ("member", &n.member),
            ("spec_version", &n.spec_version),
        ] {
            if !value.is_empty() {
                reason.insert(key.into(), json!(value));
            }
        }
        error.insert("not_result".into(), Value::Object(reason));
    }
    if !refusal.carriers.is_empty() {
        let carriers: Vec<Value> = refusal
            .carriers
            .iter()
            .map(|c| json!({"capsule_id": c.capsule_id, "member": c.member, "form": c.form.as_str()}))
            .collect();
        error.insert("carriers".into(), Value::Array(carriers));
    }
    json!({"carries": carries, "error": error})
}

#[test]
fn root_vectors() {
    for case in cases() {
        assert_eq!(decide(&case.bundle), case.expect, "{}", case.name);
    }
}

/// A case with `verified` carries a Result with one claim that fails: a
/// verifier that keeps the page fails the claim, and this gate refuses the
/// document for that claim alone.
#[test]
fn root_vectors_uncheckable_claims() {
    let mut seen = 0;
    for case in cases().iter().filter(|c| c.uncheckable) {
        seen += 1;
        let refused =
            evidence_result::validate(&case.expect["root"]["document"], &[]).expect_err(&case.name);
        assert!(refused.schema, "{}: {refused}", case.name);
        for finding in &refused.findings {
            assert!(finding.contains("/claims/1"), "{}: {finding}", case.name);
        }
    }
    assert_eq!(seen, 2);
}

/// The corpus covers every refusal and every not_result reason.
#[test]
fn root_vectors_cover_every_kind() {
    let cases = cases();
    let seen = |pointer: &str| -> BTreeSet<String> {
        cases
            .iter()
            .filter_map(|c| c.expect.pointer(pointer)?.as_str().map(str::to_string))
            .collect()
    };
    let kinds = seen("/error/kind");
    let reasons = seen("/error/not_result/reason");
    use RootErrorKind::*;
    for kind in [
        BundleMalformed,
        RootNotSupplied,
        RootFailedVerification,
        NotResult,
        BothMembers,
        SecondCarrier,
        StatementMissing,
    ] {
        assert!(kinds.contains(kind.as_str()), "{kind:?}");
    }
    for reason in [
        NotResultReason::NothingDisclosed,
        NotResultReason::OtherRecordType,
        NotResultReason::OtherDocument,
        NotResultReason::NoCarrier,
    ] {
        assert!(reasons.contains(reason.as_str()), "{reason:?}");
    }
}

#[test]
fn root_error_text() {
    use RootErrorKind as Kind;
    let error = |kind| RootError::new(kind, "r");
    let not_result = |n: NotResult| RootError {
        not_result: Some(Box::new(n)),
        ..error(Kind::NotResult)
    };
    let carrier = |member| Carrier {
        capsule_id: "a".to_string(),
        member,
        form: evidence_result::Form::Payload,
        document: None,
    };
    for (err, want) in [
        (
            RootError::new(Kind::BundleMalformed, ""),
            "bundle must contain a records array, and disclosures must be an object when present",
        ),
        (error(Kind::RootNotSupplied), "root record r not supplied"),
        (error(Kind::RootFailedVerification), "root record r failed verification"),
        (
            not_result(NotResult::new(NotResultReason::NothingDisclosed)),
            "root r is not a Result v0: the bundle discloses nothing for it",
        ),
        (
            not_result(NotResult {
                header_member: "agent_input".to_string(),
                record_type: "daily".to_string(),
                ..NotResult::new(NotResultReason::OtherRecordType)
            }),
            r#"root r is not a Result v0: agent_input is a book record header of record_type "daily", not "evidence_result""#,
        ),
        (
            not_result(NotResult {
                header_member: RECORD_HEADER_MEMBER.to_string(),
                ..NotResult::new(NotResultReason::OtherRecordType)
            }),
            r#"root r is not a Result v0: evidence_record_header is a book record header with no record_type, not "evidence_result""#,
        ),
        (
            not_result(NotResult {
                member: "agent_output".to_string(),
                spec_version: "x/1".to_string(),
                ..NotResult::new(NotResultReason::OtherDocument)
            }),
            "root r is not a Result v0: its agent_output is a x/1 document",
        ),
        (
            not_result(NotResult::new(NotResultReason::NoCarrier)),
            "root r is not a Result v0: no disclosed member carries an evidence-result-v0 document or an evidence_result record header",
        ),
        (
            error(Kind::BothMembers),
            "root r carries a Result v0 in both agent_output and agent_input; a bundle has exactly one headline document",
        ),
        (
            RootError {
                carriers: vec![carrier("agent_output"), carrier("agent_input")],
                ..error(Kind::SecondCarrier)
            },
            "bundle carries 3 Result v0 documents: root r and a (agent_output), a (agent_input); a bundle has exactly one headline document",
        ),
        (
            error(Kind::StatementMissing),
            "root r is not a Result v0: agent_input.statement is not an object on the evidence_result record header",
        ),
    ] {
        assert_eq!(err.to_string(), want);
    }
}

#[test]
fn root_of_not_a_bundle() {
    let value = json!("not a bundle");
    let result = verified(&value);
    assert!(!carries_result(&value, &result));
    let refused = root_of(&value, &result).expect_err("refused");
    assert_eq!(refused.kind, RootErrorKind::BundleMalformed);
}

/// A bundle with nothing to disclose carries no disclosures member: it reads
/// as an empty one. A present value that is not an object is still malformed.
#[test]
fn root_of_absent_disclosures() {
    let mut value = cases()
        .into_iter()
        .map(|c| c.bundle)
        .find(|b| root_of(b, &verified(b)).is_ok())
        .expect("a rooted bundle");
    let refusal = |value: &Value| root_of(value, &verified(value)).expect_err("refused");

    value
        .as_object_mut()
        .expect("a bundle")
        .remove("disclosures");
    let absent = refusal(&value);
    assert_eq!(absent.kind, RootErrorKind::NotResult);
    assert_eq!(
        absent.not_result.expect("a reason").reason,
        NotResultReason::NothingDisclosed
    );

    for malformed in [Value::Null, json!("none"), json!([])] {
        value["disclosures"] = malformed.clone();
        assert_eq!(
            refusal(&value).kind,
            RootErrorKind::BundleMalformed,
            "{malformed}"
        );
    }
}
