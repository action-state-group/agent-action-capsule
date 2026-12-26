// SPDX-License-Identifier: BSD-3-Clause

//! go/evidenceresult/vectors_test.go, over the same vectors/evidence-result/.

mod support;

use std::collections::BTreeMap;

use evidence_result::{
    decode, decode_records, schema, validate, BigUint, CheckedClaim, TYPE_CALIBRATION,
    TYPE_REQUIREMENT,
};
use serde_json::{json, Value};
use support::{findings, load, read, repository, vectors};

/// The negatives the schema accepts and the cross-element rules refuse, each
/// with the finding of the rule its mutant switches off. Every other negative
/// is refused by the schema.
const CROSS_ELEMENT_NEGATIVES: &[(&str, &str)] = &[
    ("neg-close-agreed-relabelled-contested", "asserted AGREED but the cited Close's counterparty links read CONTESTED"),
    ("neg-close-agreed-self-acknowledged", "asserted AGREED but the cited Close's counterparty links read UNILATERAL"),
    ("neg-close-ref-not-in-evidence", "close.close_ref (7b9e508ea9d1...) does not resolve inside the claim's evidence[]"),
    ("neg-close-peer-ref-not-in-evidence", "close.peer_close_ref (3ecbca8f4ab6...) does not resolve inside the claim's evidence[]"),
    ("neg-close-agreed-third-book", "asserted AGREED but the cited Close's counterparty links read UNILATERAL"),
    ("neg-close-agreed-bookless-close", "asserted AGREED but the cited Close's counterparty links read UNILATERAL"),
    ("neg-coverage-correlated-counted-as-met", "req-claim-1: independence.met is true but 1 producer(s) against 2 required"),
    ("neg-coverage-summary-does-not-recompute", "does not recompute"),
    ("neg-out-of-scope-listed-in-met", "claim-2 (out_of_scope) is in buckets [met]"),
    ("neg-later-claim-in-bucket", "claim-2 is not yet in force but is in buckets [not_met]"),
    ("neg-switch-disagrees-in-row", "req-claim-1: its claims disagree on out_of_scope_allowed"),
    ("neg-applies-from-disagrees-in-row", "req-claim-1: its claims disagree on applies_from"),
    ("neg-later-claim-in-population", "evaluated_population 5, but 2 in-force claim(s)"),
    ("neg-later-unknown-counted", "unknown_count 1, but 0 in-force UNKNOWN claim(s)"),
    ("neg-not-yet-in-force-absent", "not_yet_in_force <nil>, but 3 later claim(s)"),
    ("neg-not-yet-in-force-wrong", "not_yet_in_force 2, but 3 later claim(s)"),
    ("neg-generated-at-unparseable", r#"generated_at "2026-09-22" is not an RFC 3339 date-time"#),
    ("neg-applies-from-not-a-date", r#"applies_from "2027-02-30" is not a calendar date"#),
    ("neg-generated-at-impossible", r#"generated_at "2026-02-30T00:00:00Z" is not an RFC 3339 date-time"#),
    ("neg-generated-at-without-seconds", r#"generated_at "2026-09-22T10:00+00:00" is not an RFC 3339 date-time"#),
    ("neg-not-yet-in-force-without-later", "not_yet_in_force is present, but no claim is later"),
    ("neg-as-of-ignored", "claim-2 is not yet in force but is in buckets [not_met]"),
    ("neg-as-of-after-generated-at", "applicability_as_of 2026-09-23 is after the UTC date of generated_at 2026-09-22T00:00:00Z"),
    ("neg-as-of-not-a-date", r#"applicability_as_of "2026-02-30" is not a calendar date"#),
    ("neg-as-of-generated-at-unparseable", r#"generated_at "2026-09-22" is not an RFC 3339 date-time"#),
    ("neg-requirements-covered-omits-claimed", "req-claim-2: a claim cites it, but requirements_covered does not list it"),
    ("neg-requirements-covered-unaccounted", "requirements_covered lists 1 requirement(s) no claim cites, but excluded_not_applicable is 0"),
    ("neg-calibration-without-summary", "claims[2] cites 0 calibration-summary/v1 record(s); a calibration claim cites exactly one"),
    ("neg-calibration-two-summaries", "claims[2] cites 2 calibration-summary/v1 record(s); a calibration claim cites exactly one"),
    ("neg-calibration-cites-other-record", "claims[2] cites 087f64cf513c..., a record of kind <nil>; a calibration claim cites only"),
    ("neg-reconcile-sufficiency-gap-as-satisfied", "claims[1].sufficiency is asserted SATISFIED but the claim's tallies give GAP"),
    ("neg-reconcile-sufficiency-gap-as-unknown", "claims[1].sufficiency is asserted UNKNOWN but the claim's tallies give GAP"),
    ("neg-reconcile-sufficiency-gap-as-insufficient", "claims[1].sufficiency is asserted INSUFFICIENT but the claim's tallies give GAP"),
    ("neg-reconcile-sufficiency-unknown-as-satisfied", "claims[1].sufficiency is asserted SATISFIED but the claim's tallies give UNKNOWN"),
    ("neg-reconcile-sufficiency-unknown-as-gap", "claims[1].sufficiency is asserted GAP but the claim's tallies give UNKNOWN"),
    ("neg-reconcile-sufficiency-unknown-as-insufficient", "claims[1].sufficiency is asserted INSUFFICIENT but the claim's tallies give UNKNOWN"),
    ("neg-reconcile-sufficiency-satisfied-as-gap", "claims[1].sufficiency is asserted GAP but the claim's tallies give SATISFIED"),
    ("neg-reconcile-sufficiency-satisfied-as-unknown", "claims[1].sufficiency is asserted UNKNOWN but the claim's tallies give SATISFIED"),
    ("neg-reconcile-sufficiency-satisfied-as-insufficient", "claims[1].sufficiency is asserted INSUFFICIENT but the claim's tallies give SATISFIED"),
];

/// Every `.json` case but the `.records.json` sidecars.
fn vector_cases() -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(vectors())
        .expect("the vectors")
        .filter_map(|entry| {
            let name = entry.expect("an entry").file_name().into_string().ok()?;
            let case = name.strip_suffix(".json")?;
            (!case.ends_with(".records")).then(|| case.to_string())
        })
        .collect();
    names.sort();
    names
}

/// Every case with the Python reference's verdict, and with its stage: the
/// schema refuses exactly the schema negatives.
#[test]
fn vectors_parity() {
    let cross: BTreeMap<&str, &str> = CROSS_ELEMENT_NEGATIVES.iter().copied().collect();
    let (mut positives, mut negatives, mut sidecars) = (0, 0, 0);
    for name in vector_cases() {
        let (doc, records) = load(&name);
        if !records.is_empty() {
            sidecars += 1;
        }
        let result = validate(&doc, &records);
        if name.starts_with("pos-") {
            positives += 1;
            let claims = result.unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(!claims.is_empty(), "{name}");
        } else {
            assert!(name.starts_with("neg-"), "{name} is neither pos- nor neg-");
            negatives += 1;
            let refused = result.expect_err(&name);
            let finding = cross.get(name.as_str());
            assert_eq!(
                refused.schema,
                finding.is_none(),
                "{name} refused by the wrong stage: {refused}"
            );
            if let Some(finding) = finding {
                assert!(refused.to_string().contains(finding), "{name}: {refused}");
            }
        }
    }
    assert_eq!((positives, negatives, sidecars), (29, 90, 19));
    for (name, _) in CROSS_ELEMENT_NEGATIVES {
        assert!(vectors().join(format!("{name}.json")).exists(), "{name}");
    }
}

#[test]
fn schema_is_the_repositorys() {
    let want =
        std::fs::read_to_string(repository("schemas/evidence-result-v0.json")).expect("the schema");
    assert_eq!(
        schema(),
        want,
        "rust/evidence-result/evidence-result-v0.json must be a byte copy of schemas/evidence-result-v0.json"
    );
}

fn check(name: &str) -> Vec<CheckedClaim> {
    let (doc, records) = load(name);
    validate(&doc, &records).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn by_id<T>(claims: &[CheckedClaim], f: impl Fn(&CheckedClaim) -> T) -> BTreeMap<String, T> {
    claims.iter().map(|c| (c.id.clone(), f(c))).collect()
}

fn expected<T: Clone>(pairs: &[(&str, T)]) -> BTreeMap<String, T> {
    pairs
        .iter()
        .map(|(id, v)| (id.to_string(), v.clone()))
        .collect()
}

fn claims_of(doc: &mut Value) -> &mut Vec<Value> {
    doc["claims"].as_array_mut().expect("claims")
}

#[test]
fn check_returns_the_claims() {
    let claims = check("pos-example-org-applicability-result");
    assert_eq!(
        by_id(&claims, |c| c.in_force),
        expected(&[
            ("claim-1", true),
            ("claim-2", false),
            ("claim-3", true),
            ("claim-4", false),
            ("claim-5", false),
        ])
    );

    let claims = check("pos-example-org-close-agreed-result");
    assert_eq!(claims.len(), 2);
    assert_eq!(claims[0].claim_type, TYPE_REQUIREMENT);
    assert!(claims[0].close.is_none());
    let close = claims[1].close.as_ref().expect("a close body");
    assert_eq!(close.state, "AGREED");
    assert_eq!(close.peer, "example-org-sor");
    assert!(claims[1].evidence.contains(&close.close_ref));
    assert!(claims[1].evidence.contains(&close.peer_ref));

    let claims = check("pos-example-org-reconcile-result");
    let reconcile = claims[1].reconcile.as_ref().expect("a reconcile body");
    assert_eq!(reconcile.tallies["matched"], BigUint::from(408u32));
}

/// Section 4.4: reason is carried through and read by no rule. The reason
/// positive without its reasons checks to the same claims, less `reason`.
#[test]
fn reason_is_display_only() {
    let (doc, records) = load("pos-example-org-reason-result");
    let mut claims = validate(&doc, &records).expect("validates");
    let reasons = by_id(&claims, |c| c.reason.clone());
    assert_eq!(
        reasons,
        expected(&[
            ("claim-1", "counterparty_leg_signer_not_trusted".to_string()),
            (
                "claim-2",
                "counterparty_leg_signature_did_not_verify".to_string()
            ),
            ("claim-3", "capsule_signature_did_not_verify".to_string()),
        ])
    );

    let mut bare = doc.clone();
    for claim in claims_of(&mut bare) {
        claim.as_object_mut().expect("a claim").remove("reason");
    }
    let (plain, _) = load("pos-example-org-claims-result");
    assert_eq!(
        plain, bare,
        "the reason positive is the claims positive plus reason"
    );
    let without = validate(&bare, &records).expect("validates");
    for claim in &mut claims {
        claim.reason.clear();
    }
    assert_eq!(without, claims);

    let claims = check("pos-example-org-reason-unregistered-result");
    assert_eq!(claims[1].reason, "later_revision_reason");
}

/// A close claim is never accepted unchecked: without the records it cites,
/// its state cannot be recomputed.
#[test]
fn close_claim_needs_its_records() {
    let (doc, _) = load("pos-example-org-close-agreed-result");
    let got = findings(validate(&doc, &[]));
    assert!(got[0].contains("close_ref names no record"), "{got:?}");
}

#[test]
fn calibration_claim_needs_its_records() {
    let claims = check("pos-example-org-calibration-result");
    assert_eq!(claims.len(), 3);
    assert_eq!(claims[2].claim_type, TYPE_CALIBRATION);
    assert!(claims[2].close.is_none() && claims[2].reconcile.is_none());

    let (doc, _) = load("pos-example-org-calibration-result");
    let got = findings(validate(&doc, &[]));
    assert!(
        got[0].contains("names no record among the records supplied"),
        "{got:?}"
    );
}

/// Section 4.1: a digest a calibration claim cites twice is one citation.
#[test]
fn calibration_summary_cited_twice_is_one() {
    let (mut doc, records) = load("pos-example-org-calibration-result");
    let evidence = claims_of(&mut doc)[2]["evidence"]
        .as_array_mut()
        .expect("evidence");
    let first = evidence[0].clone();
    evidence.push(first);
    validate(&doc, &records).expect("validates");
}

/// Section 4: claim ids are unique within a Result. The schema cannot say so.
#[test]
fn duplicate_claim_id() {
    let (mut doc, _) = load("pos-example-org-claims-result");
    let claims = claims_of(&mut doc);
    claims[1]["id"] = claims[0]["id"].clone();
    let got = findings(validate(&doc, &[])).join("; ");
    assert!(
        got.contains(r#"claims[1].id "claim-1" duplicates claims[0]"#),
        "{got}"
    );
}

#[test]
fn counts_compare_by_value() {
    let raw = String::from_utf8(read("pos-example-org-claims-result.json")).expect("UTF-8");
    for spelling in ["3.0", "3e0", "30E-1"] {
        let spelled = raw.replacen(
            r#""evaluated_population": 3"#,
            &format!(r#""evaluated_population": {spelling}"#),
            1,
        );
        assert_ne!(raw, spelled);
        let doc = decode(spelled.as_bytes()).expect("decodes");
        validate(&doc, &[]).unwrap_or_else(|e| panic!("{spelling}: {e}"));
    }
}

#[test]
fn decoding() {
    let doc = decode(br#"{"claims":[{"n":8}]}"#).expect("decodes");
    assert_eq!(doc["claims"][0]["n"], json!(8));
    for (name, raw) in [
        ("not JSON", &br#"{"claims":"#[..]),
        ("trailing data", b"{} {}"),
        ("an array", b"[{}]"),
        ("invalid UTF-8", b"{\"a\":\"\xff\"}"),
        ("lone surrogate", br#"{"a":"\ud800"}"#),
    ] {
        assert!(decode(raw).is_err(), "{name}");
    }
    assert!(decode_records(b"{}").is_err());
    assert!(decode_records(b"[1]").is_err());
    let records = decode_records(br#"[{"seq":1}]"#).expect("decodes");
    assert_eq!(records.len(), 1);
}

#[test]
fn tallies_are_exact() {
    let (mut doc, _) = load("pos-example-org-reconcile-result");
    let tallies = &mut claims_of(&mut doc)[1]["reconcile"]["tallies"];
    tallies["matched"] = serde_json::from_str("9223372036854775808").expect("a number");
    tallies["a_only"] = serde_json::from_str("2.0").expect("a number");
    tallies["b_only"] = serde_json::from_str("1e30").expect("a number");
    let claims = validate(&doc, &[]).expect("validates");
    let got = &claims[1].reconcile.as_ref().expect("a body").tallies;
    assert_eq!(got["matched"].to_string(), "9223372036854775808");
    assert_eq!(got["a_only"].to_string(), "2");
    assert_eq!(got["b_only"], BigUint::from(10u8).pow(30));
}

/// Schema patterns are ECMA-262's: `\s` is Unicode whitespace, and `$`
/// matches only at the end of the text.
#[test]
fn patterns_read_as_ecma_262() {
    let refused = |name: &str, mutate: &dyn Fn(&mut Value)| {
        let (mut doc, _) = load("pos-example-org-claims-result");
        mutate(&mut claims_of(&mut doc)[0]);
        let refused = validate(&doc, &[]).expect_err(name);
        assert!(refused.schema, "{name}: {refused}");
    };
    refused("no-break space in contract_ref", &|claim| {
        claim["contract_ref"] = json!("ec:\u{a0}example@1")
    });
    refused("line separator in contract_ref", &|claim| {
        claim["contract_ref"] = json!("ec:\u{2028}example@1")
    });
    refused("newline after a digest", &|claim| {
        let digest = &mut claim["evidence"][0]["digest"];
        *digest = json!(format!("{}\n", digest.as_str().expect("a digest")));
    });
}

/// A value nested past the decoder's limit is refused, not recursed into.
#[test]
fn a_built_value_nested_too_deep_is_refused() {
    let (mut doc, _) = load("pos-example-org-claims-result");
    let mut deep = Value::Null;
    for _ in 0..200 {
        deep = Value::Array(vec![deep]);
    }
    doc["x-deep"] = deep;
    let refused = validate(&doc, &[]).expect_err("refused");
    assert!(refused.schema, "{refused}");
}

#[derive(serde::Deserialize)]
struct Binding {
    count: usize,
    cases: Vec<BindingCase>,
}

#[derive(serde::Deserialize)]
struct BindingCase {
    #[allow(dead_code)]
    name: String,
    // Read only with the `root` feature, which computes Bundle digests.
    #[cfg_attr(not(feature = "root"), allow(dead_code))]
    subject_bundle: Option<BTreeMap<String, String>>,
    #[cfg_attr(not(feature = "root"), allow(dead_code))]
    bundle_text: Option<String>,
    #[serde(default)]
    bundle_digest: String,
    expect: String,
}

fn binding() -> Binding {
    let binding: Binding =
        serde_json::from_slice(&read("binding/subject-bundle.json")).expect("the binding");
    assert_eq!(binding.count, binding.cases.len());
    assert_eq!(binding.cases[0].expect, "matched");
    binding
}

/// Section 4.5: subject_bundle is carried through and read by no rule.
#[test]
fn subject_bundle_is_display_only() {
    let (doc, records) = load("pos-example-org-subject-bundle-result");
    let mut claims = validate(&doc, &records).expect("validates");
    let named = binding().cases[0].bundle_digest.clone();
    assert_eq!(
        by_id(&claims, |c| c.subject_bundle.clone()),
        expected(&[
            ("claim-1", named.clone()),
            ("claim-2", named),
            ("claim-3", String::new()),
        ])
    );

    let mut bare = doc.clone();
    for claim in claims_of(&mut bare) {
        claim
            .as_object_mut()
            .expect("a claim")
            .remove("subject_bundle");
    }
    let (plain, _) = load("pos-example-org-claims-result");
    assert_eq!(
        plain, bare,
        "the positive is the claims positive plus subject_bundle"
    );
    let without = validate(&bare, &records).expect("validates");
    for claim in &mut claims {
        claim.subject_bundle.clear();
    }
    assert_eq!(without, claims);
}

/// Section 4.5's comparison over the shared binding vectors: this crate's
/// Bundle digest of each carried Bundle equals the one Python computed, and
/// the outcome follows from the digests alone.
#[cfg(feature = "root")]
#[test]
fn subject_bundle_binding() {
    use agent_action_capsule::bundle::bundle_digest;
    use agent_action_capsule::verify::decode_capsule_json;

    for case in binding().cases {
        let mut outcome = "unbound";
        if let Some(named) = &case.subject_bundle {
            assert_eq!(named["digest_alg"], "SHA-256", "{}", case.name);
            outcome = "not_carried";
        }
        if let Some(text) = &case.bundle_text {
            let value = decode_capsule_json(text.as_bytes()).expect("decodes");
            let digest = bundle_digest(&value).expect("digestible");
            assert_eq!(digest, case.bundle_digest, "{}", case.name);
            if let Some(named) = &case.subject_bundle {
                outcome = if digest == named["digest"] {
                    "matched"
                } else {
                    "different"
                };
            }
        }
        assert_eq!(case.expect, outcome, "{}", case.name);
    }
}

/// The as-of date (section 4.3): claim-2 applies from 2026-06-01, in force on
/// generated_at's date but later as of applicability_as_of, 2026-03-01.
#[test]
fn applicability_as_of_decides_later() {
    let (mut doc, records) = load("pos-example-org-applicability-as-of-result");
    let claims = validate(&doc, &records).expect("validates");
    assert_eq!(
        by_id(&claims, |c| c.in_force),
        expected(&[("claim-1", true), ("claim-2", false), ("claim-3", true)])
    );

    doc.as_object_mut()
        .expect("a document")
        .remove("applicability_as_of");
    let got = findings(validate(&doc, &records)).join("; ");
    assert!(got.contains("claim-2 (not_met) is in buckets []"), "{got}");
}

/// The sufficiency rule alone refuses each of its vectors.
#[test]
fn reconcile_sufficiency_vectors() {
    let mut seen = 0;
    for (name, finding) in CROSS_ELEMENT_NEGATIVES {
        if !name.starts_with("neg-reconcile-sufficiency-") {
            continue;
        }
        seen += 1;
        let (doc, records) = load(name);
        assert_eq!(findings(validate(&doc, &records)), [*finding], "{name}");
    }
    assert_eq!(seen, 9);
}

/// The sufficiency rule reads a tally exactly, whatever integer form the
/// schema admits, and holds a later claim to its tallies (section 4.1).
#[test]
fn reconcile_sufficiency_follows_the_tallies() {
    for (name, tally, value, derived) in [
        (
            "pos-example-org-reconcile-result",
            "insufficient",
            "1e100",
            Some("GAP"),
        ),
        (
            "pos-example-org-reconcile-result",
            "unresolved",
            "7.0",
            Some("UNKNOWN"),
        ),
        (
            "pos-example-org-reconcile-result",
            "unresolved",
            "0.0",
            None,
        ),
        (
            "pos-example-org-reconcile-later-result",
            "insufficient",
            "1",
            Some("GAP"),
        ),
    ] {
        let (mut doc, records) = load(name);
        doc["claims"][1]["reconcile"]["tallies"][tally] = serde_json::from_str(value).unwrap();
        let checked = validate(&doc, &records);
        match derived {
            None => assert!(checked.is_ok(), "{name} {tally} {value}"),
            Some(derived) => assert_eq!(
                findings(checked),
                [format!("claims[1].sufficiency is asserted SATISFIED but the claim's tallies give {derived}")],
                "{name} {tally} {value}"
            ),
        }
    }
}
