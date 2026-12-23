// SPDX-License-Identifier: BSD-3-Clause

//! go/evidenceresult/records_test.go: a Result whose claims cite records by
//! another digest than their JSON digest (section 4.1): a Capsule cited by its
//! Capsule ID, and an evidence-book record of a published Capsule, cited by the
//! carried Capsule's ID. The cases start from the vectors and re-cite each
//! record by a Capsule ID.

mod support;

use std::collections::{HashMap, HashSet};

use agent_action_capsule::canonical::{compute_capsule_id, json_digest, CANONICALIZATION_JCS};
use agent_action_capsule::disclosure;
use evidence_result::{validate, validate_records, Record, TYPE_CALIBRATION, TYPE_CLOSE};
use serde_json::{json, Map, Value};
use support::{findings, load};

/// A format-4 Capsule committing to `payload` as its `agent_input`, standing
/// in for one a log holds; only its Capsule ID is used. `disclosure::build`
/// confirms the payload is a disclosure that verifies against the Capsule.
fn stand_in_capsule(seq: usize, payload: &Value) -> (Value, String) {
    let committed = json_digest(payload).expect("digestible");
    let capsule = json!({
        "format_version": "4",
        "canonicalization_id": CANONICALIZATION_JCS,
        "action_id": format!("act-{seq}"),
        "model_attestation": {"compute_attestation": {"agent_input_digest": committed}},
    });
    let disclosures = Map::from_iter([("agent_input".to_string(), payload.clone())]);
    disclosure::build(capsule.clone(), disclosures).expect("a matching disclosure");
    let id = compute_capsule_id(capsule.as_object().expect("an object")).expect("a Capsule ID");
    (capsule, id)
}

/// Whether `value` holds a string naming one of `digests` other than `own`
/// that has no Capsule ID yet.
fn mentions(
    value: &Value,
    own: &str,
    digests: &HashSet<String>,
    ids: &HashMap<String, String>,
) -> bool {
    match value {
        Value::Object(members) => members.values().any(|v| mentions(v, own, digests, ids)),
        Value::Array(items) => items.iter().any(|v| mentions(v, own, digests, ids)),
        Value::String(s) => s != own && digests.contains(s) && !ids.contains_key(s),
        _ => false,
    }
}

/// A copy of `value` with every string equal to a key of `ids` replaced: the
/// Result's digest-refs and the records' link targets, moved from JSON digests
/// to Capsule IDs.
fn recite(value: &Value, ids: &HashMap<String, String>) -> Value {
    match value {
        Value::Object(members) => Value::Object(
            members
                .iter()
                .map(|(k, v)| (k.clone(), recite(v, ids)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(|v| recite(v, ids)).collect()),
        Value::String(s) => Value::String(ids.get(s).unwrap_or(s).clone()),
        other => other.clone(),
    }
}

/// A vector with each of its records re-cited by the Capsule ID of a stand-in
/// Capsule disclosing it as `agent_input`: the document and the records.
fn cited_by_capsule_id(name: &str) -> (Value, Vec<Record>) {
    let (doc, records) = load(name);
    let digests: Vec<String> = records
        .iter()
        .map(|r| json_digest(r).expect("digestible"))
        .collect();
    let supplied: HashSet<String> = digests.iter().cloned().collect();
    // A record's Capsule ID commits to its payload, link targets included, so
    // a record is re-cited only after every supplied record it links to.
    let mut ids = HashMap::new();
    let mut resolved: Vec<Option<Record>> = vec![None; records.len()];
    while ids.len() < records.len() {
        let before = ids.len();
        for (i, record) in records.iter().enumerate() {
            if ids.contains_key(&digests[i]) || mentions(record, &digests[i], &supplied, &ids) {
                continue;
            }
            let payload = recite(record, &ids);
            let (_, id) = stand_in_capsule(i, &payload);
            assert_ne!(digests[i], id);
            ids.insert(digests[i].clone(), id.clone());
            resolved[i] = Some(Record::disclosed(id, payload));
        }
        assert!(ids.len() > before, "{name}: the records link in a cycle");
    }
    let resolved = resolved.into_iter().map(|r| r.expect("resolved")).collect();
    (recite(&doc, &ids), resolved)
}

fn replaced(records: &[Record], at: usize, record: Record) -> Vec<Record> {
    let mut out = records.to_vec();
    out[at] = record;
    out
}

fn first_finding(doc: &Value, records: &[Record]) -> String {
    findings(validate_records(doc, records)).remove(0)
}

#[test]
fn records_keyed_directly_equal_validate() {
    for name in [
        "pos-example-org-calibration-result",
        "pos-example-org-close-agreed-result",
        "pos-example-org-close-contested-result",
        "pos-example-org-close-unilateral-result",
        "neg-calibration-two-summaries",
        "neg-close-agreed-relabelled-contested",
    ] {
        let (doc, records) = load(name);
        let direct: Vec<Record> = records
            .iter()
            .map(|r| Record::disclosed(json_digest(r).expect("digestible"), r.clone()))
            .collect();
        assert_eq!(
            validate_records(&doc, &direct),
            validate(&doc, &records),
            "{name}"
        );
    }
}

#[test]
fn calibration_cited_by_capsule_id() {
    let (doc, records) = cited_by_capsule_id("pos-example-org-calibration-result");
    let claims = validate_records(&doc, &records).expect("validates");
    assert_eq!(claims[2].claim_type, TYPE_CALIBRATION);

    // Through `validate`, which keys the records by their JSON digest, none of
    // the cited Capsule IDs is named.
    let payloads: Vec<Value> = records.iter().map(|r| r.payload.clone()).collect();
    let got = findings(validate(&doc, &payloads));
    assert!(got[0]
        .contains("which names no record among the records supplied; its kind cannot be read"));
}

/// An evidence-book record of a published Capsule is cited by the carried
/// Capsule's ID; what it discloses is the carried Capsule's `agent_input`,
/// never the book record's own header.
#[test]
fn evidence_book_carried_capsule() {
    let (doc, records) = cited_by_capsule_id("pos-example-org-calibration-result");
    let carriers: Vec<Record> = records
        .iter()
        .enumerate()
        .map(|(i, record)| {
            let (_, carried) = stand_in_capsule(i, &record.payload);
            assert_eq!(record.digest, carried);
            let header = json!({"record_type": "published_capsule", "book_id": "example-org", "subject_ref": carried});
            let (_, book) = stand_in_capsule(100 + i, &header);
            assert_ne!(carried, book);
            Record::disclosed(carried, record.payload.clone())
        })
        .collect();
    validate_records(&doc, &carriers).expect("validates");

    // Keyed by the book record's own header instead, the summary reads as a
    // record of another kind and the claim is refused.
    let header = json!({"record_type": "published_capsule", "subject_ref": carriers[0].digest});
    let keyed = replaced(
        &carriers,
        0,
        Record::disclosed(carriers[0].digest.clone(), header),
    );
    let got = findings(validate_records(&doc, &keyed));
    assert!(got[0].contains("a record of kind <nil>; a calibration claim cites only"));
    assert!(got[1].contains("cites 0 calibration-summary/v1 record(s)"));
}

#[test]
fn calibration_withheld() {
    let (doc, records) = cited_by_capsule_id("pos-example-org-calibration-result");
    assert_eq!(
        records[0].payload["record_version"],
        "calibration-summary/v1"
    );

    // A withheld rating leaves the claim valid.
    let mut withheld = records.clone();
    withheld[1] = Record::withheld(records[1].digest.clone());
    withheld[2] = Record::withheld(records[2].digest.clone());
    validate_records(&doc, &withheld).expect("validates");

    // The one summary must be disclosed.
    let withheld = replaced(&records, 0, Record::withheld(records[0].digest.clone()));
    assert_eq!(
        findings(validate_records(&doc, &withheld)),
        ["claims[2] cites 0 calibration-summary/v1 record(s); a calibration claim cites exactly one"]
    );

    // A withheld record is still a record that must be supplied.
    let want = format!(
        "cites {}..., which names no record among the records supplied",
        &records[2].digest[..12]
    );
    assert!(first_finding(&doc, &records[..2]).contains(&want));

    // A disclosed value that is not an object is a record of no kind.
    for payload in [Value::Null, json!(1), json!("human-rating/v1"), json!([])] {
        let disclosed = replaced(
            &records,
            1,
            Record::disclosed(records[1].digest.clone(), payload.clone()),
        );
        let got = first_finding(&doc, &disclosed);
        assert!(
            got.contains("a record of kind <nil>; a calibration claim cites only"),
            "{payload}: {got}"
        );
    }

    // The Capsule passed instead of its agent_input is a record of no kind.
    let (capsule, id) = stand_in_capsule(1, &records[1].payload);
    let wrapped = replaced(&records, 1, Record::disclosed(id, capsule));
    assert!(findings(validate_records(&doc, &wrapped))
        .iter()
        .any(|f| f.contains("a record of kind <nil>; a calibration claim cites only")));

    // Withheld with a payload is refused.
    let mut marked = records.clone();
    marked[1].withheld = true;
    assert!(first_finding(&doc, &marked).contains("is marked withheld but carries a payload"));
}

#[test]
fn close_cited_by_capsule_id() {
    for (name, state) in [
        ("pos-example-org-close-agreed-result", "AGREED"),
        ("pos-example-org-close-contested-result", "CONTESTED"),
        ("pos-example-org-close-unilateral-result", "UNILATERAL"),
    ] {
        let (doc, records) = cited_by_capsule_id(name);
        let claims = validate_records(&doc, &records).expect(name);
        let body = claims
            .iter()
            .find(|c| c.claim_type == TYPE_CLOSE)
            .and_then(|c| c.close.as_ref())
            .expect("a close claim");
        assert_eq!(body.state, state, "{name}");
    }

    // A relabelled state is still refused.
    let (doc, records) = cited_by_capsule_id("neg-close-agreed-relabelled-contested");
    assert!(first_finding(&doc, &records)
        .contains("asserted AGREED but the cited Close's counterparty links read CONTESTED"));
}

#[test]
fn close_withheld() {
    let (doc, records) = cited_by_capsule_id("pos-example-org-close-agreed-result");
    assert_eq!(records.len(), 2);
    let close_at = records
        .iter()
        .position(|r| r.payload["book_id"] == "example-org")
        .expect("the Close");
    let linker_at = records
        .iter()
        .position(|r| r.payload["book_id"] != "example-org")
        .expect("the linker");

    // A withheld Close cannot have its state recomputed.
    let withheld = replaced(
        &records,
        close_at,
        Record::withheld(records[close_at].digest.clone()),
    );
    assert_eq!(
        findings(validate_records(&doc, &withheld)),
        ["claims[1].close.close_ref names a record whose payload is withheld; its state cannot be recomputed"]
    );

    // A withheld linking record makes no link.
    let withheld = replaced(
        &records,
        linker_at,
        Record::withheld(records[linker_at].digest.clone()),
    );
    assert!(first_finding(&doc, &withheld)
        .contains("asserted AGREED but the cited Close's counterparty links read UNILATERAL"));
}

#[test]
fn duplicate_digests() {
    let (doc, records) = cited_by_capsule_id("pos-example-org-close-contested-result");
    let rebutter = records[1].clone();
    assert_eq!(rebutter.payload["book_id"], "example-org-sor");
    let withheld = Record::withheld(rebutter.digest.clone());
    let with = |extra: &Record| [records.clone(), vec![extra.clone()]].concat();

    // Agreeing entries are one record.
    validate_records(&doc, &with(&rebutter)).expect("validates");

    // A withheld entry never hides a disclosed rebuttal, in either order.
    let want = format!(
        "are both cited as {}... but disagree on its payload",
        &rebutter.digest[..12]
    );
    for order in [
        [records[0].clone(), rebutter.clone(), withheld.clone()],
        [records[0].clone(), withheld.clone(), rebutter.clone()],
    ] {
        assert!(first_finding(&doc, &order).contains(&want));
    }

    // Two different disclosed payloads are refused.
    let other = Record::disclosed(
        rebutter.digest.clone(),
        json!({"book_id": "example-org-sor"}),
    );
    assert!(first_finding(&doc, &with(&other)).contains("but disagree on its payload"));
}

/// An empty object disclosed directly is a disclosed record, never a withheld
/// one, keyed by its JSON digest.
#[test]
fn an_empty_record_is_disclosed() {
    let (doc, records) = cited_by_capsule_id("pos-example-org-calibration-result");
    let empty = replaced(
        &records,
        1,
        Record::disclosed(records[1].digest.clone(), json!({})),
    );
    assert!(first_finding(&doc, &empty)
        .contains("a record of kind <nil>; a calibration claim cites only"));
}
