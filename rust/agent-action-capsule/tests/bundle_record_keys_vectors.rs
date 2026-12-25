//! Every case of vectors/bundle/record-keys/ is read as it states.
#![cfg(feature = "strict")]

use agent_action_capsule::bundle::{
    verify_bundle_strict_with_keys, IgnoredKey, KeySource, StrictOptions, RECORD_KEYS_KIND,
};
use agent_action_capsule::{cosekey, envelope};
use serde_json::Value;

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn verdict(state: &Value) -> &'static str {
    match state.as_str().unwrap() {
        "verified" => envelope::AUTHORED,
        "not checked" => envelope::UNCHECKED,
        "does not verify" => envelope::INVALID,
        other => panic!("unknown state {other}"),
    }
}

#[test]
fn record_keys_vectors() {
    let corpus: Value = serde_json::from_str(include_str!(
        "../../../vectors/bundle/record-keys/vectors.json"
    ))
    .unwrap();
    let cases = corpus["cases"].as_array().unwrap();
    assert_eq!(Some(cases.len() as u64), corpus["count"].as_u64());
    assert!(!cases.is_empty());
    for case in cases {
        let id = case["id"].as_str().unwrap();
        let keys: Vec<cosekey::Key> = case["caller_keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| cosekey::parse(&unhex(k.as_str().unwrap())).unwrap())
            .collect();
        let expect = &case["expect"];
        let options = StrictOptions::default();
        let result = verify_bundle_strict_with_keys(&case["bundle"], &options, &keys);
        let want = match expect["records"].as_array() {
            Some(records) => records.clone(),
            None => vec![expect.clone()],
        };
        assert_eq!(result.records.len(), want.len(), "{id}");
        for (record, want) in result.records.iter().zip(&want) {
            assert_eq!(
                record.signature,
                verdict(&want["producer_signature"]),
                "{id}"
            );
            let source = record.key_source.map(|s| match s {
                KeySource::Caller => "caller",
                KeySource::Bundle => "bundle",
            });
            assert_eq!(source, want["key_source"].as_str(), "{id}");
        }
        let report = result.record_keys.unwrap_or_default();
        let ignored: Vec<(u64, &str)> = report
            .ignored
            .iter()
            .map(|IgnoredKey { index, reason }| (*index as u64, *reason))
            .collect();
        let stated: Vec<(u64, &str)> = expect["ignored"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| (i["index"].as_u64().unwrap(), i["reason"].as_str().unwrap()))
            .collect();
        assert_eq!(ignored, stated, "{id}");
        assert_eq!(
            Some(report.malformed_block),
            expect["malformed_block"].as_bool(),
            "{id}"
        );
        for extension in &result.base.extensions {
            if extension.kind == RECORD_KEYS_KIND {
                let want = if report.malformed_block {
                    "uninterpreted"
                } else {
                    "interpreted"
                };
                assert_eq!(extension.status, want, "{id}");
            }
        }

        let mut without = case["bundle"].clone();
        if let Some(extensions) = without.get_mut("extensions").and_then(Value::as_object_mut) {
            extensions.remove(RECORD_KEYS_KIND);
        }
        let plain = verify_bundle_strict_with_keys(&without, &options, &keys);
        for record in &plain.records {
            assert_eq!(
                record.signature,
                verdict(&case["producer_signature_without_kind"]),
                "{id}"
            );
        }
        assert!(plain.record_keys.is_none(), "{id}");

        // The block changes the signatures claim and nothing else: no other
        // claim, join, witness or signer comparison.
        let others = |claims: &[(&'static str, _)]| {
            claims
                .iter()
                .filter(|(name, _)| *name != "signatures")
                .map(|claim| format!("{claim:?}"))
                .collect::<Vec<_>>()
        };
        assert_eq!(others(&result.claims), others(&plain.claims), "{id}");
        assert_eq!(
            result.signer_matches_checkpoint, plain.signer_matches_checkpoint,
            "{id}"
        );
        assert_eq!(
            format!("{:?}", result.witnesses),
            format!("{:?}", plain.witnesses),
            "{id}"
        );
        assert_eq!(
            format!("{:?}", result.base.graph_closure),
            format!("{:?}", plain.base.graph_closure),
            "{id}"
        );
    }
}

/// A carried key counts only for the record that names it.
#[test]
fn a_carried_key_grades_only_its_own_record() {
    let corpus: Value = serde_json::from_str(include_str!(
        "../../../vectors/bundle/record-keys/vectors.json"
    ))
    .unwrap();
    let case = corpus["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "carried-key")
        .unwrap();
    let mut bundle = case["bundle"].clone();
    let mut unsigned = bundle["records"][0].clone();
    let members = unsigned.as_object_mut().unwrap();
    members.remove("signature");
    members.remove("key_id");
    bundle["records"].as_array_mut().unwrap().push(unsigned);
    let result = verify_bundle_strict_with_keys(&bundle, &StrictOptions::default(), &[]);
    let [signed, other] = result.records.as_slice() else {
        panic!("two records expected");
    };
    assert_eq!(signed.signature, envelope::AUTHORED);
    assert_eq!(signed.key_source, Some(KeySource::Bundle));
    assert_eq!(other.signature, envelope::UNCLAIMED);
    assert_eq!(other.key_source, None);
}

/// A carried key never reaches a `composed/v1` join, even one whose root
/// records name it.
#[test]
fn a_carried_key_takes_part_in_no_join() {
    let corpus: Value = serde_json::from_str(include_str!(
        "../../../vectors/pq-mldsa/same-key/vectors.json"
    ))
    .unwrap();
    let case = &corpus["cases"][0];
    let member = &case["composed"]["members"][0]["bundle"];
    let bundle = serde_json::json!({
        "bundle_kind": member["bundle_kind"],
        "bundle_version": member["bundle_version"],
        "records": member["records"],
        "extensions": {
            "composed/v1": case["composed"],
            RECORD_KEYS_KIND: {"cose_keys": case["keys"]},
        },
    });
    let mut without = bundle.clone();
    without["extensions"]
        .as_object_mut()
        .unwrap()
        .remove(RECORD_KEYS_KIND);
    let composed = |value: &Value| {
        let result = verify_bundle_strict_with_keys(value, &StrictOptions::default(), &[]);
        let block = result
            .base
            .extensions
            .iter()
            .find(|e| e.kind == "composed/v1")
            .and_then(|e| e.composed.clone())
            .expect("a composed result");
        (format!("{block:?}"), result.records)
    };
    let (with_block, records) = composed(&bundle);
    assert!(records
        .iter()
        .any(|r| r.key_source == Some(KeySource::Bundle)));
    assert_eq!(with_block, composed(&without).0);
}
