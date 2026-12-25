//! The builders write record-keys/v1: only the keys the records name, once
//! each, in record order, at most 16.
#![cfg(feature = "bundle")]

use std::sync::{Arc, OnceLock};

use agent_action_capsule::bundle::{
    build_unproven_bundle_with_keys, verify_bundle_strict, KeySource, UnprovenOptions,
};
use agent_action_capsule::cosekey::{self, ThumbprintHash};
use serde_json::{json, Value};

#[path = "support/mldsa.rs"]
mod mldsa;
use mldsa::mldsa_envelope;

/// The vector's records, each signed again by a key of its own.
fn signed(count: u8) -> (Vec<Value>, Vec<cosekey::Key>) {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vectors/bundle/record-keys/vectors.json"
    );
    let vectors: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let case = vectors["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "seventeen-named-keys")
        .unwrap();
    (0..count)
        .map(|n| {
            let mut record = case["bundle"]["records"][n as usize].clone();
            let id = record["capsule_id"].as_str().unwrap().to_string();
            let (envelope, key, kid) = mldsa_envelope(-49, n + 1, ThumbprintHash::Sha256, &id);
            record["signature"] = json!(hex::encode(envelope));
            record["key_id"] = json!(hex::encode(kid));
            (record, key)
        })
        .unzip()
}

fn options(records: &[Value]) -> UnprovenOptions {
    UnprovenOptions::new(records[0]["capsule_id"].as_str().unwrap())
}

fn entries(bundle: &Value) -> Vec<cosekey::Key> {
    bundle["extensions"]["record-keys/v1"]["cose_keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| cosekey::parse(&hex::decode(e.as_str().unwrap()).unwrap()).unwrap())
        .collect()
}

#[test]
fn only_named_keys_in_record_order() {
    let (records, keys) = signed(3);
    let given = [
        keys[2].clone(),
        keys[1].clone(),
        keys[0].clone(),
        keys[0].clone(),
    ];
    let built = build_unproven_bundle_with_keys(&records[..2], &options(&records), &given).unwrap();
    assert_eq!(entries(&built), keys[..2].to_vec());
    let result = verify_bundle_strict(&built, &Default::default());
    for record in &result.records {
        assert_eq!(record.key_source, Some(KeySource::Bundle));
    }
}

#[test]
fn a_key_two_records_share_is_written_once() {
    let (mut records, keys) = signed(2);
    let id = records[1]["capsule_id"].as_str().unwrap().to_string();
    let (envelope, _, kid) = mldsa_envelope(-49, 1, ThumbprintHash::Sha256, &id);
    records[1]["signature"] = json!(hex::encode(envelope));
    records[1]["key_id"] = json!(hex::encode(kid));
    let built = build_unproven_bundle_with_keys(&records, &options(&records), &keys[..1]).unwrap();
    assert_eq!(entries(&built), keys[..1].to_vec());
}

#[test]
fn the_first_16_are_carried_and_the_rest_reported() {
    let (records, keys) = signed(17);
    let reversed: Vec<_> = keys.iter().rev().cloned().collect();
    let left = Arc::new(OnceLock::new());
    let mut options = options(&records);
    options.left_out_record_keys = Some(left.clone());
    let built = build_unproven_bundle_with_keys(&records, &options, &reversed).unwrap();
    assert_eq!(entries(&built), keys[..16].to_vec());
    let kid = records[16]["key_id"].as_str().unwrap().to_string();
    assert_eq!(left.get(), Some(&vec![kid]));
}

#[test]
fn nothing_is_reported_when_the_bundle_is_refused() {
    let (mut records, keys) = signed(17);
    let mut bad = records[16]["signature"].as_str().unwrap().to_string();
    let last = if bad.pop() == Some('0') { '1' } else { '0' };
    bad.push(last);
    records[16]["signature"] = json!(bad);
    let left = Arc::new(OnceLock::new());
    let mut options = options(&records);
    options.left_out_record_keys = Some(left.clone());
    assert!(build_unproven_bundle_with_keys(&records, &options, &keys).is_err());
    assert_eq!(left.get(), None);
}

#[test]
fn no_block_without_a_key() {
    let (records, _) = signed(1);
    let built = build_unproven_bundle_with_keys(&records, &options(&records), &[]).unwrap();
    assert!(built.get("extensions").is_none());
}
