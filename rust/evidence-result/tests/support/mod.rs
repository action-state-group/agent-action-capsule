// SPDX-License-Identifier: BSD-3-Clause

//! The shared vectors, `vectors/evidence-result/`.

#![allow(dead_code)]

use std::path::PathBuf;

use evidence_result::{decode, decode_records, Error};
use serde_json::Value;

pub fn repository(path: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(path)
}

pub fn vectors() -> PathBuf {
    repository("vectors/evidence-result")
}

pub fn read(name: &str) -> Vec<u8> {
    let path = vectors().join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// A case's document and its `.records.json` sidecar, empty when it has none.
pub fn load(name: &str) -> (Value, Vec<Value>) {
    let doc = decode(&read(&format!("{name}.json"))).expect(name);
    let sidecar = vectors().join(format!("{name}.records.json"));
    let records = if sidecar.exists() {
        decode_records(&std::fs::read(sidecar).expect(name)).expect(name)
    } else {
        Vec::new()
    };
    (doc, records)
}

/// The findings of a refusal by the cross-element rules.
pub fn findings<T: std::fmt::Debug>(result: Result<T, Error>) -> Vec<String> {
    let refused = result.expect_err("want a refusal");
    assert!(!refused.schema, "{refused}");
    refused.findings
}
