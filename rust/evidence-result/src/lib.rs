// SPDX-License-Identifier: BSD-3-Clause

//! Evidence Result v0 (`spec/evidence-result-v0.md`): the Rust sibling of the
//! Go gate `go/evidenceresult`, checked against the same vectors
//! (`vectors/evidence-result/`).
//!
//! [`validate`] runs what the Python reference,
//! `schemas/check_evidence_result_examples.py`, runs over the same document:
//! the companion JSON Schema, then the cross-element rules the schema cannot
//! express (sections 3, 4, 4.1 to 4.3 and 7.1), and returns the claims as a
//! consumer reads them. A producer builds a document with [`document`].
//!
//! With the `root` feature, [`root_of`] finds the Result a verified Evidence
//! Bundle is rooted on.
//!
//! Decode with [`decode`], not `serde_json`'s own decoder: see
//! [`agent_action_capsule::verify::decode_capsule_json`].

mod dates;
pub mod document;
#[cfg(feature = "root")]
mod root;
mod rules;

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::sync::OnceLock;

use agent_action_capsule::verify::decode_capsule_json;
use serde_json::{Map, Value};

pub use num_bigint::BigUint;
#[cfg(feature = "root")]
pub use root::{
    carries_result, root_of, Carrier, Form, NotResult, NotResultReason, Root, RootError,
    RootErrorKind, RECORD_HEADER_MEMBER, RECORD_TYPE_RESULT,
};

/// The document's `result_version`.
pub const VERSION: &str = "evidence-result-v0";
/// The schema's `$id`.
pub const SCHEMA_ID: &str = "https://agentactioncapsule.org/schemas/evidence-result-v0.json";

/// The claim types of section 4.1. An absent type is a requirement claim.
pub const TYPE_REQUIREMENT: &str = "requirement";
pub const TYPE_RECONCILE: &str = "reconcile";
pub const TYPE_CLOSE: &str = "close";
pub const TYPE_CALIBRATION: &str = "calibration";

/// `schemas/evidence-result-v0.json` of the repository, copied because a
/// published crate cannot reach outside its directory; a test holds the copy
/// byte-equal to it.
const SCHEMA: &str = include_str!("../evidence-result-v0.json");

/// Arrays and objects may nest this deep, as the strict decoder accepts.
const MAX_DEPTH: usize = 128;

/// The embedded schema's text.
pub fn schema() -> &'static str {
    SCHEMA
}

/// Formats are annotations, as in the Python reference (draft 2020-12's
/// default): `generated_at` is held to RFC 3339 by the applicability rule,
/// when a claim is dated, not by the schema. Patterns are read as ECMA-262's.
fn compile(schema: &Value) -> Result<jsonschema::Validator, String> {
    jsonschema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .should_validate_formats(false)
        .build(schema)
        .map_err(|e| e.to_string())
}

fn compiled_schema() -> &'static jsonschema::Validator {
    static COMPILED: OnceLock<jsonschema::Validator> = OnceLock::new();
    COMPILED.get_or_init(|| {
        let schema = serde_json::from_str(SCHEMA).expect("the embedded schema is JSON");
        compile(&schema).expect("the embedded schema compiles")
    })
}

/// Why bytes are not a Result document or its records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodeError(String);

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for DecodeError {}

/// Reads one Result document from its JSON text: one JSON object, its numbers
/// keeping their source text, refusing invalid UTF-8, unpaired surrogate
/// escapes, trailing data and nesting deeper than 128.
pub fn decode(raw: &[u8]) -> Result<Value, DecodeError> {
    let value = decode_capsule_json(raw)
        .map_err(|e| DecodeError(format!("result is not one JSON text: {e}")))?;
    if !value.is_object() {
        return Err(DecodeError("result must be a JSON object".into()));
    }
    Ok(value)
}

/// Reads the record headers a Result's close claims cite (the
/// `.records.json` sidecar of `vectors/evidence-result/`, or the records a
/// bundle carries): one JSON array of objects, decoded as [`decode`] does.
pub fn decode_records(raw: &[u8]) -> Result<Vec<Value>, DecodeError> {
    let value = decode_capsule_json(raw)
        .map_err(|e| DecodeError(format!("records are not one JSON text: {e}")))?;
    let Value::Array(records) = value else {
        return Err(DecodeError("records must be a JSON array".into()));
    };
    if let Some(i) = records.iter().position(|record| !record.is_object()) {
        return Err(DecodeError(format!("records[{i}] must be a JSON object")));
    }
    Ok(records)
}

/// A refused Result: every finding, so a producer fixes the document once.
/// Schema findings come alone, since the cross-element rules read a
/// schema-valid document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    /// True when the schema refused the document.
    pub schema: bool,
    pub findings: Vec<String>,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.schema {
            write!(f, "the Result does not satisfy {VERSION}: ")?;
        } else {
            f.write_str("the Result does not cross-check: ")?;
        }
        f.write_str(&self.findings.join("; "))
    }
}

impl std::error::Error for Error {}

/// One claim as the gate read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedClaim {
    pub index: usize,
    pub id: String,
    /// [`TYPE_REQUIREMENT`] when the document omits it.
    pub claim_type: String,
    pub contract_ref: String,
    pub requirement_ref: String,
    pub sufficiency: String,
    pub verdict: String,
    /// The claim's `applies_from`, or empty.
    pub applies_from: String,
    /// False for a later claim (section 4.3): its verdict is readiness, and
    /// it is in no bucket and no coverage count.
    pub in_force: bool,
    /// The requirement's copied out_of_scope switch (section 4.2): the fourth
    /// bucket is present exactly when a claim carries it.
    pub out_of_scope_allowed: bool,
    /// The claim's reason token, or empty (section 4.4): the producer's
    /// statement, display-only. No rule in this crate reads it.
    pub reason: String,
    /// `subject_bundle.digest`, or empty (section 4.5). Display-only: no rule
    /// in this crate reads it, and a Result checks without the Bundle.
    pub subject_bundle: String,
    /// `evidence[].digest` in order.
    pub evidence: Vec<String>,
    /// `presentation.evidence[].digest` when the carrier is a disclosure.
    pub carrier_evidence: Vec<String>,
    /// When `claim_type` is [`TYPE_CLOSE`].
    pub close: Option<Close>,
    /// When `claim_type` is [`TYPE_RECONCILE`].
    pub reconcile: Option<Reconcile>,
}

/// A close claim's body. `state` has been recomputed from the records' links
/// and equals the stated `close_state`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Close {
    pub state: String,
    /// `close_ref.digest`.
    pub close_ref: String,
    pub peer: String,
    /// `peer_close_ref.digest`, or empty.
    pub peer_ref: String,
    pub period_start: String,
    pub period_end: String,
}

/// A reconcile claim's body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reconcile {
    pub peer: String,
    pub tallies: BTreeMap<String, BigUint>,
    pub period_start: String,
    pub period_end: String,
}

/// One record a Result's close or calibration claims may cite, as the bundle
/// the Result is verified against discloses it (section 4.1). The caller
/// resolves the identity and the disclosure, which it can prove; the gate
/// applies the rules to what the caller resolved.
#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    /// The digest the Result cites the record by: the JSON digest of a record
    /// the bundle carries directly, a Capsule's Capsule ID, or, for an
    /// evidence-book record of a published Capsule, the carried Capsule's
    /// Capsule ID.
    pub digest: String,
    /// What the record discloses: the record itself when the bundle carries it
    /// directly, a Capsule's disclosed `agent_input`, or the carried
    /// Capsule's disclosed `agent_input`. Pass the disclosed value as it is,
    /// never the Capsule around it, and only after the disclosure verified
    /// against its commitment. A value that is not an object is a disclosed
    /// record of no kind and no header.
    pub payload: Value,
    /// A record present in the bundle whose payload is withheld. Section 4.1
    /// checks it only for its presence: it is no calibration summary and no
    /// human rating; a withheld Close cannot have its state recomputed; and a
    /// withheld record makes no link. `payload` is null when this is set.
    pub withheld: bool,
}

impl Record {
    pub fn disclosed(digest: impl Into<String>, payload: Value) -> Self {
        Record {
            digest: digest.into(),
            payload,
            withheld: false,
        }
    }

    pub fn withheld(digest: impl Into<String>) -> Self {
        Record {
            digest: digest.into(),
            payload: Value::Null,
            withheld: true,
        }
    }
}

/// The whole gate. It validates `doc` (as [`decode`] returns it) against the
/// schema, then runs the cross-element rules: claim ids are unique; every
/// in-force claim sits in the bucket of its verdict and a later one in none;
/// the claims of one requirement agree on `out_of_scope_allowed` and
/// `applies_from`; the coverage counts and `not_yet_in_force` recompute from
/// the claims; every reconcile claim's sufficiency is the one its tallies
/// give; `requirements_covered` lists every claimed requirement and no
/// more unclaimed ones than `excluded_not_applicable`; a `coverage_report`'s
/// rows and summary recompute; every close claim's state is recomputed from
/// the inbound links of the records it cites; and every calibration claim
/// cites exactly one `calibration-summary/v1` record and otherwise only
/// `human-rating/v1` records.
///
/// `records` are the cited records as a bundle carries them directly, each
/// keyed by its JSON digest; a close or calibration claim citing a record not
/// among them is refused, never skipped. A Result whose claims cite records by
/// another digest, such as a Capsule ID, is checked with [`validate_records`].
pub fn validate(doc: &Value, records: &[Value]) -> Result<Vec<CheckedClaim>, Error> {
    check(doc, || rules::direct_records(records))
}

/// [`validate`] over records keyed by the digest the Result cites them by,
/// each with the payload it discloses or marked withheld ([`Record`], section
/// 4.1). Two entries for one digest that disagree are refused.
pub fn validate_records(doc: &Value, records: &[Record]) -> Result<Vec<CheckedClaim>, Error> {
    check(doc, || (records.to_vec(), Vec::new()))
}

/// `records` is called only when a close or calibration claim needs the cited
/// records, so a Result without one never digests them.
fn check(
    doc: &Value,
    records: impl FnOnce() -> (Vec<Record>, Vec<String>),
) -> Result<Vec<CheckedClaim>, Error> {
    let findings = schema_findings(doc);
    if !findings.is_empty() {
        return Err(Error {
            schema: true,
            findings,
        });
    }
    // The schema requires an object.
    let empty = Map::new();
    let doc = doc.as_object().unwrap_or(&empty);
    let (mut claims, mut findings) = rules::read_claims(doc);
    findings.extend(rules::revision_findings(doc, &mut claims));
    findings.extend(rules::coverage_findings(doc));
    findings.extend(rules::reconcile_findings(&claims));
    if claims
        .iter()
        .any(|c| c.claim_type == TYPE_CLOSE || c.claim_type == TYPE_CALIBRATION)
    {
        let (supplied, record_findings) = records();
        let (index, index_findings) = rules::index_records(&supplied);
        findings.extend(record_findings);
        findings.extend(index_findings);
        findings.extend(rules::close_findings(doc, &claims, &index));
        findings.extend(rules::calibration_findings(&claims, &index));
    }
    if findings.is_empty() {
        Ok(claims)
    } else {
        Err(Error {
            schema: false,
            findings,
        })
    }
}

/// Whether arrays and objects nest more than [`MAX_DEPTH`] deep; iterative, so
/// a caller-built value cannot overflow the stack here.
fn too_deep(value: &Value) -> bool {
    let mut stack = vec![(value, 1)];
    while let Some((value, depth)) = stack.pop() {
        let children: Box<dyn Iterator<Item = &Value>> = match value {
            Value::Array(items) => Box::new(items.iter()),
            Value::Object(members) => Box::new(members.values()),
            _ => continue,
        };
        if depth > MAX_DEPTH {
            return true;
        }
        stack.extend(children.map(|child| (child, depth + 1)));
    }
    false
}

/// One line per failing keyword, at its instance location; empty when the
/// schema accepts the document.
fn schema_findings(doc: &Value) -> Vec<String> {
    if too_deep(doc) {
        return vec![format!(
            "at /: value is nested more than {MAX_DEPTH} levels deep"
        )];
    }
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for error in compiled_schema().iter_errors(doc) {
        let mut location = error.instance_path().to_string();
        if location.is_empty() {
            location.push('/');
        }
        let line = format!("at {location}: {error}");
        if seen.insert(line.clone()) {
            out.push(line);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // Schema patterns are ECMA-262's: \s is Unicode whitespace, and $ matches
    // only at the end of the text.
    #[test]
    fn patterns_read_as_ecma_262() {
        let validator = compile(&json!({"type": "string", "pattern": r"^[^@\s]+@\S+$"}))
            .expect("the pattern compiles");
        assert!(validator.is_valid(&json!("a@b")));
        assert!(!validator.is_valid(&json!("a\u{3000}x@b")));
        assert!(!validator.is_valid(&json!("a@b\u{feff}")));
        assert!(!validator.is_valid(&json!("a@b\n")));
        // U+0085 is Unicode White_Space but not ECMA-262 \s.
        assert!(validator.is_valid(&json!("a\u{85}@b")));
    }
}
