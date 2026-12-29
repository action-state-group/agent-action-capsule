// SPDX-License-Identifier: BSD-3-Clause

//! The Result-root gate, as `go/evidenceresult/root.go`: which Result a
//! verified Evidence Bundle is rooted on (`ts/docs/result-root.md`).

use std::collections::{BTreeMap, HashMap};
use std::fmt;

use agent_action_capsule::bundle::VerificationResult;
use agent_action_capsule::{disclosure, verify};
use serde_json::{Map, Value};

use crate::VERSION;

/// The `record_type` of an evidence-book record header whose statement is a
/// Result document.
pub const RECORD_TYPE_RESULT: &str = "evidence_result";

/// One implementation's member, not an AAC member: the top-level capsule
/// member through which the evidencebook library carries the record header of
/// a record its caller sealed. Such a record discloses its own `agent_input`,
/// never a header, so only the payload form applies to it.
pub const RECORD_HEADER_MEMBER: &str = "evidence_record_header";

/// The two forms a disclosed member carries a Result in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    /// The member is the Result document itself, named by its
    /// `result_version`.
    Payload,
    /// The member is an evidence-book record header of `record_type`
    /// [`RECORD_TYPE_RESULT`], and the document is its statement.
    Book,
}

impl Form {
    pub fn as_str(self) -> &'static str {
        match self {
            Form::Payload => "payload",
            Form::Book => "book",
        }
    }
}

/// One disclosed member of a record that carries a Result.
#[derive(Debug, Clone, PartialEq)]
pub struct Carrier {
    pub capsule_id: String,
    /// `agent_output` or `agent_input`.
    pub member: &'static str,
    pub form: Form,
    /// The Result as carried: the member itself in payload form, the header's
    /// statement in book form, which may be absent or not an object.
    pub document: Option<Value>,
}

/// The one Result a bundle is rooted on, as [`root_of`] establishes it.
#[derive(Debug, Clone, PartialEq)]
pub struct Root {
    pub capsule_id: String,
    pub member: &'static str,
    pub form: Form,
    /// The carried Result document. [`root_of`] does not validate it;
    /// [`crate::validate`] does.
    pub document: Value,
}

/// Why [`root_of`] refused a bundle, in the order it checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootErrorKind {
    /// The bundle is not an object with a `records` array and a `disclosures`
    /// object.
    BundleMalformed,
    /// No record carries the bundle's root id.
    RootNotSupplied,
    /// The root's record is supplied but its identity did not verify.
    RootFailedVerification,
    /// No verified member of the root carries a Result; `not_result` says what
    /// the root does carry.
    NotResult,
    /// The root carries a Result in both `agent_output` and `agent_input`;
    /// `carriers` holds both.
    BothMembers,
    /// Another verified record carries a Result too; `carriers` holds every
    /// other carrier, in bundle record order.
    SecondCarrier,
    /// The root is a book-form Result whose header's statement is not an
    /// object.
    StatementMissing,
}

impl RootErrorKind {
    pub fn as_str(self) -> &'static str {
        match self {
            RootErrorKind::BundleMalformed => "bundle_malformed",
            RootErrorKind::RootNotSupplied => "root_not_supplied",
            RootErrorKind::RootFailedVerification => "root_failed_verification",
            RootErrorKind::NotResult => "not_result",
            RootErrorKind::BothMembers => "both_members",
            RootErrorKind::SecondCarrier => "second_carrier",
            RootErrorKind::StatementMissing => "statement_missing",
        }
    }
}

/// What a root that carries no Result carries instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotResultReason {
    /// Neither member of the root is a verified disclosure, and the root
    /// carries no inline header.
    NothingDisclosed,
    /// The root's record header (`header_member`) is of another `record_type`.
    OtherRecordType,
    /// A disclosed member (`member`) is a document with a string
    /// `spec_version`.
    OtherDocument,
    /// Something is disclosed, but nothing names itself a Result.
    NoCarrier,
}

impl NotResultReason {
    pub fn as_str(self) -> &'static str {
        match self {
            NotResultReason::NothingDisclosed => "nothing_disclosed",
            NotResultReason::OtherRecordType => "other_record_type",
            NotResultReason::OtherDocument => "other_document",
            NotResultReason::NoCarrier => "no_carrier",
        }
    }
}

/// A root that carries no Result, for a caller wording its own refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotResult {
    pub reason: NotResultReason,
    /// [`RECORD_HEADER_MEMBER`] or `agent_input` (other record type).
    pub header_member: String,
    /// The header's `record_type` (other record type), empty when it has none.
    pub record_type: String,
    /// The document's member (other document).
    pub member: String,
    /// The document's `spec_version` (other document).
    pub spec_version: String,
}

impl NotResult {
    pub fn new(reason: NotResultReason) -> Self {
        NotResult {
            reason,
            header_member: String::new(),
            record_type: String::new(),
            member: String::new(),
            spec_version: String::new(),
        }
    }
}

/// [`root_of`]'s refusal. Its `Display` text is a default; callers word their
/// own from the fields.
#[derive(Debug, Clone, PartialEq)]
pub struct RootError {
    pub kind: RootErrorKind,
    /// The bundle's root id, empty when it has none.
    pub capsule_id: String,
    /// Set for [`RootErrorKind::NotResult`].
    pub not_result: Option<Box<NotResult>>,
    /// Set for `BothMembers` and `SecondCarrier`.
    pub carriers: Vec<Carrier>,
}

impl RootError {
    pub fn new(kind: RootErrorKind, capsule_id: impl Into<String>) -> Self {
        RootError {
            kind,
            capsule_id: capsule_id.into(),
            not_result: None,
            carriers: Vec::new(),
        }
    }
}

impl std::error::Error for RootError {}

impl fmt::Display for RootError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let id = &self.capsule_id;
        match self.kind {
            RootErrorKind::BundleMalformed => f.write_str(
                "bundle must contain a records array, and disclosures must be an object when present",
            ),
            RootErrorKind::RootNotSupplied => write!(f, "root record {id} not supplied"),
            RootErrorKind::RootFailedVerification => {
                write!(f, "root record {id} failed verification")
            }
            RootErrorKind::NotResult => {
                write!(f, "root {id} is not a Result v0: {}", describe(self.not_result.as_deref()))
            }
            RootErrorKind::BothMembers => write!(
                f,
                "root {id} carries a Result v0 in both agent_output and agent_input; a bundle has exactly one headline document"
            ),
            RootErrorKind::SecondCarrier => {
                let others: Vec<String> = self
                    .carriers
                    .iter()
                    .map(|c| format!("{} ({})", c.capsule_id, c.member))
                    .collect();
                write!(
                    f,
                    "bundle carries {} Result v0 documents: root {id} and {}; a bundle has exactly one headline document",
                    self.carriers.len() + 1,
                    others.join(", ")
                )
            }
            RootErrorKind::StatementMissing => write!(
                f,
                "root {id} is not a Result v0: agent_input.statement is not an object on the {RECORD_TYPE_RESULT} record header"
            ),
        }
    }
}

fn describe(not_result: Option<&NotResult>) -> String {
    let Some(n) = not_result else {
        return "no Result".to_string();
    };
    match n.reason {
        NotResultReason::NothingDisclosed => "the bundle discloses nothing for it".to_string(),
        // An empty or missing record_type reads as none.
        NotResultReason::OtherRecordType if n.record_type.is_empty() => format!(
            "{} is a book record header with no record_type, not {RECORD_TYPE_RESULT:?}",
            n.header_member
        ),
        NotResultReason::OtherRecordType => format!(
            "{} is a book record header of record_type {:?}, not {RECORD_TYPE_RESULT:?}",
            n.header_member, n.record_type
        ),
        NotResultReason::OtherDocument => {
            format!("its {} is a {} document", n.member, n.spec_version)
        }
        NotResultReason::NoCarrier => format!(
            "no disclosed member carries an {VERSION} document or an {RECORD_TYPE_RESULT} record header"
        ),
    }
}

/// The part of a verified bundle the gate reads: the record instance the
/// verifier accepted for each id whose identity verified, and each member's
/// payload only when its disclosure matched.
struct View<'a> {
    records: HashMap<&'a str, &'a Map<String, Value>>,
    order: Vec<&'a str>,
    overlay: Option<&'a Map<String, Value>>,
    status: BTreeMap<(&'a str, &'a str), &'a str>,
}

impl<'a> View<'a> {
    fn new(top: &'a Map<String, Value>, result: &'a VerificationResult) -> Self {
        let list = top
            .get("records")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let id_of = |raw: &'a Value| raw.get("capsule_id").and_then(Value::as_str);
        let mut count: HashMap<&str, usize> = HashMap::new();
        for id in list.iter().filter_map(id_of) {
            *count.entry(id).or_default() += 1;
        }
        let mut view = View {
            records: HashMap::new(),
            order: Vec::new(),
            overlay: top.get("disclosures").and_then(Value::as_object),
            status: result
                .disclosures
                .iter()
                .map(|d| {
                    (
                        (d.capsule_id.as_str(), d.member.as_str()),
                        d.status.as_str(),
                    )
                })
                .collect(),
        };
        for raw in list {
            let (Some(record), Some(id)) = (raw.as_object(), id_of(raw)) else {
                continue;
            };
            let verified = |ok: bool, computed: Option<&str>| ok && computed == Some(id);
            if view.records.contains_key(id)
                || !result
                    .capsule_results
                    .get(id)
                    .is_some_and(|r| verified(r.ok, r.capsule_id.as_deref()))
            {
                continue;
            }
            // With a duplicated id the verifier keeps the first instance that
            // verifies on its own, but holds only one result per id; check
            // this instance itself so a failed copy is never read.
            if count[id] > 1 {
                let own = verify::verify(raw, None);
                if !verified(own.ok, own.capsule_id.as_deref()) {
                    continue;
                }
            }
            view.records.insert(id, record);
            view.order.push(id);
        }
        view
    }

    fn payload(&self, id: &str, member: &str) -> Option<&'a Value> {
        if !self.records.contains_key(id)
            || self.status.get(&(id, member)) != Some(&disclosure::MATCH)
        {
            return None;
        }
        let value = self.overlay?.get(id)?.as_object()?.get(member)?;
        // A marked member is disclosed as its pair; what a reader reads is the
        // value inside, which the match has already checked.
        let marked = self
            .records
            .get(id)?
            .get("model_attestation")
            .and_then(|a| a.get("compute_attestation"))
            .and_then(|c| c.get(format!("{member}_commitment")))
            .is_some();
        if marked {
            value.get("value")
        } else {
            Some(value)
        }
    }

    fn inline_header(&self, id: &str) -> Option<&'a Value> {
        self.records.get(id)?.get(RECORD_HEADER_MEMBER)
    }

    /// Every verified member of record `id` that carries a Result,
    /// `agent_output` first.
    fn carriers(&self, id: &str) -> Vec<Carrier> {
        let inline = self.inline_header(id).is_some();
        let mut found = Vec::new();
        for member in ["agent_output", "agent_input"] {
            let Some(document) = self.payload(id, member).and_then(Value::as_object) else {
                continue;
            };
            let named =
                |key: &str, want: &str| document.get(key).and_then(Value::as_str) == Some(want);
            let carried = if named("result_version", VERSION) {
                Some((Form::Payload, self.payload(id, member).cloned()))
            } else if member == "agent_input" && !inline && named("record_type", RECORD_TYPE_RESULT)
            {
                Some((Form::Book, document.get("statement").cloned()))
            } else {
                None
            };
            if let Some((form, document)) = carried {
                found.push(Carrier {
                    capsule_id: id.to_string(),
                    member,
                    form,
                    document,
                });
            }
        }
        found
    }

    /// What a root with no carrier carries.
    fn not_result(&self, id: &str) -> NotResult {
        let text =
            |value: &Value, name: &str| value.get(name).and_then(Value::as_str).map(str::to_string);
        // Presence, not shape, makes a record inline, as in `carriers`.
        if let Some(header) = self.inline_header(id) {
            return NotResult {
                header_member: RECORD_HEADER_MEMBER.to_string(),
                record_type: text(header, "record_type").unwrap_or_default(),
                ..NotResult::new(NotResultReason::OtherRecordType)
            };
        }
        let output = self.payload(id, "agent_output");
        let input = self.payload(id, "agent_input");
        if output.is_none() && input.is_none() {
            return NotResult::new(NotResultReason::NothingDisclosed);
        }
        if let Some(record_type) = input.and_then(|v| text(v, "record_type")) {
            return NotResult {
                header_member: "agent_input".to_string(),
                record_type,
                ..NotResult::new(NotResultReason::OtherRecordType)
            };
        }
        for (member, value) in [("agent_output", output), ("agent_input", input)] {
            if let Some(spec_version) = value.and_then(|v| text(v, "spec_version")) {
                return NotResult {
                    member: member.to_string(),
                    spec_version,
                    ..NotResult::new(NotResultReason::OtherDocument)
                };
            }
        }
        NotResult::new(NotResultReason::NoCarrier)
    }
}

/// Whether the bundle's verified root discloses a member carrying a Result, in
/// either form: the descriptor's dispatch test. It holds whether or not the
/// document is well-formed and whatever else the bundle carries, so dispatch
/// reaches [`root_of`]'s precise refusal. `result` is the caller's
/// verification of the same `value`.
pub fn carries_result(value: &Value, result: &VerificationResult) -> bool {
    value.as_object().is_some_and(|top| {
        top.get("root")
            .and_then(Value::as_str)
            .is_some_and(|root| !View::new(top, result).carriers(root).is_empty())
    })
}

/// Establishes the one Result the bundle is rooted on: the root's record, the
/// member and form that carry the Result, and the document. It reads only
/// records whose identity verified and members whose disclosure matched, under
/// `result`, the caller's verification of `value`
/// (`agent_action_capsule::bundle::verify_bundle`). A second carrier, in the
/// root's other member or on any other verified record, is refused, never
/// chosen between.
pub fn root_of(value: &Value, result: &VerificationResult) -> Result<Root, RootError> {
    let malformed = || RootError::new(RootErrorKind::BundleMalformed, "");
    let top = value.as_object().ok_or_else(malformed)?;
    let records = top
        .get("records")
        .and_then(Value::as_array)
        .ok_or_else(malformed)?;
    // An absent disclosures is an empty one, as the producer writes it and the
    // verifier reads it; a present one must be an object.
    if top.get("disclosures").is_some_and(|d| !d.is_object()) {
        return Err(malformed());
    }
    let rooted = top.get("root").and_then(Value::as_str);
    let id = rooted.unwrap_or_default();
    let view = View::new(top, result);
    if !view.records.contains_key(id) {
        let supplied = rooted.is_some()
            && records
                .iter()
                .any(|r| r.get("capsule_id").and_then(Value::as_str) == rooted);
        let kind = if supplied {
            RootErrorKind::RootFailedVerification
        } else {
            RootErrorKind::RootNotSupplied
        };
        return Err(RootError::new(kind, id));
    }
    let mut found = view.carriers(id);
    match found.len() {
        0 => {
            return Err(RootError {
                not_result: Some(Box::new(view.not_result(id))),
                ..RootError::new(RootErrorKind::NotResult, id)
            })
        }
        1 => {}
        _ => {
            return Err(RootError {
                carriers: found,
                ..RootError::new(RootErrorKind::BothMembers, id)
            })
        }
    }
    let others: Vec<Carrier> = view
        .order
        .iter()
        .filter(|other| **other != id)
        .flat_map(|other| view.carriers(other))
        .collect();
    if !others.is_empty() {
        return Err(RootError {
            carriers: others,
            ..RootError::new(RootErrorKind::SecondCarrier, id)
        });
    }
    let carrier = found.remove(0);
    match carrier.document {
        Some(document) if document.is_object() => Ok(Root {
            capsule_id: id.to_string(),
            member: carrier.member,
            form: carrier.form,
            document,
        }),
        _ => Err(RootError::new(RootErrorKind::StatementMissing, id)),
    }
}
