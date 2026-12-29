//! Disclosure Envelope (companion profile `draft-mih-agent-disclosure-envelope-00`):
//! the four finding codes, the producer-side builder, the verifier, and the
//! plain disclosure policy file's entry point.
//!
//! A port of Go's `disclosure` package (`Build`, `Verify`, `BuildFromPolicy`)
//! and the Python and TypeScript siblings; the shared vectors are
//! `vectors/disclosure-envelope/` and `vectors/disclosure-policy/`. The
//! policy file is non-normative tooling: it adds no member or vocabulary to
//! the profile, only chooses among its disclosure-eligible members, and a
//! recipient id is a label the producer chooses, not an identity.

use crate::canonical::json_digest;
use crate::json;
use crate::verify::{self, is_hex64, VerificationResult};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashSet};
use std::fmt;

pub const MATCH: &str = "disclosure_match";
pub const MISMATCH: &str = "disclosure_mismatch";
/// A member under a commitment mark this reader does not know: not compared.
pub const UNCHECKED: &str = "disclosure_unchecked";
/// The mark of a digest taken over a `{"salt", "value"}` pair (registry section 10).
pub const COMMITMENT_SALTED_PAIR: &str = "salted-pair/1";
pub const INELIGIBLE: &str = "disclosure_ineligible_field";
pub const NO_COMMITTED_DIGEST: &str = "disclosure_no_committed_digest";

/// The companion Disclosure Envelope registry table: member name -> dotted
/// path below the Capsule root (mirrors Go's `registries.DisclosureEligibleFields`).
pub fn disclosure_eligible_field(member: &str) -> Option<&'static str> {
    match member {
        "agent_input" => Some("model_attestation.compute_attestation.agent_input_digest"),
        "agent_output" => Some("model_attestation.compute_attestation.agent_output_digest"),
        _ => None,
    }
}

/// All eligible member names, in the fixed emission order the siblings use
/// (Go ranges a Go map, which is unordered, but its two entries have no
/// mutual ordering requirement in the shared vectors; this crate fixes an
/// order for determinism).
pub const ELIGIBLE_MEMBERS: [&str; 2] = ["agent_input", "agent_output"];

/// Policy file refusal code: the text is not a valid policy file (a repeated
/// object name is refused with it).
pub const POLICY_MALFORMED: &str = "policy_malformed";
/// Policy refusal code: no recipient was named.
pub const POLICY_RECIPIENT_REQUIRED: &str = "policy_recipient_required";
/// Policy refusal code: the recipient is not named exactly by the policy.
pub const POLICY_UNKNOWN_RECIPIENT: &str = "policy_unknown_recipient";
/// Policy refusal code: the recipient is allowed a member the record lacks.
pub const POLICY_MEMBER_NOT_IN_RECORD: &str = "policy_member_not_in_record";
/// The only policy file format version.
pub const POLICY_FORMAT_VERSION: &str = "1";

/// A refusal: a stable `code` and the detail after it. `Display` is
/// `code: detail`, the message the other languages raise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisclosureError {
    pub code: &'static str,
    pub detail: String,
}

impl fmt::Display for DisclosureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}

impl std::error::Error for DisclosureError {}

fn refuse(code: &'static str, detail: impl Into<String>) -> DisclosureError {
    DisclosureError {
        code,
        detail: detail.into(),
    }
}

/// One DE-1 through DE-3 result for a disclosed member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub member: String,
    pub code: &'static str,
}

/// Class-1 and disclosure results, independent of each other.
#[derive(Debug, Clone, Default)]
pub struct EnvelopeResult {
    pub capsule_result: VerificationResult,
    pub disclosure_findings: Vec<Finding>,
}

impl EnvelopeResult {
    /// The number of members presented for disclosure.
    pub fn disclosures_checked(&self) -> usize {
        self.disclosure_findings.len()
    }

    /// The number whose recomputed digest matched.
    pub fn disclosures_matched(&self) -> usize {
        self.disclosure_findings
            .iter()
            .filter(|f| f.code == MATCH)
            .count()
    }

    /// True only when Class 1 passes and every presented disclosure matches.
    pub fn ok(&self) -> bool {
        self.capsule_result.ok && self.disclosure_findings.iter().all(|f| f.code == MATCH)
    }
}

/// The string at `path` (dotted, below the Capsule root), if every step is an
/// object and the last is a string. Walks iteratively.
fn committed_digest<'a>(capsule: &'a Value, path: &str) -> Option<&'a str> {
    let mut current = capsule;
    for part in path.split('.') {
        current = current.as_object()?.get(part)?;
    }
    current.as_str()
}

/// What a commitment mark refuses before any digest is computed.
pub(crate) fn commitment_finding(
    capsule: &Map<String, Value>,
    member: &str,
    preimage: &Value,
) -> Option<&'static str> {
    let mark = capsule
        .get("model_attestation")?
        .get("compute_attestation")?
        .get(format!("{member}_commitment"))?;
    if mark.as_str() != Some(COMMITMENT_SALTED_PAIR) {
        return Some(UNCHECKED);
    }
    let pair = preimage.as_object().is_some_and(|pair| {
        pair.len() == 2
            && pair.contains_key("value")
            && pair
                .get("salt")
                .and_then(Value::as_str)
                .is_some_and(|salt| {
                    salt.len() >= 32
                        && salt.len() % 2 == 0
                        && salt.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                })
    });
    (!pair).then_some(MISMATCH)
}

/// DE-1 through DE-3 for one member: `MATCH`, or the refusal code.
fn classify(capsule: &Value, member: &str, preimage: &Value) -> &'static str {
    let Some(path) = disclosure_eligible_field(member) else {
        return INELIGIBLE;
    };
    let Some(stored) = committed_digest(capsule, path).filter(|s| is_hex64(s)) else {
        return NO_COMMITTED_DIGEST;
    };
    if let Some(refused) = capsule
        .as_object()
        .and_then(|capsule| commitment_finding(capsule, member, preimage))
    {
        return refused;
    }
    match json_digest(preimage) {
        Ok(computed) if computed == stored => MATCH,
        _ => MISMATCH,
    }
}

fn sorted_members(map: &Map<String, Value>) -> Vec<&String> {
    let mut members: Vec<&String> = map.keys().collect();
    members.sort();
    members
}

/// Class-1 verification over `envelope["capsule"]` and DE-1 through DE-3 over
/// `envelope["disclosures"]`, members in sorted order. Never panics for
/// malformed input; an envelope without a `capsule` member fails Class 1 as
/// `not_an_object` and is never read as its own Capsule.
pub fn verify_envelope(envelope: &Value) -> EnvelopeResult {
    let Some(top) = envelope.as_object() else {
        return EnvelopeResult {
            capsule_result: verify::verify(envelope, None),
            disclosure_findings: Vec::new(),
        };
    };
    let capsule = top.get("capsule").unwrap_or(&Value::Null);
    let mut result = EnvelopeResult {
        capsule_result: verify::verify(capsule, None),
        disclosure_findings: Vec::new(),
    };
    let Some(disclosures) = top.get("disclosures").and_then(Value::as_object) else {
        return result;
    };
    for member in sorted_members(disclosures) {
        result.disclosure_findings.push(Finding {
            member: member.clone(),
            code: classify(capsule, member, &disclosures[member]),
        });
    }
    result
}

/// The deepest preimage whose envelope still nests at most 128 levels (the
/// capsule draft's Conventions limit on a JSON text a producer emits): the
/// envelope object and `disclosures` add two levels around it.
const MAX_PREIMAGE_DEPTH: usize = json::MAX_DEPTH - 2;
/// The deepest Capsule: the envelope object adds one level around it.
const MAX_CAPSULE_DEPTH: usize = json::MAX_DEPTH - 1;

/// DE-1 through DE-3 for one member as `build` runs them, then the nesting
/// the envelope text would have: `MATCH`, or the refusal code. A preimage the
/// envelope's text could not carry within 128 levels is refused as `MISMATCH`,
/// like one that cannot be digested.
fn classify_for_build(capsule: &Value, member: &str, preimage: &Value) -> &'static str {
    match classify(capsule, member, preimage) {
        MATCH if json::exceeds_depth(preimage, MAX_PREIMAGE_DEPTH) => MISMATCH,
        code => code,
    }
}

/// The first refusal for `members` (sorted) over `capsule`, or `None`.
fn first_refusal<'a>(
    capsule: &Value,
    members: impl Iterator<Item = (&'a String, &'a Value)>,
) -> Option<DisclosureError> {
    for (member, preimage) in members {
        let code = classify_for_build(capsule, member, preimage);
        if code != MATCH {
            return Some(refuse(code, member.clone()));
        }
    }
    // The Capsule's own nesting is checked once, after every member.
    json::exceeds_depth(capsule, MAX_CAPSULE_DEPTH).then(|| refuse(MISMATCH, "capsule"))
}

/// Builds a Disclosure Envelope from a Capsule and disclosed member
/// preimages. Refuses a DE-1-ineligible member, a DE-2 missing commitment and
/// a DE-3 digest mismatch with the verifier's codes, for the first failing
/// member in sorted order. The envelope's own JSON text nests at most 128
/// levels, and the envelope adds two levels around a preimage and one around
/// the Capsule, so a preimage nested past 126 levels, or a Capsule past 127,
/// is refused as `disclosure_mismatch` (for the Capsule with the detail
/// `capsule`): no envelope is built that a strict reader of its text would
/// refuse. It reads no store, ledger or producer package, and takes both
/// arguments by value so nothing deeper than the decoder accepts is ever
/// copied. Every refusal drops the arguments iteratively, so a caller-built
/// value nested deeper than the stack allows returns `Err` instead of
/// overflowing the stack inside this call.
pub fn build(capsule: Value, disclosures: Map<String, Value>) -> Result<Value, DisclosureError> {
    let members = sorted_members(&disclosures);
    let refusal = first_refusal(&capsule, members.into_iter().map(|m| (m, &disclosures[m])));
    match refusal {
        None => Ok(envelope(capsule, disclosures)),
        Some(err) => {
            json::drop_iteratively(capsule);
            json::drop_iteratively(Value::Object(disclosures));
            Err(err)
        }
    }
}

fn envelope(capsule: Value, disclosures: Map<String, Value>) -> Value {
    let mut top = Map::new();
    top.insert("capsule".to_string(), capsule);
    top.insert("disclosures".to_string(), Value::Object(disclosures));
    Value::Object(top)
}

fn malformed(detail: impl Into<String>) -> DisclosureError {
    refuse(POLICY_MALFORMED, detail)
}

/// Validates a policy file's text and returns each recipient's member list
/// (in the policy's own order), recipients sorted. A byte order mark, a lone
/// surrogate, a repeated object name, nesting past 128 levels, an unknown
/// key, an unsupported `format_version`, an empty recipient id, and a
/// repeated or non-eligible member name each refuse the whole policy, so a
/// policy is never read partially.
pub fn parse_policy(policy_text: &str) -> Result<BTreeMap<String, Vec<String>>, DisclosureError> {
    let value =
        json::decode_no_duplicates(policy_text.as_bytes()).map_err(|e| malformed(e.to_string()))?;
    let top = value.as_object().filter(|t| {
        t.len() == 2 && t.contains_key("format_version") && t.contains_key("recipients")
    });
    let Some(top) = top else {
        return Err(malformed(
            "the policy must be an object with exactly format_version and recipients",
        ));
    };
    if top["format_version"].as_str() != Some(POLICY_FORMAT_VERSION) {
        return Err(malformed("unsupported format_version"));
    }
    let recipients = match top["recipients"].as_object() {
        Some(r) if !r.is_empty() => r,
        _ => return Err(malformed("recipients must be a non-empty object")),
    };
    let mut result = BTreeMap::new();
    // Sorted, so the first refusal is the same in every language.
    for recipient in sorted_members(recipients) {
        if recipient.is_empty() {
            return Err(malformed("a recipient id must not be empty"));
        }
        let entry = recipients[recipient]
            .as_object()
            .filter(|e| e.len() == 1 && e.contains_key("disclose"));
        let Some(entry) = entry else {
            return Err(malformed(format!(
                "recipient {recipient:?} must be an object with exactly disclose"
            )));
        };
        let not_a_list = || {
            malformed(format!(
                "disclose for {recipient:?} must be a list of member names"
            ))
        };
        let list = entry["disclose"].as_array().ok_or_else(not_a_list)?;
        let mut members: Vec<String> = Vec::with_capacity(list.len());
        let mut seen: HashSet<&str> = HashSet::with_capacity(list.len());
        for item in list {
            let member = item.as_str().ok_or_else(not_a_list)?;
            if !seen.insert(member) {
                return Err(malformed(format!(
                    "disclose for {recipient:?} repeats a member"
                )));
            }
            members.push(member.to_string());
        }
        if let Some(member) = members
            .iter()
            .find(|m| disclosure_eligible_field(m).is_none())
        {
            return Err(refuse(INELIGIBLE, member.clone()));
        }
        result.insert(recipient.clone(), members);
    }
    Ok(result)
}

/// Builds the one Disclosure Envelope the policy allows `recipient`.
/// `record` maps a member name to the preimage the producer holds; only the
/// members the policy lists for `recipient` are copied from it (default
/// deny). Refused, with no envelope, when the policy is malformed or
/// ambiguous, `recipient` is empty or not named exactly, or a listed member is
/// missing from `record` (never a quiet drop: the recipient would get less
/// than the policy promises). DE-1 through DE-3 then run on the selected
/// members, so the first refusal is the same as in the other languages: the
/// whole policy, then every member's presence in the record (sorted), then
/// each member's commitment and digest (sorted). A preimage is copied only
/// after its digest matched, which bounds its nesting. The nesting limits and
/// the iterative drop of the owned Capsule on a refusal are `build`'s.
pub fn build_from_policy(
    capsule: Value,
    record: &Map<String, Value>,
    policy_text: &str,
    recipient: &str,
) -> Result<Value, DisclosureError> {
    match select_for_policy(&capsule, record, policy_text, recipient) {
        Ok(selected) => Ok(envelope(capsule, selected)),
        Err(err) => {
            // The record is the caller's; only the owned Capsule is dropped here.
            json::drop_iteratively(capsule);
            Err(err)
        }
    }
}

/// Every check `build_from_policy` makes; the members to copy, or the first refusal.
fn select_for_policy(
    capsule: &Value,
    record: &Map<String, Value>,
    policy_text: &str,
    recipient: &str,
) -> Result<Map<String, Value>, DisclosureError> {
    let policy = parse_policy(policy_text)?;
    if recipient.is_empty() {
        return Err(refuse(POLICY_RECIPIENT_REQUIRED, "name one recipient"));
    }
    let Some(listed) = policy.get(recipient) else {
        return Err(refuse(POLICY_UNKNOWN_RECIPIENT, recipient));
    };
    let mut members = listed.clone();
    members.sort();
    for member in &members {
        if !record.contains_key(member) {
            return Err(refuse(POLICY_MEMBER_NOT_IN_RECORD, member.clone()));
        }
    }
    let held = members.iter().map(|m| (m, &record[m]));
    if let Some(err) = first_refusal(capsule, held) {
        return Err(err);
    }
    Ok(members
        .into_iter()
        .map(|m| {
            let value = record[&m].clone();
            (m, value)
        })
        .collect())
}
