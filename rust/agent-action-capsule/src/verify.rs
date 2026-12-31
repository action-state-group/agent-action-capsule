//! Class 1 verifier (§6). Port of `go/verify`.
//!
//! A verifier validates a Capsule from its own bytes without trusting the
//! producer. It returns a structured result and never panics (§6). `ok` gates
//! trust in every other reported field; findings are reported in a fixed
//! order. Unknown registry values are informational, never a rejection (§4,
//! §12).
//!
//! This is the Class 1 surface only. COSE_Sign1 signatures over the record,
//! registration and Receipt inclusion proofs belong to the SCITT/COSE
//! substrate (§6); the Producer Envelope is [`crate::envelope`].

use crate::canonical::{
    compute_capsule_id, float_paths_limited, unsafe_int_paths_limited, CanonicalError,
};
use crate::references::{
    declared_retention, digest_form_error, is_reference_digest, reference_findings,
};
use crate::registries::{Registries, DOMAIN_VALUES, PROVENANCE_VALUES};
use serde_json::{Map, Value};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};

/// True if `s` is 64 lowercase hexadecimal characters.
pub fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn is_hex64_value(v: Option<&Value>) -> bool {
    matches!(v, Some(Value::String(s)) if is_hex64(s))
}

/// At most this many `float_in_digest_field` (and, separately,
/// `unsafe_integer_in_digest_field`) findings are reported. The verdict needs
/// only one.
const MAX_PATH_FINDINGS: usize = 64;

/// A number finding quotes at most this many characters of its path, then
/// `...`.
const MAX_PATH_CHARS: usize = 256;

const REQUIRED_FIELDS: [&str; 8] = [
    "spec_version",
    "format_version",
    "capsule_id",
    "action_id",
    "action_type",
    "operator",
    "developer",
    "timestamp",
];

fn never_dispatch_verdict_class(v: &str) -> bool {
    matches!(
        v,
        "blocked"
            | "hitl_dispatched"
            | "denied"
            | "engine_failure"
            | "deferred"
            | "needs_decision"
            | "expired"
            | "escalated"
            | "resolved"
    )
}

fn valid_approver(v: &str) -> bool {
    matches!(v, "human" | "policy" | "counterparty")
}

fn effect_mode_rank(v: &str) -> Option<i32> {
    match v {
        "not_applicable" | "dispatched_unconfirmed" => Some(0),
        "confirmed" => Some(1),
        _ => None,
    }
}

fn attestation_rank(v: &str) -> Option<i32> {
    match v {
        "self_attested" => Some(0),
        "anchored" => Some(1),
        _ => None,
    }
}

fn ledger_mode_rank(v: &str) -> Option<i32> {
    match v {
        "standalone" => Some(0),
        "chained" => Some(1),
        "anchored" => Some(2),
        _ => None,
    }
}

fn cross_party_rung_rank(v: &str) -> Option<i32> {
    match v {
        "unilateral_fallback" => Some(0),
        "acknowledged_receipt" => Some(1),
        "full_bilateral" => Some(2),
        _ => None,
    }
}

/// The closed enum for `provenance_mode.mode` (§5.3(bis)).
fn provenance_mode_valid(v: &str) -> bool {
    matches!(v, "contemporaneous" | "backfilled")
}

/// The closed enum for `provenance_mode.time_rung` (§5.3(bis)).
fn time_rung_valid(v: &str) -> bool {
    matches!(v, "self_attested" | "witnessed")
}

/// REQUIRED companions of `provenance_mode.mode = "backfilled"` (§5.3(bis)).
const PROVENANCE_MODE_BACKFILLED_FIELDS: [&str; 4] = [
    "source_ref",
    "source_asserted_at",
    "import_batch",
    "imported_at",
];

/// `(registry, block, member)` in check-8 emission order.
const REGISTRY_FIELDS: [(&str, &str, &str); 6] = [
    ("verdict_class", "disposition", "verdict_class"),
    ("disposition.decision", "disposition", "decision"),
    ("effect.type", "effect", "type"),
    ("irreversibility_class", "effect", "irreversibility_class"),
    ("effect_attestation", "effect", "effect_attestation"),
    ("chain.relation", "chain", "relation"),
];

/// One structured verification finding. `check` is `None` for a finding
/// outside the numbered §6 checks. Severity `"error"` gates `ok`;
/// `"warning"` and `"info"` do not. `detail` can repeat text from the record as
/// it is, control characters included: escape them before you print it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub code: String,
    pub detail: String,
    pub severity: String,
    pub check: Option<i32>,
}

/// String-typed block members, in check-1 emission order. A value of any
/// other JSON type (a number, a boolean, null, a list, an object) fails check 1
/// ("REQUIRED fields present and typed", §6). The never-reject rule for
/// unregistered values (§4, §12) covers well-typed strings only: a list where a
/// string belongs is a type error, not an unknown value. The top-level
/// `epoch_id` and `decision_id` are checked the same way, just before these.
/// `disposition.authority` is not here: §5.4 types it only as "an opaque
/// reference", not as a string.
const STRING_MEMBERS: [(&str, &str); 19] = [
    ("disposition", "decision"),
    ("disposition", "verdict_class"),
    ("disposition", "reason_digest"),
    ("effect", "status"),
    ("effect", "type"),
    ("effect", "irreversibility_class"),
    ("effect", "effect_attestation"),
    ("effect", "external_ref"),
    ("effect", "request_digest"),
    ("effect", "response_digest"),
    ("chain", "relation"),
    ("cross_party", "correlator"),
    ("assurance", "effect_mode"),
    ("assurance", "attestation_mode"),
    ("assurance", "ledger_mode"),
    ("assurance", "cross_party_rung"),
    ("provenance_mode", "source_asserted_at"),
    ("provenance_mode", "import_batch"),
    ("provenance_mode", "imported_at"),
];

/// String-typed members of a `constraints[]` entry (§8.1), checked the same way.
const CONSTRAINT_STRING_MEMBERS: [&str; 4] = ["id", "check_type", "method", "evidence_digest"];

/// Whether `value` is a JSON number written without a fraction or exponent.
pub(crate) fn is_integer(value: &Value) -> bool {
    matches!(value, Value::Number(n) if !crate::canonical::is_float(n))
}

/// Check-1 findings for the typed members that are not strings directly in a
/// block: `cross_party.substantive`, `disposition.expiry_policy` and each
/// `constraints[]` entry, in this order. An absent member is not reported.
fn typed_member_findings(capsule: &Map<String, Value>) -> Vec<Finding> {
    type Kind = (&'static str, &'static str, fn(&Value) -> bool);
    const STRING: Kind = ("field_not_string", "a string", Value::is_string);
    const BOOL: Kind = ("field_not_bool", "a boolean", Value::is_boolean);
    const OBJECT: Kind = ("field_not_object", "a JSON object", Value::is_object);
    const INTEGER: Kind = ("field_not_integer", "a JSON integer", is_integer);

    let check = |holder: Option<&Value>, path: &str, member: &str, kind: Kind, section: &str| {
        let (code, what, is) = kind;
        let value = as_map(holder)?.get(member)?;
        let detail = format!("{path}.{member} MUST be {what} when present ({section})");
        (!is(value)).then(|| mkf(code, &detail, Some(1), "error"))
    };
    let mut findings = Vec::new();
    let block = |name: &str| capsule.get(name);
    findings.extend(check(
        block("cross_party"),
        "cross_party",
        "substantive",
        BOOL,
        "§5.3",
    ));
    findings.extend(check(
        block("disposition"),
        "disposition",
        "expiry_policy",
        OBJECT,
        "§5.4",
    ));
    let policy = as_map(block("disposition")).and_then(|d| d.get("expiry_policy"));
    let policy_path = "disposition.expiry_policy";
    findings.extend(check(policy, policy_path, "ttl_seconds", INTEGER, "§5.4"));
    findings.extend(check(policy, policy_path, "on_expiry", STRING, "§5.4"));
    let entries = block("constraints").and_then(Value::as_array);
    for (i, entry) in entries.into_iter().flatten().enumerate() {
        let path = format!("constraints[{i}]");
        if !entry.is_object() {
            let detail = format!("{path} MUST be a JSON object (§8.1)");
            findings.push(mkf("field_not_object", &detail, Some(1), "error"));
            continue;
        }
        for member in CONSTRAINT_STRING_MEMBERS {
            findings.extend(check(Some(entry), &path, member, STRING, "§8.1"));
        }
        findings.extend(check(Some(entry), &path, "blocking", BOOL, "§8.1"));
    }
    findings
}

pub(crate) fn mkf(code: &str, detail: &str, check: Option<i32>, severity: &str) -> Finding {
    Finding {
        code: code.to_string(),
        detail: detail.to_string(),
        severity: severity.to_string(),
        check,
    }
}

/// The never-panicking result of [`verify`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerificationResult {
    pub ok: bool,
    pub findings: Vec<Finding>,
    /// Derived assurance: `effect_mode`, `attestation_mode`, `ledger_mode`,
    /// and when applicable `cross_party_rung`, `provenance_mode` and
    /// `provenance_time_rung`.
    pub assurance: BTreeMap<String, String>,
    /// The recomputed `capsule_id`; `None` if it could not be computed.
    pub capsule_id: Option<String>,
    /// What the record says a named party undertakes about how long a cited
    /// item is kept, as carried (§5.5.5). The verifier checked only that each
    /// value is a string and each bound an RFC 3339 date-time, never that the
    /// promise is or will be kept. One per
    /// `references` entry with a well-formed `retention` object; a malformed
    /// one is in `findings` instead.
    pub declared_retention: Vec<DeclaredRetention>,
}

/// One `references` entry's `retention` object; a bound the record does not
/// have is `None`, and a member the draft does not name is left out. The strings are the record's own,
/// control characters included: escape them before you print them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeclaredRetention {
    /// The entry's position in `references`, from 0.
    pub reference: usize,
    pub declarant: String,
    pub retained_until: Option<String>,
    pub not_retained_after: Option<String>,
}

impl VerificationResult {
    fn internal_error(detail: &str) -> Self {
        VerificationResult {
            ok: false,
            findings: vec![mkf("verifier_internal_error", detail, None, "error")],
            ..Default::default()
        }
    }
}

fn as_map(v: Option<&Value>) -> Option<&Map<String, Value>> {
    v.and_then(Value::as_object)
}

/// Parent verdict classes whose supersedes child is bound to the parent's
/// action (§5.4.4 deferral binding rule): the open-item classes plus expired.
const DEFERRAL_BINDING_PARENT_CLASSES: [&str; 6] = [
    "deferred",
    "needs_decision",
    "hitl_dispatched",
    "escalated",
    "blocked",
    "expired",
];

/// The check-6 codes of the deferral binding rule; a child carrying any of
/// them does not close its parent (§5.4.4).
const DEFERRAL_BINDING_CODES: [&str; 3] = [
    "supersedes_action_mismatch",
    "supersedes_effect_type_mismatch",
    "supersedes_request_digest_mismatch",
];

fn verdict_class_of(capsule: &Map<String, Value>) -> Option<&str> {
    as_map(capsule.get("disposition"))
        .and_then(|d| d.get("verdict_class"))
        .and_then(Value::as_str)
}

/// The first of `entries`, which all carry `id`, that recomputes to it under
/// check 2's profile and digest. A carried capsule_id alone never selects a
/// Capsule, so a forged copy cannot stand in for the real one (§5.4.4).
fn store_capsule<'a>(entries: &[&'a Value], id: &str) -> Option<&'a Map<String, Value>> {
    entries
        .iter()
        // Too deep to canonicalize without exhausting the stack.
        .filter(|entry| !crate::json::exceeds_max_depth(entry))
        .filter_map(|entry| entry.as_object())
        .find(|m| {
            m.get("format_version").and_then(Value::as_str) == Some("4")
                && m.get("canonicalization_id").and_then(Value::as_str) == Some("jcs")
                && compute_capsule_id(m).ok().as_deref() == Some(id)
        })
}

/// A store read by `capsule_id` for check 6 and every later use of a chain
/// parent, built once per call. An object entry is the parent only when its
/// `capsule_id` recomputes from its content; its other findings are its own
/// result's. A bare id string is accepted as asserted by the caller.
struct StoreIndex<'a> {
    objects: HashMap<&'a str, Vec<&'a Value>>,
    asserted: HashSet<&'a str>,
    /// [`Self::capsule`]'s answers.
    checked: RefCell<HashMap<String, Option<&'a Map<String, Value>>>>,
}

impl<'a> StoreIndex<'a> {
    fn new(store: &'a [Value]) -> Self {
        let mut objects: HashMap<&str, Vec<&Value>> = HashMap::new();
        let mut asserted = HashSet::new();
        for item in store {
            match item {
                Value::Object(m) => {
                    if let Some(Value::String(id)) = m.get("capsule_id") {
                        objects.entry(id.as_str()).or_default().push(item);
                    }
                }
                Value::String(id) => {
                    asserted.insert(id.as_str());
                }
                _ => {}
            }
        }
        StoreIndex {
            objects,
            asserted,
            checked: RefCell::default(),
        }
    }

    /// Whether the store names `id` at all.
    fn located(&self, id: &str) -> bool {
        self.asserted.contains(id) || self.objects.contains_key(id)
    }

    /// The first object entry that recomputes to `id`. Each id is checked once.
    fn capsule(&self, id: &str) -> Option<&'a Map<String, Value>> {
        if let Some(found) = self.checked.borrow().get(id) {
            return *found;
        }
        let found = self
            .objects
            .get(id)
            .and_then(|entries| store_capsule(entries, id));
        self.checked.borrow_mut().insert(id.to_string(), found);
        found
    }

    /// Whether the store holds `id` only as objects that do not recompute to
    /// it: no such object does, and no bare string asserts it.
    fn invalid(&self, id: &str) -> bool {
        !self.asserted.contains(id) && self.objects.contains_key(id) && self.capsule(id).is_none()
    }
}

/// The Effect Record farthest up the bound path from `parent` (§5.4.4), and
/// whether the walk reached the end of that path. The walk is incomplete when
/// an earlier Capsule is known only by an identifier or does not recompute.
fn effect_anchor<'a>(
    parent: &'a Map<String, Value>,
    store: &StoreIndex<'a>,
) -> (Option<&'a Map<String, Value>>, bool) {
    let mut seen = HashSet::new();
    let mut anchor = None;
    let mut node = parent;
    while verdict_class_of(node).is_some_and(|c| DEFERRAL_BINDING_PARENT_CLASSES.contains(&c)) {
        if let Some(effect) = as_map(node.get("effect")) {
            anchor = Some(effect);
        }
        let Some(chain) = as_map(node.get("chain")) else {
            break;
        };
        if chain.get("relation").and_then(Value::as_str) != Some("supersedes") {
            break;
        }
        let Some(up) = chain.get("parent_capsule_id").and_then(Value::as_str) else {
            break;
        };
        if !seen.insert(up) {
            break;
        }
        match store.capsule(up) {
            Some(upper) => node = upper,
            None => return (anchor, false),
        }
    }
    (anchor, true)
}

/// The §5.4.4 deferral binding rule for a supersedes child over `parent`. It
/// runs only when the parent's verdict_class is an open-item class or
/// expired, and compares only string values; a mistyped field is already a
/// check-1 failure on the Capsule that carries it.
fn deferral_binding_findings<'a>(
    capsule: &Map<String, Value>,
    parent: &'a Map<String, Value>,
    store: &StoreIndex<'a>,
) -> Vec<Finding> {
    let Some(parent_class) =
        verdict_class_of(parent).filter(|c| DEFERRAL_BINDING_PARENT_CLASSES.contains(c))
    else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    if let Some(parent_action) = parent.get("action_id").and_then(Value::as_str) {
        if capsule.get("action_id").and_then(Value::as_str) != Some(parent_action) {
            findings.push(mkf(
                "supersedes_action_mismatch",
                &format!(
                    "supersedes over a {parent_class} parent MUST carry the parent's action_id \
                     {parent_action:?} (§5.4.4 deferral binding rule)"
                ),
                Some(6),
                "error",
            ));
        }
    }
    let child_effect = as_map(capsule.get("effect"));
    if verdict_class_of(capsule) != Some("executed") && child_effect.is_none() {
        return findings;
    }
    let (anchor, complete) = effect_anchor(parent, store);
    if !complete {
        findings.push(mkf(
            "deferral_binding_not_evaluated",
            "an earlier Capsule on the bound supersedes path is in the store only as an identifier \
             or does not recompute; the effect binding was not evaluated (§5.4.4)",
            Some(6),
            "info",
        ));
        return findings;
    }
    let Some(anchor) = anchor else {
        return findings;
    };
    let child_str = |key: &str| {
        child_effect
            .and_then(|e| e.get(key))
            .and_then(Value::as_str)
    };
    if let Some(anchor_type) = anchor.get("type").and_then(Value::as_str) {
        if child_str("type") != Some(anchor_type) {
            findings.push(mkf(
                "supersedes_effect_type_mismatch",
                &format!(
                    "effect.type MUST equal {anchor_type:?}, the first Effect Record up the \
                     supersedes chain (§5.4.4 deferral binding rule)"
                ),
                Some(6),
                "error",
            ));
        }
    }
    if let Some(anchor_request) = anchor.get("request_digest").and_then(Value::as_str) {
        if child_str("request_digest") != Some(anchor_request) {
            findings.push(mkf(
                "supersedes_request_digest_mismatch",
                &format!(
                    "effect.request_digest MUST equal {anchor_request}, the first Effect Record \
                     up the supersedes chain (§5.4.4 deferral binding rule)"
                ),
                Some(6),
                "error",
            ));
        }
    }
    findings
}

/// Derives `assurance.effect_mode` from the Effect Record (§5.2).
fn derive_effect_mode(effect: Option<&Map<String, Value>>) -> String {
    let effect = match effect {
        Some(e) => e,
        None => return "not_applicable".to_string(),
    };
    match effect.get("status").and_then(Value::as_str) {
        Some("planned") => "not_applicable".to_string(),
        Some("confirmed") => {
            if is_hex64_value(effect.get("response_digest")) {
                "confirmed".to_string()
            } else {
                "dispatched_unconfirmed".to_string()
            }
        }
        _ => "dispatched_unconfirmed".to_string(),
    }
}

/// Derives `assurance.cross_party_rung` (§5.3) from the top-level
/// `cross_party` block alone -- a structural check over the block's own
/// bytes, never a dereference of the digests it cites.
fn derive_cross_party_rung(cross_party: Option<&Map<String, Value>>) -> Option<String> {
    let cross_party = cross_party?;
    let has_ref = is_hex64_value(cross_party.get("counterparty_ref"));
    let correlator = cross_party.get("correlator").and_then(Value::as_str);
    if !has_ref || !matches!(correlator, Some(c) if !c.is_empty()) {
        return Some("unilateral_fallback".to_string());
    }
    if matches!(cross_party.get("substantive"), Some(Value::Bool(true))) {
        return Some("full_bilateral".to_string());
    }
    Some("acknowledged_receipt".to_string())
}

pub use crate::json::DecodeError;

/// Decodes capsule JSON strictly (RFC 8259). Numbers keep their source text,
/// so a float or an unsafe integer is reported by check 1 rather than lost in
/// conversion. Use this rather than `serde_json::from_slice`, which turns an
/// object holding `serde_json`'s private number token into a number, and keeps
/// the last of two members with one name: that is an error here, at any depth.
pub fn decode_capsule_json(data: &[u8]) -> Result<Value, DecodeError> {
    crate::json::decode_no_duplicates(data)
}

/// Decodes JSON text that is not a Capsule, such as an Evidence Result, as
/// [`decode_capsule_json`] does, but keeps the last of two members with one
/// name.
pub fn decode_json(data: &[u8]) -> Result<Value, DecodeError> {
    crate::json::decode(data)
}

/// Runs Class 1 verification (§6) over one Capsule against the authoritative
/// registries. `store` is the ledger for chain-level checks; `None` skips the
/// store-level checks. Its entries are Capsules, each of which counts as a
/// chain parent only when its `capsule_id` recomputes from its content
/// (`chain_parent_invalid` otherwise), or bare `capsule_id` strings, accepted
/// as asserted by the caller.
pub fn verify(capsule: &Value, store: Option<&[Value]>) -> VerificationResult {
    match Registries::authoritative() {
        Ok(regs) => verify_with(capsule, store, regs),
        Err(e) => VerificationResult::internal_error(&e.to_string()),
    }
}

/// [`verify`] against a caller-supplied registry snapshot.
pub fn verify_with(
    capsule: &Value,
    store: Option<&[Value]>,
    regs: &Registries,
) -> VerificationResult {
    verify_indexed(capsule, store.map(StoreIndex::new).as_ref(), regs)
}

/// [`verify_with`] over an index already built from the store.
fn verify_indexed(
    capsule: &Value,
    store: Option<&StoreIndex>,
    regs: &Registries,
) -> VerificationResult {
    // Refused before any check walks it, as Go, Python and TypeScript refuse
    // it (vectors/json-nesting/).
    if crate::json::exceeds_max_depth(capsule) {
        return VerificationResult::internal_error("Capsule is nested too deeply");
    }
    let capsule_map = match capsule.as_object() {
        Some(m) => m,
        None => {
            return VerificationResult {
                ok: false,
                findings: vec![mkf(
                    "not_an_object",
                    "Capsule is not a JSON object",
                    Some(1),
                    "error",
                )],
                ..Default::default()
            };
        }
    };

    let mut findings = Vec::new();
    let effect = as_map(capsule_map.get("effect"));
    let disposition = as_map(capsule_map.get("disposition"));
    let chain = as_map(capsule_map.get("chain"));
    let cross_party = as_map(capsule_map.get("cross_party"));

    let mut reference_checks: BTreeMap<i32, Vec<Finding>> = BTreeMap::new();
    for finding in reference_findings(capsule_map, regs) {
        if let Some(check) = finding.check {
            reference_checks.entry(check).or_default().push(finding);
        }
    }

    // ---- Check 1: Structural ------------------------------------------------

    for field in REQUIRED_FIELDS {
        match capsule_map.get(field) {
            None => findings.push(mkf(
                "missing_required_field",
                &format!("{field} is REQUIRED (§5.1)"),
                Some(1),
                "error",
            )),
            Some(v) if !v.is_string() => findings.push(mkf(
                "field_not_string",
                &format!("{field} MUST be a string (§5.1)"),
                Some(1),
                "error",
            )),
            _ => {}
        }
    }

    let declares_digest_alg = capsule_map.contains_key("digest_alg");
    if let Some(Value::String(cid)) = capsule_map.get("capsule_id") {
        if !declares_digest_alg && !is_hex64(cid) {
            findings.push(mkf(
                "capsule_id_malformed",
                "capsule_id MUST be 64 lowercase hex (§5.1)",
                Some(1),
                "error",
            ));
        }
    }

    if let Some(Value::String(at)) = capsule_map.get("action_type") {
        if at != "fyi" && at != "decide" {
            findings.push(mkf(
                "action_type_invalid",
                "action_type MUST be 'fyi' or 'decide' (§5.1)",
                Some(1),
                "error",
            ));
        }
    }

    // Format 4 requires declared plain JCS.
    let mut identity_profile_valid = false;
    if let Some(Value::String(fv)) = capsule_map.get("format_version") {
        if fv != "4" {
            findings.push(mkf(
                "unsupported_format_version",
                &format!("format_version {fv:?} is not supported; expected \"4\" (§5.1)"),
                Some(1),
                "error",
            ));
        } else {
            match capsule_map.get("canonicalization_id") {
                None => findings.push(mkf(
                    "canonicalization_id_missing",
                    "format_version \"4\" REQUIRES canonicalization_id=\"jcs\" (§5.1)",
                    Some(1),
                    "error",
                )),
                Some(Value::String(algorithm)) if algorithm == "jcs" => {
                    if declares_digest_alg {
                        findings.push(mkf(
                            "digest_alg_unsupported",
                            "digest_alg is not implemented by this verifier (§5.1, CNSA 2.0 profile)",
                            Some(1),
                            "error",
                        ));
                    } else {
                        identity_profile_valid = true;
                    }
                }
                Some(Value::String(_)) => findings.push(mkf(
                    "canonicalization_profile_mismatch",
                    "format_version \"4\" REQUIRES canonicalization_id=\"jcs\" (§5.1)",
                    Some(1),
                    "error",
                )),
                Some(_) => findings.push(mkf(
                    "canonicalization_id_not_string",
                    "canonicalization_id MUST be a string (§5.1)",
                    Some(1),
                    "error",
                )),
            }
        }
    }

    // Sub-block type checks, in the Python reference's order. The §-02
    // addendum's self_reported_reasoning block and its scalar domain and
    // provenance members are typed the same way.
    for field in [
        "effect",
        "assurance",
        "disposition",
        "chain",
        "cross_party",
        "self_reported_reasoning",
        "provenance_mode",
    ] {
        if let Some(v) = capsule_map.get(field) {
            if !v.is_object() {
                findings.push(mkf(
                    "block_not_object",
                    &format!("{field} MUST be a JSON object when present"),
                    Some(1),
                    "error",
                ));
            }
        }
    }

    for field in ["domain", "provenance"] {
        if matches!(capsule_map.get(field), Some(v) if !v.is_string()) {
            findings.push(mkf(
                &format!("{field}_not_string"),
                &format!("{field} MUST be a string when present (§-02)"),
                Some(1),
                "error",
            ));
        }
    }

    if let Some(cv) = capsule_map.get("constraints") {
        if !cv.is_array() {
            findings.push(mkf(
                "constraints_not_array",
                "constraints MUST be an array when present (§8.1)",
                Some(1),
                "error",
            ));
        }
    }

    // One finding of each kind is enough to fail the record; on hostile input
    // the cap and the quoted-path limit keep the result small.
    for p in float_paths_limited(capsule, MAX_PATH_FINDINGS, MAX_PATH_CHARS) {
        findings.push(mkf(
            "float_in_digest_field",
            &format!("floating-point value at {p}; §5.1 forbids it"),
            Some(1),
            "error",
        ));
    }

    for p in unsafe_int_paths_limited(capsule, MAX_PATH_FINDINGS, MAX_PATH_CHARS) {
        findings.push(mkf(
            "unsafe_integer_in_digest_field",
            &format!(
                "integer outside the JS-safe range (+/-{}) at {p}; large integers MUST be exact \
                 decimal strings for cross-impl digest reproducibility (impl guard ahead of -00; \
                 see -01 flag)",
                crate::canonical::MAX_SAFE_INTEGER
            ),
            Some(1),
            "error",
        ));
    }

    if let Some(disposition) = disposition {
        let approver = disposition.get("approver").and_then(Value::as_str);
        match disposition.get("approver") {
            None | Some(Value::Null) => findings.push(mkf(
                "missing_required_field",
                "disposition.approver is REQUIRED (§5.4)",
                Some(1),
                "error",
            )),
            Some(Value::String(a)) if !valid_approver(a) => findings.push(mkf(
                "approver_invalid",
                &format!(
                    "disposition.approver MUST be human|policy|counterparty (§5.4); got {a:?}"
                ),
                Some(1),
                "error",
            )),
            Some(Value::String(_)) => {}
            Some(_) => findings.push(mkf(
                "field_not_string",
                "disposition.approver MUST be a string (§5.4)",
                Some(1),
                "error",
            )),
        }
        if disposition.get("decision").is_none() {
            findings.push(mkf(
                "missing_required_field",
                "disposition.decision is REQUIRED (§5.4)",
                Some(1),
                "error",
            ));
        }
        match disposition.get("human_disposed") {
            Some(Value::Bool(hd)) => {
                if *hd && approver != Some("human") {
                    // Defensive honesty check (§6): non-gating warning.
                    findings.push(mkf(
                        "dishonest_human_disposed",
                        "human_disposed=true with a non-human approver (§5.4). Structurally \
                         unconstructable by a conforming producer; reported as a non-gating \
                         defensive warning, not a §6 gating check.",
                        None,
                        "warning",
                    ));
                }
            }
            _ => findings.push(mkf(
                "field_not_bool",
                "disposition.human_disposed is REQUIRED and boolean (§5.4)",
                Some(1),
                "error",
            )),
        }
    }

    if matches!(capsule_map.get("epoch_id"), Some(v) if !v.is_string()) {
        findings.push(mkf(
            "field_not_string",
            "epoch_id MUST be a string when present (§5.1)",
            Some(1),
            "error",
        ));
    }
    if matches!(capsule_map.get("decision_id"), Some(v) if !v.is_string()) {
        findings.push(mkf(
            "field_not_string",
            "decision_id MUST be a string when present (§5.1)",
            Some(1),
            "error",
        ));
    }
    for (block, member) in STRING_MEMBERS {
        if let Some(v) = as_map(capsule_map.get(block)).and_then(|b| b.get(member)) {
            if !v.is_string() {
                findings.push(mkf(
                    "field_not_string",
                    &format!("{block}.{member} MUST be a string when present (§6 check 1)"),
                    Some(1),
                    "error",
                ));
            }
        }
    }
    findings.extend(typed_member_findings(capsule_map));

    if let Some(chain) = chain {
        if !is_hex64_value(chain.get("parent_capsule_id")) {
            findings.push(mkf(
                "chain_parent_malformed",
                "chain.parent_capsule_id MUST be a 64-hex capsule_id (§5.4.4)",
                Some(1),
                "error",
            ));
        }
        if chain.get("relation").is_none() {
            findings.push(mkf(
                "missing_required_field",
                "chain.relation is REQUIRED when a chain block is present (§5.4.4)",
                Some(1),
                "error",
            ));
        }
    }

    if let Some(fs) = reference_checks.get(&1) {
        findings.extend(fs.clone());
    }

    // ---- Check 2: Identity --------------------------------------------------
    let mut recomputed_id: Option<String> = None;
    // Only a format, canonicalization or digest algorithm declaration stops the
    // computation (§6 check 1); a malformed capsule_id does not.
    if identity_profile_valid {
        match compute_capsule_id(capsule_map) {
            Ok(computed) => {
                let carried = capsule_map.get("capsule_id");
                if carried.is_some_and(|carried| carried.as_str() != Some(&computed)) {
                    let carried = carried.map_or_else(String::new, |v| match v {
                        Value::String(text) => text.clone(),
                        other => other.to_string(),
                    });
                    findings.push(mkf(
                        "capsule_id_mismatch",
                        &format!("recomputed {computed} != carried {carried}"),
                        Some(2),
                        "error",
                    ));
                }
                recomputed_id = Some(computed);
            }
            Err(CanonicalError::Float(_)) | Err(CanonicalError::UnsafeInt(_)) => {
                // Already reported structurally (check 1); recomputed_id stays None.
            }
            Err(err) => findings.push(mkf(
                "capsule_id_uncomputable",
                &err.to_string(),
                Some(2),
                "error",
            )),
        }
    }

    // ---- Check 3: Confirmed-effect binding ----------------------------------
    if let Some(effect) = effect {
        if matches!(
            effect.get("status").and_then(Value::as_str),
            Some("confirmed")
        ) && !is_hex64_value(effect.get("response_digest"))
        {
            findings.push(mkf(
                "confirmed_without_response",
                "effect.status 'confirmed' requires a 64-hex response_digest (§5.2)",
                Some(3),
                "error",
            ));
        }
    }

    let effect_mode = derive_effect_mode(effect);

    // ---- Check 4: Verdict/effect orthogonality ------------------------------
    let verdict_class = disposition
        .and_then(|d| d.get("verdict_class"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if never_dispatch_verdict_class(verdict_class) && effect_mode != "not_applicable" {
        findings.push(mkf(
            "verdict_effect_conflict",
            &format!(
                "verdict_class {verdict_class:?} never dispatches, but derived effect_mode is \
                 {effect_mode:?} (§5.4.2)"
            ),
            Some(4),
            "error",
        ));
    }

    // An errored Capsule that carries no `effect` member at all does not say what
    // happened. That is reported, not refused, and never read as "nothing
    // happened": the derived effect_mode is not "not_applicable".
    let errored_without_effect = verdict_class == "errored" && !capsule_map.contains_key("effect");
    if errored_without_effect {
        findings.push(mkf(
            "errored_effect_unknown",
            "verdict_class 'errored' without an effect: whether the effect happened is not known, and it may have happened in part (§5.4.2)",
            Some(4),
            "info",
        ));
    } else if verdict_class == "errored" && effect_mode != "dispatched_unconfirmed" {
        findings.push(mkf(
            "verdict_effect_conflict",
            &format!(
                "verdict_class \"errored\" requires effect_mode \"dispatched_unconfirmed\", but \
                 derived effect_mode is {effect_mode:?} (§5.4.2)"
            ),
            Some(4),
            "error",
        ));
    }

    // ---- Check 5: Effect-attestation matrix ---------------------------------
    // JSON null counts as absent, as a nil map value does in Go.
    let ea = effect
        .and_then(|e| e.get("effect_attestation"))
        .filter(|v| !v.is_null());
    if effect_mode == "confirmed" || effect_mode == "dispatched_unconfirmed" {
        if ea.is_none() {
            findings.push(mkf(
                "effect_attestation_missing",
                &format!("effect_attestation REQUIRED for effect_mode {effect_mode:?} (§5.2)"),
                Some(5),
                "error",
            ));
        }
    } else if ea.is_some() {
        findings.push(mkf(
            "effect_attestation_present",
            "effect_attestation MUST be absent for effect_mode 'not_applicable' (§5.2)",
            Some(5),
            "error",
        ));
    }

    // ---- Check 6: Chain semantics -------------------------------------------
    if let Some(chain) = chain {
        let parent = chain.get("parent_capsule_id");
        match store {
            None => findings.push(mkf(
                "chain_check_store_level",
                "chain parent-existence and concurrent-supersedes are store-level checks (§6); \
                 not run without a store",
                Some(6),
                "info",
            )),
            // The parent must be located in the store and, when the store
            // holds it as an object, validate: its capsule_id recomputes from
            // its content (§5.4.4), else chain_parent_invalid. The parent's
            // other findings are its own result's. A bare id string in the
            // store is accepted as asserted by the caller.
            Some(store) => {
                if let Some(Value::String(parent_str)) = parent {
                    if !store.located(parent_str) {
                        findings.push(mkf(
                            "chain_parent_missing",
                            &format!("chain parent {parent_str} not found in the store (§6)"),
                            Some(6),
                            "error",
                        ));
                    } else if store.invalid(parent_str) {
                        findings.push(mkf(
                            "chain_parent_invalid",
                            &format!(
                                "chain parent {parent_str} is in the store but its content does \
                                 not match that capsule_id (§6)"
                            ),
                            Some(6),
                            "error",
                        ));
                    } else if chain.get("relation").and_then(Value::as_str) == Some("supersedes") {
                        match store.capsule(parent_str) {
                            Some(parent_capsule) => findings.extend(deferral_binding_findings(
                                capsule_map,
                                parent_capsule,
                                store,
                            )),
                            None => findings.push(mkf(
                                "deferral_binding_not_evaluated",
                                &format!(
                                    "chain parent {parent_str} is in the store only as an identifier \
                                     or does not recompute; the deferral binding rule was not \
                                     evaluated (§5.4.4)"
                                ),
                                Some(6),
                                "info",
                            )),
                        }
                    }
                }
            }
        }
    }

    if let Some(fs) = reference_checks.get(&6) {
        findings.extend(fs.clone());
    }

    // ---- Check 7: Assurance reconciliation ----------------------------------
    let ledger_mode = if chain.is_some() {
        "chained"
    } else {
        "standalone"
    };
    let mut derived: BTreeMap<String, String> = BTreeMap::new();
    let derived_mode = if errored_without_effect {
        "dispatched_unconfirmed".to_string()
    } else {
        effect_mode.clone()
    };
    derived.insert("effect_mode".to_string(), derived_mode.clone());
    derived.insert("attestation_mode".to_string(), "self_attested".to_string());
    derived.insert("ledger_mode".to_string(), ledger_mode.to_string());
    let derived_cross_party_rung = derive_cross_party_rung(cross_party);
    if cross_party.is_some() {
        if let Some(rung) = &derived_cross_party_rung {
            derived.insert("cross_party_rung".to_string(), rung.clone());
        }
    }

    if let Some(stated) = as_map(capsule_map.get("assurance")) {
        if let Some(sm) = stated.get("effect_mode").and_then(Value::as_str) {
            if let Some(r) = effect_mode_rank(sm) {
                if let Some(dr) = effect_mode_rank(&derived_mode) {
                    if r > dr {
                        findings.push(mkf(
                            "assurance_overclaim",
                            &format!(
                                "claimed effect_mode {sm:?} but verifier derived {derived_mode:?} (§5.3)"
                            ),
                            Some(7),
                            "error",
                        ));
                    }
                }
            }
        }
        if let Some(sa) = stated.get("attestation_mode").and_then(Value::as_str) {
            if let Some(r) = attestation_rank(sa) {
                if r > attestation_rank("self_attested").unwrap_or(0) {
                    findings.push(mkf(
                        "assurance_overclaim",
                        &format!(
                            "claimed attestation_mode {sa:?} but no Receipt verified at this \
                             layer (§5.3)"
                        ),
                        Some(7),
                        "info",
                    ));
                }
            }
        }
        if let Some(sl) = stated.get("ledger_mode").and_then(Value::as_str) {
            if let Some(r) = ledger_mode_rank(sl) {
                if r > ledger_mode_rank(ledger_mode).unwrap_or(0) {
                    findings.push(mkf(
                        "assurance_overclaim",
                        &format!("claimed ledger_mode {sl:?} but verifier derived {ledger_mode:?} (§5.3)"),
                        Some(7),
                        "info",
                    ));
                }
            }
        }
        if let Some(sc) = stated.get("cross_party_rung").and_then(Value::as_str) {
            if let Some(r) = cross_party_rung_rank(sc) {
                let derived_rank = derived_cross_party_rung
                    .as_deref()
                    .and_then(cross_party_rung_rank)
                    .unwrap_or(0);
                if r > derived_rank {
                    findings.push(mkf(
                        "assurance_overclaim",
                        &format!(
                            "claimed cross_party_rung {sc:?} but verifier derived {:?} (§5.3 \
                             Cross-party assurance)",
                            derived_cross_party_rung.as_deref().unwrap_or("")
                        ),
                        Some(7),
                        "info",
                    ));
                }
            }
        }
    }

    // ---- Check 8: Unknown registry values -----------------------------------
    for (registry, block, member) in REGISTRY_FIELDS {
        // A non-string value is a type error, reported by check 1.
        let Some(Value::String(value)) = as_map(capsule_map.get(block)).and_then(|b| b.get(member))
        else {
            continue;
        };
        if regs.contains(registry, value) {
            continue;
        }
        findings.push(mkf(
            "unknown_registry_value",
            &format!(
                "{block}.{member}={value:?} is not a seeded {registry} value; informational, \
                 not rejected (§12)"
            ),
            Some(8),
            "info",
        ));
        if registry == "effect_attestation" {
            findings.push(mkf(
                "effect_attestation_graded_floor",
                "unknown effect_attestation graded no stronger than 'runtime_claimed' (§5.2)",
                Some(8),
                "info",
            ));
        }
    }

    if let Some(fs) = reference_checks.get(&8) {
        findings.extend(fs.clone());
    }

    // ---- Check 9: Provenance mode -------------------------------------------
    if let Some(pm) = as_map(capsule_map.get("provenance_mode")) {
        provenance_mode_findings(capsule_map, pm, &mut findings, &mut derived);
    }

    // domain and provenance: a string outside the seeded registry is
    // informational, never a rejection (REGISTRY §8, §9); any other type is
    // reported above. No numbered check covers them.
    for (field, seeded, section) in [
        ("domain", DOMAIN_VALUES, 8),
        ("provenance", PROVENANCE_VALUES, 9),
    ] {
        if let Some(Value::String(value)) = capsule_map.get(field) {
            if !seeded.contains(&value.as_str()) && !value.starts_with("x-") {
                findings.push(mkf(
                    &format!("{field}_unknown_value"),
                    &format!(
                        "{field}={value:?} is not a seeded value; informational, not rejected \
                         (§-02 REGISTRY §{section})"
                    ),
                    None,
                    "info",
                ));
            }
        }
    }

    let ok = !findings.iter().any(|f| f.severity == "error");
    VerificationResult {
        ok,
        findings,
        assurance: derived,
        capsule_id: recomputed_id,
        declared_retention: declared_retention(capsule_map),
    }
}

/// Whether `value` is an RFC 3339 date-time: a calendar date in years 0000 to
/// 9999, any offset or fraction, second 60 only where a leap second can be: the
/// last minute of a month in UTC (RFC 3339 section 5.7).
pub(crate) fn is_rfc3339(value: &str) -> bool {
    // The two-digit number at `at`, when both bytes are ASCII digits.
    fn two(b: &[u8], at: usize) -> Option<i32> {
        match b.get(at..at + 2)? {
            [a @ b'0'..=b'9', b @ b'0'..=b'9'] => {
                Some(i32::from(a - b'0') * 10 + i32::from(b - b'0'))
            }
            _ => None,
        }
    }
    fn parse(b: &[u8]) -> Option<bool> {
        let year = two(b, 0)? * 100 + two(b, 2)?;
        let (month, day) = (two(b, 5)?, two(b, 8)?);
        let (hour, minute, second) = (two(b, 11)?, two(b, 14)?, two(b, 17)?);
        let separators = b[4] == b'-'
            && b[7] == b'-'
            && matches!(b[10], b'T' | b't')
            && b[13] == b':'
            && b[16] == b':';
        let mut zone = &b[19..];
        if let Some(fraction) = zone.strip_prefix(b".") {
            let digits = fraction.iter().take_while(|c| c.is_ascii_digit()).count();
            if digits == 0 {
                return None;
            }
            zone = &fraction[digits..];
        }
        let offset = match zone {
            b"Z" | b"z" => 0,
            [sign @ (b'+' | b'-'), _, _, b':', _, _] => {
                let (hours, minutes) = (two(zone, 1)?, two(zone, 4)?);
                if hours > 23 || minutes > 59 {
                    return None;
                }
                (hours * 60 + minutes) * if *sign == b'-' { -1 } else { 1 }
            }
            _ => return None,
        };
        let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
        let days = match month {
            4 | 6 | 9 | 11 => 30,
            2 if leap => 29,
            2 => 28,
            _ => 31,
        };
        let date = (1..=12).contains(&month) && (1..=days).contains(&day);
        let second_exists = second < 60
            || second == 60
                && match hour * 60 + minute - offset {
                    1439 => day == days,
                    -1 => day == 1, // 23:59 UTC on the day before
                    _ => false,
                };
        Some(separators && date && hour <= 23 && minute <= 59 && second_exists)
    }
    parse(value.as_bytes()).unwrap_or(false)
}

/// Whether `value` is an RFC 3339 date-time whose offset may be absent: a source
/// that states no time zone is carried as given, and none is assumed. Second 60
/// is then allowed at any minute, as its UTC minute is not known.
fn is_source_time(value: &str) -> bool {
    let mut utc = format!("{value}Z");
    if utc.get(17..19) == Some("60") {
        utc.replace_range(17..19, "59");
    }
    is_rfc3339(value) || is_rfc3339(&utc)
}

/// Check 9 (§5.3(bis) Provenance mode). A backfilled record's occurrence-time
/// claim is capped at self-attested unless a witnessed reference is cited.
/// Unlike check 7's informational overclaims, a time-rung overclaim and the
/// `imported_at == source_asserted_at` laundering shape gate `ok`: they are
/// falsifiable dishonesty claims, not merely unverifiable ones.
fn provenance_mode_findings(
    capsule: &Map<String, Value>,
    pm: &Map<String, Value>,
    findings: &mut Vec<Finding>,
    derived: &mut BTreeMap<String, String>,
) {
    let mode = pm.get("mode").and_then(Value::as_str);
    match mode {
        Some(m) if provenance_mode_valid(m) => {
            derived.insert("provenance_mode".to_string(), m.to_string());
        }
        _ => findings.push(mkf(
            "provenance_mode_invalid",
            &format!(
                "provenance_mode.mode MUST be one of backfilled|contemporaneous (§5.3(bis) \
                 Provenance mode); got {}",
                pm.get("mode")
                    .map_or("nothing".to_string(), Value::to_string)
            ),
            Some(9),
            "error",
        )),
    }

    match mode {
        Some("backfilled") => {
            for field in PROVENANCE_MODE_BACKFILLED_FIELDS {
                let missing = match pm.get(field) {
                    None | Some(Value::Null) => true,
                    Some(Value::String(s)) => s.is_empty(),
                    Some(_) => false,
                };
                if missing {
                    findings.push(mkf(
                        "provenance_mode_missing_required_field",
                        &format!(
                            "provenance_mode.{field} is REQUIRED when mode='backfilled' \
                             (§5.3(bis) Provenance mode)"
                        ),
                        Some(9),
                        "error",
                    ));
                }
            }

            match pm.get("source_ref") {
                Some(Value::Object(source_ref)) => {
                    for field in ["type", "digest_alg", "digest"] {
                        if !matches!(source_ref.get(field), Some(Value::String(s)) if !s.is_empty())
                        {
                            findings.push(mkf(
                                "provenance_mode_source_ref_malformed",
                                &format!(
                                    "provenance_mode.source_ref.{field} MUST be a non-empty \
                                     string (§5.3(bis) Provenance mode)"
                                ),
                                Some(9),
                                "error",
                            ));
                        }
                    }
                    if let Some(error) = digest_form_error(source_ref) {
                        findings.push(mkf(
                            "provenance_mode_source_ref_malformed",
                            &format!(
                                "provenance_mode.source_ref.{error} (§5.3(bis) Provenance mode)"
                            ),
                            Some(9),
                            "error",
                        ));
                    }
                }
                Some(_) => findings.push(mkf(
                    "provenance_mode_source_ref_malformed",
                    "provenance_mode.source_ref MUST be a JSON object when present (§5.3(bis) \
                     Provenance mode)",
                    Some(9),
                    "error",
                )),
                None => {}
            }

            for field in ["source_asserted_at", "imported_at"] {
                let value = pm.get(field).and_then(Value::as_str).unwrap_or("");
                let valid = if field == "source_asserted_at" {
                    is_source_time(value)
                } else {
                    is_rfc3339(value)
                };
                if !value.is_empty() && !valid {
                    findings.push(mkf(
                        "provenance_mode_time_malformed",
                        &format!(
                            "provenance_mode.{field} MUST be an RFC 3339 date-time (§5.3(bis) \
                             Provenance mode)"
                        ),
                        Some(9),
                        "error",
                    ));
                }
            }

            // An equal imported_at/source_asserted_at is exactly the shape that
            // makes a backfilled import look contemporaneous; never corroboration.
            let imported_at = pm.get("imported_at").and_then(Value::as_str);
            let source_asserted_at = pm.get("source_asserted_at").and_then(Value::as_str);
            if imported_at.is_some() && imported_at == source_asserted_at {
                findings.push(mkf(
                    "provenance_time_laundering_shape",
                    "provenance_mode.imported_at equals source_asserted_at on a backfilled \
                     record; this is the shape a laundering producer would construct to make an \
                     import look contemporaneous (§5.3(bis) Provenance mode)",
                    Some(9),
                    "error",
                ));
            }

            let mut time_rung = None;
            match pm.get("time_rung") {
                None | Some(Value::Null) => {}
                Some(Value::String(rung)) if time_rung_valid(rung) => {
                    time_rung = Some(rung.as_str())
                }
                Some(other) => findings.push(mkf(
                    "provenance_mode_invalid",
                    &format!(
                        "provenance_mode.time_rung MUST be one of self_attested|witnessed \
                         (§5.3(bis) Provenance mode); got {other}"
                    ),
                    Some(9),
                    "error",
                )),
            }

            // time_rung="witnessed" REQUIRES a well-formed references[] entry
            // citing corroborates_source_time: its digest_alg is one the profile
            // defines and its digest has that algorithm's form. The derived rung
            // comes from that evidence, never from the claim.
            let corroborated = capsule
                .get("references")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_object)
                .any(|reference| {
                    let text = |k: &str| reference.get(k).and_then(Value::as_str).unwrap_or("");
                    text("citation_purpose") == "corroborates_source_time"
                        && !text("type").is_empty()
                        && is_reference_digest(text("digest"), text("digest_alg"))
                });
            if time_rung == Some("witnessed") && !corroborated {
                findings.push(mkf(
                    "provenance_time_rung_overclaim",
                    "provenance_mode.time_rung='witnessed' claimed without a well-formed \
                     references[] entry citing citation_purpose='corroborates_source_time' \
                     (§5.3(bis) Provenance mode)",
                    Some(9),
                    "error",
                ));
            }
            derived.insert(
                "provenance_time_rung".to_string(),
                if corroborated {
                    "witnessed"
                } else {
                    "self_attested"
                }
                .to_string(),
            );
        }
        Some("contemporaneous") => {
            let orphaned: Vec<&str> = PROVENANCE_MODE_BACKFILLED_FIELDS
                .iter()
                .copied()
                .chain(["time_rung"])
                .filter(|field| matches!(pm.get(*field), Some(v) if !v.is_null()))
                .collect();
            if !orphaned.is_empty() {
                findings.push(mkf(
                    "provenance_mode_invalid",
                    &format!(
                        "provenance_mode fields {orphaned:?} are meaningful only when \
                         mode='backfilled' (§5.3(bis) Provenance mode)"
                    ),
                    Some(9),
                    "error",
                ));
            }
        }
        _ => {}
    }
}

/// Verifies a ledger of Capsules in order against the authoritative
/// registries, adding the store-level checks of §6 and §5.4.4: parent
/// existence, concurrent supersedes, and duplicates collapse (§5.3(bis)). A
/// parent is resolved as [`verify`] resolves it, and one that does not
/// recompute governs nothing here either.
pub fn verify_store(capsules: &[Value]) -> Vec<VerificationResult> {
    match Registries::authoritative() {
        Ok(regs) => verify_store_with(capsules, regs),
        Err(e) => vec![VerificationResult::internal_error(&e.to_string()); capsules.len()],
    }
}

/// [`verify_store`] against a caller-supplied registry snapshot.
pub fn verify_store_with(capsules: &[Value], regs: &Registries) -> Vec<VerificationResult> {
    // One index for every Capsule, so each parent is validated once.
    let index = StoreIndex::new(capsules);
    let mut results: Vec<VerificationResult> = capsules
        .iter()
        .map(|c| verify_indexed(c, Some(&index), regs))
        .collect();
    let chained = |c: &Value, relation: &str| -> Option<String> {
        let chain = as_map(c.as_object()?.get("chain"))?;
        if chain.get("relation").and_then(Value::as_str) != Some(relation) {
            return None;
        }
        chain
            .get("parent_capsule_id")
            .and_then(Value::as_str)
            .map(str::to_string)
    };

    // Concurrent supersedes (§5.4.4): the earliest supersedes over a parent is
    // authoritative; each later one is reported. A supersedes that violates the
    // deferral binding rule, or names a parent that does not recompute, does
    // not close its parent, so it is not a candidate for the earliest
    // authoritative one.
    let mut seen_parents = HashSet::new();
    for (i, c) in capsules.iter().enumerate() {
        let Some(parent) = chained(c, "supersedes").filter(|p| !p.is_empty()) else {
            continue;
        };
        if results[i].findings.iter().any(|f| {
            DEFERRAL_BINDING_CODES.contains(&f.code.as_str()) || f.code == "chain_parent_invalid"
        }) {
            continue;
        }
        if seen_parents.contains(&parent) {
            results[i].findings.push(mkf(
                "concurrent_supersedes",
                &format!("a later supersedes over parent {parent}; the earliest is authoritative (§5.4.4)"),
                Some(6),
                "info",
            ));
        } else {
            seen_parents.insert(parent);
        }
    }

    // Duplicates (§5.3(bis); REGISTRY.md §6): a duplicates-linked pair counts
    // once, the contemporaneous parent governing. Parent existence is check
    // 6's; this pass records the collapse and flags, informationally, a
    // parent that is itself backfilled.
    for (i, c) in capsules.iter().enumerate() {
        let Some(parent_id) = chained(c, "duplicates") else {
            continue;
        };
        // A parent that does not recompute is no record to count this one
        // with.
        if results[i]
            .findings
            .iter()
            .any(|f| f.code == "chain_parent_invalid")
        {
            continue;
        }
        results[i].findings.push(mkf(
            "duplicate_collapsed",
            &format!(
                "chain.relation='duplicates' over parent {parent_id}; verifiers and downstream \
                 evidence evaluators MUST count this pair once, the contemporaneous parent \
                 governing (§5.3(bis) Provenance mode)"
            ),
            Some(9),
            "info",
        ));
        let parent_backfilled = index
            .capsule(&parent_id)
            .and_then(|parent| as_map(parent.get("provenance_mode")))
            .and_then(|pm| pm.get("mode"))
            .and_then(Value::as_str)
            == Some("backfilled");
        if parent_backfilled {
            results[i].findings.push(mkf(
                "duplicate_parent_not_contemporaneous",
                &format!(
                    "chain.relation='duplicates' parent {parent_id} is itself \
                     provenance_mode.mode='backfilled'; 'duplicates' is defined to cite the \
                     contemporaneous record (§5.3(bis) Provenance mode)"
                ),
                Some(9),
                "info",
            ));
        }
    }
    results
}
