//! draft-04 §5.5.5 reference-block checks, without resolving cited artifacts.
//! Port of `go/verify/references.go`. CPB owns digest representation and
//! comparison context, so a foreign reference is not held to AAC's SHA-256
//! hex encoding. Log coordinates are recorded claims only; Class 1 never
//! authenticates their inclusion proofs.

use crate::registries::Registries;
use crate::verify::{is_integer, is_rfc3339, mkf, DeclaredRetention, Finding};
use serde_json::{Map, Value};

/// Artifact types this document declares (§5.5.5 Shape): a Capsule, named by
/// its Capsule ID, and a Re-anchor Statement, named by its JCS digest.
const CAPSULE_TYPE: &str = "agent-action-capsule";
const REANCHOR_TYPE: &str = "agent-action-capsule-reanchor";

/// The lower-case hex length of a digest under `digest_alg`, `None` for an
/// algorithm the profile does not define. This crate computes SHA-256 only; a
/// `references` entry may name either.
fn digest_hex_length(digest_alg: &str) -> Option<usize> {
    match digest_alg {
        "SHA-256" => Some(64),
        "SHA-384" => Some(96),
        _ => None,
    }
}

/// Whether `digest` has the form `digest_alg` gives it, false for an algorithm
/// the profile does not define.
pub(crate) fn is_reference_digest(digest: &str, digest_alg: &str) -> bool {
    digest_hex_length(digest_alg) == Some(digest.len())
        && digest
            .bytes()
            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// What a typed digest of an artifact type this document declares lacks: the
/// length its `digest_alg` fixes, in lower-case hex. `None` for a foreign type,
/// and for a `digest_alg` this document does not define, which names a
/// different target (Digest as identity), not a malformed entry.
pub(crate) fn digest_form_error(reference: &Map<String, Value>) -> Option<String> {
    let text = |field: &str| reference.get(field).and_then(Value::as_str).unwrap_or("");
    let (ref_type, digest_alg, digest) = (text("type"), text("digest_alg"), text("digest"));
    let length = digest_hex_length(digest_alg)?;
    let declared = ref_type == CAPSULE_TYPE || ref_type == REANCHOR_TYPE;
    (declared && !digest.is_empty() && !is_reference_digest(digest, digest_alg))
        .then(|| format!("digest MUST be {length} lowercase hex for {ref_type}/{digest_alg}"))
}

/// String-typed members of a `references[]` entry's `retention` object
/// (§5.5.5), checked in this order within each entry.
const RETENTION_STRING_MEMBERS: [&str; 3] = ["declarant", "retained_until", "not_retained_after"];

/// Check-1 findings for a `references[]` entry's `retention` (§5.5.5), in
/// order: the object itself, its REQUIRED `declarant` (absent or null is
/// missing, as for `disposition.approver`), the type of each member, the
/// RFC 3339 form of each bound, and at least one bound.
fn retention_findings(raw: &Value, path: &str, findings: &mut Vec<Finding>) {
    let Some(retention) = raw.as_object() else {
        findings.push(mkf(
            "field_not_object",
            &format!("{path} MUST be a JSON object when present (§5.5.5)"),
            Some(1),
            "error",
        ));
        return;
    };
    for field in RETENTION_STRING_MEMBERS {
        match retention.get(field) {
            None | Some(Value::Null) if field == "declarant" => findings.push(mkf(
                "missing_required_field",
                &format!("{path}.declarant is REQUIRED (§5.5.5)"),
                Some(1),
                "error",
            )),
            Some(v) if !v.is_string() => findings.push(mkf(
                "field_not_string",
                &format!("{path}.{field} MUST be a string when present (§5.5.5)"),
                Some(1),
                "error",
            )),
            Some(Value::String(time)) if field != "declarant" && !is_rfc3339(time) => findings
                .push(mkf(
                    "field_not_rfc3339",
                    &format!("{path}.{field} MUST be an RFC 3339 date-time (§5.5.5)"),
                    Some(1),
                    "error",
                )),
            _ => {}
        }
    }
    if !retention.contains_key("retained_until") && !retention.contains_key("not_retained_after") {
        findings.push(mkf(
            "retention_empty",
            &format!("{path} MUST carry retained_until or not_retained_after (§5.5.5)"),
            Some(1),
            "error",
        ));
    }
}

/// `VerificationResult::declared_retention` of `capsule`.
pub(crate) fn declared_retention(capsule: &Map<String, Value>) -> Vec<DeclaredRetention> {
    if capsule.get("format_version").and_then(Value::as_str) != Some("4") {
        return Vec::new();
    }
    let refs = capsule.get("references").and_then(Value::as_array);
    refs.into_iter()
        .flatten()
        .enumerate()
        .filter_map(|(reference, entry)| {
            let retention = entry.as_object()?.get("retention")?;
            let mut findings = Vec::new();
            retention_findings(retention, "", &mut findings);
            if !findings.is_empty() {
                return None;
            }
            let member = |name: &str| Some(retention.get(name)?.as_str()?.to_string());
            Some(DeclaredRetention {
                reference,
                declarant: member("declarant")?,
                retained_until: member("retained_until"),
                not_retained_after: member("not_retained_after"),
            })
        })
        .collect()
}

/// Findings for `references[]`, tagged with checks 1, 6 and 8.
pub(crate) fn reference_findings(capsule: &Map<String, Value>, regs: &Registries) -> Vec<Finding> {
    if !matches!(capsule.get("format_version"), Some(Value::String(v)) if v == "4") {
        return Vec::new();
    }
    let raw = match capsule.get("references") {
        Some(v) => v,
        None => return Vec::new(),
    };
    let mut findings = Vec::new();
    let refs = match raw.as_array() {
        Some(refs) => refs,
        None => {
            findings.push(mkf(
                "references_malformed",
                "references MUST be an array (§5.5.5)",
                Some(1),
                "error",
            ));
            return findings;
        }
    };
    let parent = capsule
        .get("chain")
        .and_then(Value::as_object)
        .and_then(|chain| chain.get("parent_capsule_id"))
        .and_then(Value::as_str);

    for (i, raw_ref) in refs.iter().enumerate() {
        let path = format!("references[{i}]");
        let reference = match raw_ref.as_object() {
            Some(m) => m,
            None => {
                findings.push(mkf(
                    "reference_malformed",
                    &format!("{path} MUST be an object (§5.5.5)"),
                    Some(1),
                    "error",
                ));
                continue;
            }
        };
        let mut well_formed = true;
        for field in ["type", "digest_alg", "digest"] {
            let ok = matches!(reference.get(field), Some(Value::String(s)) if !s.is_empty());
            if !ok {
                well_formed = false;
                findings.push(mkf(
                    "reference_malformed",
                    &format!("{path}.{field} MUST be a non-empty string (§5.5.5)"),
                    Some(1),
                    "error",
                ));
            }
        }
        // Compare only a known AAC identity context, never equal-looking digests
        // belonging to a different artifact type or hash algorithm (CPB §7).
        let text = |field: &str| reference.get(field).and_then(Value::as_str).unwrap_or("");
        let (ref_type, digest_alg, digest) = (text("type"), text("digest_alg"), text("digest"));
        let declared = ref_type == CAPSULE_TYPE || ref_type == REANCHOR_TYPE;
        if let Some(error) = digest_form_error(reference) {
            findings.push(mkf(
                "reference_malformed",
                &format!("{path}.{error} (§5.5.5)"),
                Some(1),
                "error",
            ));
        }
        if ref_type == CAPSULE_TYPE && digest_alg == "SHA-256" {
            if let Some(parent) = parent {
                if !parent.is_empty() && digest == parent {
                    findings.push(mkf(
                        "reference_duplicates_chain_parent",
                        &format!("{path} duplicates chain.parent_capsule_id (§5.5.5)"),
                        Some(6),
                        "error",
                    ));
                }
            }
        }
        // This verifier accepts only AAC's own artifact types and never discovers
        // one from a registry snapshot (CPB Cross-Profile Comparability). Only a
        // well-formed reference is Unresolved; a malformed one is check 1's.
        if well_formed && !declared {
            findings.push(mkf(
                "reference_type_unresolved",
                &format!("{path}.type is not agent-action-capsule or agent-action-capsule-reanchor, the artifact types this verifier accepts; Unresolved (cause: context), informational, not rejected (§5.5.5)"),
                Some(8),
                "info",
            ));
        }
        match reference.get("citation_purpose") {
            Some(Value::String(purpose)) if !purpose.is_empty() => {
                if !regs.contains("citation_purpose", purpose) {
                    findings.push(mkf(
                        "unknown_registry_value",
                        &format!("{path}.citation_purpose is not seeded; informational, not rejected (§12)"),
                        Some(8),
                        "info",
                    ));
                }
            }
            Some(_) => findings.push(mkf(
                "reference_malformed",
                &format!("{path}.citation_purpose MUST be a non-empty string (§5.5.5)"),
                Some(1),
                "error",
            )),
            None => {}
        }
        if let Some(retention) = reference.get("retention") {
            retention_findings(retention, &format!("{path}.retention"), &mut findings);
        }
        if let Some(raw_coordinates) = reference.get("log_coordinates") {
            let coordinates = match raw_coordinates.as_object() {
                Some(m) => m,
                None => {
                    findings.push(mkf(
                        "reference_log_coordinates_malformed",
                        &format!("{path}.log_coordinates MUST be an object (§5.5.5)"),
                        Some(1),
                        "error",
                    ));
                    continue;
                }
            };
            for field in ["log_id", "leaf_index", "inclusion_proof"] {
                if !matches!(coordinates.get(field), Some(v) if !v.is_null()) {
                    findings.push(mkf(
                        "reference_log_coordinates_malformed",
                        &format!("{path}.log_coordinates requires {field} (§5.5.5)"),
                        Some(1),
                        "error",
                    ));
                } else if field == "leaf_index" && !coordinates.get(field).is_some_and(is_integer) {
                    findings.push(mkf(
                        "reference_log_coordinates_malformed",
                        &format!(
                            "{path}.log_coordinates.leaf_index MUST be a JSON integer (§5.5.5)"
                        ),
                        Some(1),
                        "error",
                    ));
                }
            }
        }
    }
    findings
}
