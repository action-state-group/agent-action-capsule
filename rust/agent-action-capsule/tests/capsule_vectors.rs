// SPDX-License-Identifier: BSD-3-Clause
//! Runs the shared `vectors/capsule/` and `provenance-mode-vectors/` corpora,
//! comparing what `go/verify`'s corpus tests compare: `ok`, the derived
//! assurance, the recomputed `capsule_id`, and the ordered
//! `(check, severity, code)` of every finding. Detail strings are not
//! compared, since Go and Python already word some of them differently, but an
//! `effect_mode` overclaim must name the derived mode, and the `neg-field-*`
//! cases must name the member at fault in the same words. Like the other corpus tests, it also checks a case's literal
//! `canonical_preimages.capsule_id` and a `same_capsule_id_as` twin.

use agent_action_capsule::canonical::{
    compute_capsule_id, is_local_only_field, jcs, CanonicalError,
};
use agent_action_capsule::registries::Registries;
use agent_action_capsule::verify::{
    decode_capsule_json, verify_store_with, verify_with, DeclaredRetention, VerificationResult,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(path: &Path) -> Value {
    let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    decode_capsule_json(&bytes).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn registries() -> Registries {
    let text = std::fs::read_to_string(repo().join("spec/REGISTRY.md")).expect("spec/REGISTRY.md");
    Registries::parse(&text).expect("spec/REGISTRY.md parses")
}

fn finding_keys(result: &VerificationResult) -> Vec<String> {
    result
        .findings
        .iter()
        .map(|f| key(f.check.map(i64::from), &f.severity, &f.code))
        .collect()
}

fn key(check: Option<i64>, severity: &str, code: &str) -> String {
    let check = check.map_or("null".to_string(), |c| c.to_string());
    format!("({check},{severity},{code})")
}

/// Compares one result with one expected record; returns the mismatch.
fn compare(result: &VerificationResult, expected: &Value) -> Option<String> {
    let ok = expected["ok"].as_bool().expect("ok");
    let derived: BTreeMap<String, String> = expected["derived"]
        .as_object()
        .map(|m| {
            m.iter()
                .map(|(k, v)| (k.clone(), v.as_str().expect("derived value").to_string()))
                .collect()
        })
        .unwrap_or_default();
    let id = expected["capsule_id_recomputed"]
        .as_str()
        .map(str::to_string);
    let declared: Vec<DeclaredRetention> = expected["declared_retention"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|d| {
            let member = |name: &str| d[name].as_str().map(str::to_string);
            DeclaredRetention {
                reference: d["reference"].as_u64().expect("reference") as usize,
                declarant: member("declarant").expect("declarant"),
                retained_until: member("retained_until"),
                not_retained_after: member("not_retained_after"),
            }
        })
        .collect();
    if result.declared_retention != declared {
        return Some(format!(
            "declared_retention {:?} (want {declared:?})",
            result.declared_retention
        ));
    }
    let findings: Vec<String> = expected["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .map(|f| {
            key(
                f["check"].as_i64(),
                f["severity"].as_str().expect("severity"),
                f["code"].as_str().expect("code"),
            )
        })
        .collect();
    // An effect_mode overclaim names the mode the result carries.
    for f in &result.findings {
        if f.code == "assurance_overclaim" && f.detail.contains("effect_mode") {
            let named = format!("derived {:?}", result.assurance["effect_mode"]);
            assert!(
                f.detail.contains(&named),
                "{} does not say {named}",
                f.detail
            );
        }
    }
    let got = finding_keys(result);
    (result.ok != ok || result.assurance != derived || result.capsule_id != id || got != findings)
        .then(|| {
            format!(
                "ok {} (want {ok}), derived {:?} (want {derived:?}), capsule_id {:?} (want {id:?}), \
                 findings {got:?} (want {findings:?})",
                result.ok, result.assurance, result.capsule_id
            )
        })
}

fn canonical_case(input: &Value, expected: &Value) -> Option<String> {
    let capsule = input.as_object().expect("canonical input is an object");
    let got = match compute_capsule_id(capsule) {
        Ok(id) => Ok(id),
        Err(CanonicalError::Float(_)) => Err("FloatInDigestError".to_string()),
        Err(CanonicalError::UnsafeInt(_)) => Err("UnsafeIntegerError".to_string()),
        Err(e) => Err(format!("{e:?}")),
    };
    let want = match expected["exception"].as_str() {
        Some(exception) => Err(exception.to_string()),
        None => Ok(expected["capsule_id_recomputed"]
            .as_str()
            .expect("capsule_id_recomputed")
            .to_string()),
    };
    (got != want).then(|| format!("{got:?} (want {want:?})"))
}

/// JCS of the Capsule without `capsule_id` and the local-only fields must be
/// the spec-derived literal RFC 8785 preimage, not only digest to it.
fn preimage_case(input: &Value, expected: &Value) -> Option<String> {
    let preimage = expected["canonical_preimages"]["capsule_id"].as_str()?;
    let capsule = input.as_object()?;
    if capsule.contains_key("ledger") {
        return None;
    }
    let body: serde_json::Map<String, Value> = capsule
        .iter()
        .filter(|(k, _)| k.as_str() != "capsule_id" && !is_local_only_field(k))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let got = match jcs(&Value::Object(body)) {
        Ok(bytes) => String::from_utf8(bytes).expect("JCS is UTF-8"),
        Err(e) => return Some(format!("preimage: {e:?}")),
    };
    (got != preimage).then(|| format!("preimage {got:?} (want {preimage:?})"))
}

/// A twin case (e.g. -0 written 0) pins the same capsule_id as the case it names.
fn same_capsule_id_case(root: &Path, expected: &Value) -> Option<String> {
    let twin = expected["same_capsule_id_as"].as_str()?;
    let other = read(&root.join(twin).join("expected.json"));
    (expected["capsule_id_recomputed"] != other["capsule_id_recomputed"]).then(|| {
        format!(
            "capsule_id {} differs from {twin}'s {}",
            expected["capsule_id_recomputed"], other["capsule_id_recomputed"]
        )
    })
}

fn run_corpus(root: PathBuf) {
    let regs = registries();
    let manifest = read(&root.join("vectors.json"));
    let cases = manifest["cases"].as_array().expect("cases");
    assert_eq!(manifest["count"].as_u64(), Some(cases.len() as u64));
    let mut failures = Vec::new();
    for case in cases {
        let name = case["name"].as_str().expect("name");
        let input = read(&root.join(name).join("input.json"));
        let expected = read(&root.join(name).join("expected.json"));
        let failure = preimage_case(&input, &expected)
            .or_else(|| same_capsule_id_case(&root, &expected))
            .or_else(|| corpus_case(case, &input, &expected, &regs));
        if let Some(message) = failure {
            failures.push(format!("{name}: {message}"));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} cases diverge:\n{}",
        failures.len(),
        cases.len(),
        failures.join("\n")
    );
}

/// Runs one case's verification and compares it with its expected record.
fn corpus_case(case: &Value, input: &Value, expected: &Value, regs: &Registries) -> Option<String> {
    if case["kind"] == "canonical" {
        canonical_case(input, expected)
    } else if let Some(ledger) = input.get("ledger") {
        let ledger = ledger.as_array().expect("ledger is an array");
        let want = expected["results"].as_array().expect("results");
        let results = verify_store_with(ledger, regs);
        if results.len() != want.len() {
            Some(format!("{} results (want {})", results.len(), want.len()))
        } else {
            results
                .iter()
                .zip(want)
                .enumerate()
                .find_map(|(i, (r, w))| compare(r, w).map(|m| format!("[{i}] {m}")))
        }
    } else {
        compare(&verify_with(input, None, regs), expected)
    }
}

#[test]
fn capsule_corpus() {
    run_corpus(repo().join("vectors/capsule"));
}

/// The details of the findings that name a member of the wrong type.
fn type_details<'a>(findings: impl Iterator<Item = (&'a str, &'a str)>) -> Vec<&'a str> {
    findings
        .filter(|(code, _)| {
            code.starts_with("field_not_")
                || code.ends_with("_not_string")
                || *code == "reference_log_coordinates_malformed"
        })
        .map(|(_, detail)| detail)
        .collect()
}

#[test]
fn field_type_details() {
    let root = repo().join("vectors/capsule");
    let regs = registries();
    let manifest = read(&root.join("vectors.json"));
    let names = manifest["cases"].as_array().expect("cases").iter();
    for name in names
        .map(|case| case["name"].as_str().expect("name"))
        .filter(|name| name.starts_with("neg-field-"))
    {
        let result = verify_with(&read(&root.join(name).join("input.json")), None, &regs);
        let expected = read(&root.join(name).join("expected.json"));
        let expected = expected["findings"].as_array().expect("findings").iter();
        let want = type_details(expected.map(|f| {
            (
                f["code"].as_str().expect("code"),
                f["detail"].as_str().expect("detail"),
            )
        }));
        let got = type_details(
            result
                .findings
                .iter()
                .map(|f| (f.code.as_str(), f.detail.as_str())),
        );
        assert!(!want.is_empty(), "{name}");
        assert_eq!(got, want, "{name}");
    }
}

#[test]
fn provenance_mode_corpus() {
    run_corpus(repo().join("provenance-mode-vectors"));
}
