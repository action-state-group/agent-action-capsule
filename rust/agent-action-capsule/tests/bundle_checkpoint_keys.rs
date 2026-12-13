//! Caller-trusted checkpoint keys. The ML-DSA Bundles are
//! `go/bundle/testdata/checkpoint_keys.json`, written by the Go tests: CLL's
//! Rust release verifies ML-DSA but does not sign it.
#![cfg(feature = "strict")]

use agent_action_capsule::bundle::{
    build_evidence_bundle_with_checkpoint_keys, BuildError, BuildOptions, InclusionProof, Interval,
    ProofSource, RangeProof, StoredRecord,
};
use agent_action_capsule::bundle::{
    verify_bundle_strict, verify_bundle_strict_with_checkpoint_keys,
    verify_bundle_with_checkpoint_keys, verify_bundle_with_keys,
    verify_composed_with_checkpoint_keys, verify_composed_with_keys, verify_parent_log_witness,
    verify_parent_log_witness_with_checkpoint_keys, BundleOptions, ClaimResult, StrictOptions,
    TrustedKey,
};
use serde_json::{json, Value};

/// A [`ProofSource`] over the fixture Bundle's own records and proofs.
struct FixtureSource<'a>(&'a Value);

impl FixtureSource<'_> {
    fn certificate(&self) -> &Value {
        &self.0["completeness_certificate"]
    }

    fn ids(&self) -> Vec<String> {
        let mut ids: Vec<(u64, String)> = self.certificate()["memberships"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(id, m)| (m["log_coordinates"]["seq"].as_u64().unwrap(), id.clone()))
            .collect();
        ids.sort();
        ids.into_iter().map(|(_, id)| id).collect()
    }
}

fn strings(value: &Value) -> Vec<String> {
    serde_json::from_value(value.clone()).unwrap()
}

fn number(value: &Value) -> u64 {
    value.as_u64().unwrap()
}

impl ProofSource for FixtureSource<'_> {
    fn checkpoint(&self) -> Result<Vec<u8>, BuildError> {
        Ok(base64_url(self.0["checkpoint"]["cose"].as_str().unwrap()))
    }

    fn leaves(&self) -> Result<Vec<[u8; 32]>, BuildError> {
        Ok(self
            .ids()
            .iter()
            .map(|id| hex::decode(id).unwrap().try_into().unwrap())
            .collect())
    }

    fn record(&self, capsule_id: &str) -> Result<Option<StoredRecord>, BuildError> {
        let records = self.0["records"].as_array().unwrap();
        Ok(records
            .iter()
            .find(|r| r["capsule_id"] == capsule_id)
            .map(|found| {
                let mut capsule = found.as_object().unwrap().clone();
                let signature = capsule.remove("signature").unwrap();
                capsule.remove("key_id");
                StoredRecord {
                    capsule: serde_json::to_vec(&capsule).unwrap(),
                    producer_envelope: hex::decode(signature.as_str().unwrap()).unwrap(),
                }
            }))
    }

    fn inclusion_proof(&self, seq: u64) -> Result<InclusionProof, BuildError> {
        let id = &self.ids()[seq as usize - 1];
        let p = &self.certificate()["memberships"][id]["inclusion_proof"];
        Ok(InclusionProof {
            v: number(&p["v"]) as u32,
            kind: p["kind"].as_str().unwrap().to_string(),
            size: number(&p["size"]),
            leaf_index: number(&p["leaf_index"]),
            witness: strings(&p["witness"]),
            peaks_left: strings(&p["peaks_left"]),
            peaks_right: strings(&p["peaks_right"]),
        })
    }

    fn range_proof(&self, _first_seq: u64) -> Result<RangeProof, BuildError> {
        let p = &self.certificate()["range_proof"];
        Ok(RangeProof {
            from_seq: number(&p["from_seq"]),
            to_seq: number(&p["to_seq"]),
            size: number(&p["size"]),
            from_index: number(&p["from_index"]),
            to_index: number(&p["to_index"]),
            witness: strings(&p["witness"]),
        })
    }
}

fn fixtures() -> Vec<Value> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../go/bundle/testdata/checkpoint_keys.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).expect("fixture")).expect("JSON")
}

fn key(fixture: &Value, log_id: &str, member: &str) -> TrustedKey {
    TrustedKey {
        log_id: log_id.to_string(),
        public_key: hex::decode(fixture[member].as_str().unwrap()).unwrap(),
    }
}

#[test]
fn an_ml_dsa_checkpoint_needs_its_trusted_key() {
    let fixtures = fixtures();
    assert_eq!(fixtures.len(), 2);
    let options = StrictOptions::default();
    let bundle_options = BundleOptions::default();
    for fixture in &fixtures {
        let name = fixture["name"].as_str().unwrap();
        let log_id = fixture["log_id"].as_str().unwrap();
        let bundle = &fixture["bundle"];
        let trusted = [key(fixture, log_id, "public_key")];

        let strict = verify_bundle_strict_with_checkpoint_keys(bundle, &options, &[], &trusted);
        assert_eq!(strict.verdict(), "VALID", "{name}");
        let plain = verify_bundle_with_checkpoint_keys(bundle, &bundle_options, &[], &trusted);
        assert_eq!(plain.per_record_membership.status, "pass", "{name}");
        assert!(plain.per_record_membership.findings.is_empty(), "{name}");

        assert_eq!(
            verify_bundle_strict(bundle, &options).verdict(),
            "INCOMPLETE",
            "{name}"
        );
        for wrong in [
            vec![],
            vec![key(fixture, log_id, "other_key")],
            vec![key(fixture, "another-log", "public_key")],
        ] {
            let strict = verify_bundle_strict_with_checkpoint_keys(bundle, &options, &[], &wrong);
            assert_eq!(strict.verdict(), "INCOMPLETE", "{name} {}", wrong.len());
            let plain = verify_bundle_with_checkpoint_keys(bundle, &bundle_options, &[], &wrong);
            assert_eq!(
                plain.per_record_membership.findings,
                ["checkpoint_unverified"],
                "{name}"
            );
        }
    }
}

#[test]
fn checkpoint_keys_reach_the_parent_witness_checkpoints() {
    for fixture in &fixtures() {
        let log_id = fixture["log_id"].as_str().unwrap();
        let trusted = [key(fixture, log_id, "public_key")];
        let strict = verify_bundle_strict_with_checkpoint_keys(
            &fixture["bundle"],
            &StrictOptions::default(),
            &[],
            &trusted,
        );
        let signed = strict.signed_checkpoint.expect("a signed checkpoint");
        let cose = fixture["bundle"]["checkpoint"]["cose"].clone();
        let octets = base64_url(cose.as_str().unwrap());
        // The members beside the checkpoint are well formed, so a verifier
        // without the key has nothing to reject; the parent log_id names no
        // log it signed.
        let parent = json!({
            "checkpoint": {"cose": cose},
            "log_id": "another-log",
            "entry_index": 0,
            "inclusion_proof": {
                "v": 1, "kind": "inclusion", "leaf_index": 0, "size": signed.mmr_size,
                "witness": [], "peaks_left": [], "peaks_right": [],
            },
        });
        let block = json!({
            "log_id": signed.log_id, "size": signed.mmr_size, "salt": "s", "index": 0,
            "path": [], "parent": parent,
        });
        let anchor = Some((&signed, octets.as_slice()));
        assert_eq!(
            verify_parent_log_witness(&block, anchor, None).findings,
            ["checkpoint_unverified"]
        );
        assert_eq!(
            verify_parent_log_witness_with_checkpoint_keys(&block, anchor, None, &trusted).findings,
            ["parent_witness_parent_log_id_mismatch"]
        );
    }
}

#[test]
fn checkpoint_keys_reach_composed_members() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vectors/bundle/composed/vectors.json"
    );
    let vectors: Value =
        serde_json::from_str(&std::fs::read_to_string(path).expect("vectors")).expect("JSON");
    let mut members = 0;
    for case in vectors["cases"].as_array().unwrap() {
        let block = &case["container"]["extensions"]["composed/v1"];
        let options = BundleOptions::default();
        let before = verify_composed_with_keys(block, &options, &[]);
        let after = verify_composed_with_checkpoint_keys(block, &options, &[], &[]);
        for (index, member) in before.members.iter().enumerate() {
            let Some(bundle) = &member.bundle else {
                continue;
            };
            let claim = &bundle.per_record_membership;
            if claim.status != "pass" || !claim.findings.is_empty() {
                continue;
            }
            members += 1;
            // An empty list covers no checkpoint, so the member's was not
            // checked.
            let unchecked = &after.members[index].bundle.as_ref().unwrap();
            assert_eq!(unchecked.per_record_membership.status, "withheld");
            assert_eq!(
                unchecked.per_record_membership.findings,
                ["checkpoint_unverified"]
            );
        }
    }
    assert!(members > 0, "no composed vector has a signed member");
}

fn base64_url(text: &str) -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text)
        .unwrap()
}

#[test]
fn the_builder_needs_the_trusted_key() {
    for fixture in &fixtures() {
        let log_id = fixture["log_id"].as_str().unwrap();
        let bundle = &fixture["bundle"];
        let source = FixtureSource(bundle);
        let root = bundle["root"].as_str().unwrap();
        let options = BuildOptions::new(root, Interval::From(1));
        let build = |keys: &[TrustedKey]| {
            build_evidence_bundle_with_checkpoint_keys(&source, &options, &[], keys)
        };
        let built = build(&[key(fixture, log_id, "public_key")]).expect("builds");
        assert_eq!(built["checkpoint"], bundle["checkpoint"]);
        for wrong in [
            vec![],
            vec![key(fixture, log_id, "other_key")],
            vec![key(fixture, "another-log", "public_key")],
        ] {
            let error = build(&wrong).expect_err("refused");
            assert!(error.to_string().contains("the checkpoint does not verify"));
        }
    }
}

#[test]
fn composed_joins_take_their_checkpoint_sides_under_the_keys() {
    for fixture in &fixtures() {
        let log_id = fixture["log_id"].as_str().unwrap();
        let block = &fixture["composed"];
        let options = BundleOptions::default();
        let trusted = [key(fixture, log_id, "public_key")];
        let keyed = verify_composed_with_checkpoint_keys(block, &options, &[], &trusted);
        let join = &keyed.joins[0];
        assert_eq!(join.derived.as_deref(), Some("one_sided"));
        assert!(join
            .key_sources
            .iter()
            .all(|k| k.source == "log_checkpoint"));
        assert_eq!(join.key_sources.len(), 2);
        let unkeyed = verify_composed_with_keys(block, &options, &[]);
        assert_eq!(unkeyed.joins[0].result, "not_derivable");
    }
}

#[test]
fn strict_mode_passes_the_keys_to_the_parent_witness() {
    for fixture in &fixtures() {
        let log_id = fixture["log_id"].as_str().unwrap();
        let child = key(fixture, log_id, "public_key");
        let parent = key(fixture, "another-log", "public_key");
        let mut bundle = fixture["bundle"].clone();
        let stated = bundle["checkpoint"].clone();
        let cose = base64_url(fixture["parent_cose"].as_str().unwrap());
        let size =
            cll::checkpoint::verify_checkpoint_cose_with_keys(&cose, std::slice::from_ref(&parent))
                .decoded
                .expect("the parent checkpoint")
                .mmr_size;
        bundle["extensions"] = json!({"parent-log-witness/v1": {
            "log_id": stated["log_id"], "size": 1, "salt": "s", "index": 0, "path": [],
            "earlier": fixture["earlier"],
            "parent": {
                "log_id": "another-log", "checkpoint": {"cose": fixture["parent_cose"]}, "entry_index": 0,
                "inclusion_proof": {
                    "v": 1, "kind": "inclusion", "size": size, "leaf_index": 0,
                    "witness": [], "peaks_left": [], "peaks_right": [],
                },
            },
        }});
        let findings = |keys: &[TrustedKey]| {
            verify_bundle_strict_with_checkpoint_keys(&bundle, &StrictOptions::default(), &[], keys)
                .parent_witness
                .expect("the block")
                .findings
        };
        assert_eq!(
            findings(std::slice::from_ref(&child)),
            ["checkpoint_unverified"]
        );
        assert_eq!(
            findings(&[child.clone(), parent.clone()]),
            ["parent_witness_entry_not_included"]
        );
    }
}

/// The strict vector set's `checkpoint_outcomes` section, which the Python, Go
/// and TypeScript tests read too.
#[test]
fn checkpoint_outcome_cases() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vectors/bundle/strict/vectors.json"
    );
    let vectors: Value =
        serde_json::from_str(&std::fs::read_to_string(path).expect("cases")).expect("JSON");
    let file = &vectors["checkpoint_outcomes"];
    let claim = |c: &ClaimResult| json!({"status": c.status, "findings": c.findings});
    let cases = file["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let id = case["id"].as_str().unwrap();
        // `null` is no key list; a list, even an empty one, is the whole trust.
        let keys: Option<Vec<TrustedKey>> = case["checkpoint_keys"].as_array().map(|names| {
            names
                .iter()
                .map(|n| {
                    let k = &file["keys"][n.as_str().unwrap()];
                    key(k, k["log_id"].as_str().unwrap(), "public_key_hex")
                })
                .collect()
        });
        let bundle = &case["bundle"];
        let options = StrictOptions::default();
        let bundle_options = BundleOptions::default();
        let (strict, plain) = match &keys {
            Some(keys) => (
                verify_bundle_strict_with_checkpoint_keys(bundle, &options, &[], keys),
                verify_bundle_with_checkpoint_keys(bundle, &bundle_options, &[], keys),
            ),
            None => (
                verify_bundle_strict(bundle, &options),
                verify_bundle_with_keys(bundle, &bundle_options, &[]),
            ),
        };
        let expect = &case["expect"];
        let mut got = json!({
            "verdict": strict.verdict(),
            "checkpoint": claim(strict.claim("checkpoint").unwrap()),
            "interval_coverage": claim(strict.claim("interval_coverage").unwrap()),
            "per_record_membership": claim(strict.claim("per_record_membership").unwrap()),
        });
        if expect.get("plain").is_some() {
            got["plain"] = json!({
                "interval_coverage": claim(&plain.interval_coverage),
                "per_record_membership": claim(&plain.per_record_membership),
            });
        }
        if expect.get("parent_witness").is_some() {
            let witness = strict.parent_witness.as_ref().expect("the block");
            got["parent_witness"] = json!({"status": witness.status, "findings": witness.findings});
        }
        assert_eq!(&got, expect, "{id}");
    }
}

/// Rust has no page gate (#913): the one answer a caller accepts on is the
/// strict verdict, which fails for a parent-log witness that does not name the
/// checkpoint.
#[test]
fn a_strict_only_failure_reads_invalid() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../vectors/bundle/parent-log-witness/vectors.json"
    ))
    .unwrap();
    let case = vectors["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "neg-leaf-size")
        .unwrap();
    let result = verify_bundle_strict(&case["bundle"], &StrictOptions::default());
    assert_eq!(result.verdict(), "INVALID");
    assert!(!result.ok());
}
